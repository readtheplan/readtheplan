from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WRAPPER = ROOT / "ci" / "readtheplan-gate.sh"
GIT_BASH = Path("C:/Program Files/Git/bin/bash.exe")
BASH = (
    str(GIT_BASH) if os.name == "nt" and GIT_BASH.is_file() else shutil.which("bash")
)


def write_fake_cli(executable: Path) -> None:
    script = (
        b"#!/usr/bin/env bash\n"
        b"printf '%s\\n' \"$GATE_PAYLOAD\"\n"
        b"exit \"$GATE_STATUS\"\n"
    )
    executable.write_bytes(script)
    executable.chmod(0o755)


@pytest.mark.skipif(BASH is None, reason="requires Bash")
@pytest.mark.parametrize(
    ("decision", "cli_status", "warn_ok", "expected_status"),
    [
        ("proceed", 0, False, 0),
        ("warn", 1, False, 2),
        ("warn", 1, True, 0),
        ("block", 2, False, 1),
    ],
)
def test_wrapper_writes_comment_for_valid_decisions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    decision: str,
    cli_status: int,
    warn_ok: bool,
    expected_status: int,
) -> None:
    plan = tmp_path / "plan.json"
    plan.write_text(' \n{"format_version":"1.2","resource_changes":[]}', encoding="utf-8")
    executable_dir = tmp_path / "bin"
    executable_dir.mkdir()
    fake_cli = executable_dir / "readtheplan"
    write_fake_cli(fake_cli)
    payload = {
        "schema": "rtp-agent-gate-v1",
        "decision": decision,
        "risk": "review" if decision == "warn" else "safe",
        "risk_counts": {},
        "reason": "test result",
        "pr_comment": f"test comment: {decision}",
    }
    monkeypatch.setenv("PATH", str(executable_dir) + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("GATE_PAYLOAD", json.dumps(payload))
    monkeypatch.setenv("GATE_STATUS", str(cli_status))

    command = [BASH, str(WRAPPER), str(plan)]
    if warn_ok:
        command.append("--warn-ok")
    result = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True)

    assert result.returncode == expected_status
    assert (tmp_path / "gate.json").is_file()
    assert (tmp_path / "gate-comment.md").read_text(encoding="utf-8") == (
        f"test comment: {decision}\n"
    )
    assert f"gate: decision={decision}" in result.stdout


@pytest.mark.skipif(BASH is None, reason="requires Bash")
@pytest.mark.parametrize(
    ("payload", "cli_status"),
    [
        ("", 1),
        ('{"schema":"wrong","decision":"warn"}', 1),
        ('{"schema":"rtp-agent-gate-v1","decision":"proceed","pr_comment":"x"}', 1),
        ('{"schema":"rtp-agent-gate-v1","decision":"unknown","pr_comment":"x"}', 0),
    ],
)
def test_wrapper_rejects_cli_errors_and_invalid_decisions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    payload: str,
    cli_status: int,
) -> None:
    plan = tmp_path / "plan.json"
    plan.write_text('{"format_version":"1.2","resource_changes":[]}', encoding="utf-8")
    executable_dir = tmp_path / "bin"
    executable_dir.mkdir()
    fake_cli = executable_dir / "readtheplan"
    write_fake_cli(fake_cli)
    (tmp_path / "gate-comment.md").write_text("stale comment", encoding="utf-8")
    monkeypatch.setenv("PATH", str(executable_dir) + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("GATE_PAYLOAD", payload)
    monkeypatch.setenv("GATE_STATUS", str(cli_status))

    result = subprocess.run(
        [BASH, str(WRAPPER), str(plan)], cwd=tmp_path, capture_output=True, text=True
    )

    assert result.returncode == 1
    assert not (tmp_path / "gate-comment.md").exists()


@pytest.mark.skipif(BASH is None, reason="requires Bash")
def test_wrapper_removes_stale_comment_for_invalid_plan(tmp_path: Path) -> None:
    plan = tmp_path / "plan.json"
    plan.write_text("not JSON", encoding="utf-8")
    (tmp_path / "gate-comment.md").write_text("stale comment", encoding="utf-8")

    result = subprocess.run(
        [BASH, str(WRAPPER), str(plan)], cwd=tmp_path, capture_output=True, text=True
    )

    assert result.returncode == 1
    assert not (tmp_path / "gate-comment.md").exists()


@pytest.mark.skipif(BASH is None, reason="requires Bash")
def test_wrapper_preserves_input_named_gate_json(tmp_path: Path) -> None:
    plan = tmp_path / "gate.json"
    source = '{"format_version":"1.2","resource_changes":[]}'
    plan.write_text(source, encoding="utf-8")
    (tmp_path / "gate-comment.md").write_text("stale comment", encoding="utf-8")

    result = subprocess.run(
        [BASH, str(WRAPPER), str(plan)], cwd=tmp_path, capture_output=True, text=True
    )

    assert result.returncode == 1
    assert plan.read_text(encoding="utf-8") == source
    assert not (tmp_path / "gate-comment.md").exists()

"""Regression tests for lazy startup, fast CLI dispatch, and thread-safe registries."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

import readtheplan.adapters as adapters_mod
import readtheplan.cli as cli_mod
import readtheplan.rules._shared as shared_rules
from readtheplan.controls import load_catalog

FIXTURES = Path(__file__).parent / "fixtures"


def test_import_readtheplan_stays_lazy() -> None:
    """Importing top-level readtheplan must not eagerly load rules or adapters."""
    code = (
        "import sys, readtheplan; "
        "assert 'readtheplan.plan' not in sys.modules; "
        "assert 'readtheplan.rules' not in sys.modules; "
        "assert 'readtheplan.adapters' not in sys.modules; "
        "assert callable(readtheplan.analyze)"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_fast_parse_args_falls_back_on_abbreviated_help(capsys) -> None:
    """Abbreviated --he / --hel must fall back to full parser help, not bare usage."""
    with pytest.raises(SystemExit) as exc_info:
        cli_mod.main(["agent-gate", "--he"])
    assert exc_info.value.code == 0
    out = capsys.readouterr().out
    assert "Include required check IDs" in out


def test_fast_parse_args_does_not_spawn_git_for_non_version_calls(monkeypatch, capsys) -> None:
    def fail_git(*args, **kwargs):
        raise AssertionError("git subprocess must not run for non-version CLI commands")

    monkeypatch.setattr("readtheplan.cli.subprocess.run", fail_git)
    rc = cli_mod.main(["agent-gate", str(FIXTURES / "valid_plan.json")])
    assert rc in {0, 1, 2}
    assert '"decision"' in capsys.readouterr().out


def test_lazy_adapter_get_adapter_and_detect_adapter() -> None:
    from readtheplan.adapters.dockerfile import parse_dockerfile

    k8s = adapters_mod.get_adapter("kubernetes")
    assert k8s.adapter_name == "kubernetes"
    detected = adapters_mod.detect_adapter(parse_dockerfile("FROM scratch\n"))
    assert detected is not None and detected.adapter_name == "dockerfile"


def test_reentrant_entry_point_rule_loading_does_not_recurse(monkeypatch) -> None:
    """An entry point calling apply_resource_rules during load must not cause RecursionError."""
    called = 0

    class ReentrantEP:
        name = "reentrant-test-plugin"

        def load(self):
            nonlocal called
            called += 1
            shared_rules.apply_resource_rules(
                resource_type="reentrant_probe",
                actions=("create",),
                change={},
                baseline=shared_rules.RuleResult("safe", "ok"),
            )
            return lambda: None

    prev_loaded = shared_rules._entry_point_rules_loaded
    prev_loading = shared_rules._entry_point_rules_loading
    monkeypatch.setattr("importlib.metadata.entry_points", lambda *, group: [ReentrantEP()])
    try:
        shared_rules._entry_point_rules_loaded = False
        shared_rules._entry_point_rules_loading = False
        discovered = shared_rules.load_entry_point_rules()
        assert discovered == ["reentrant-test-plugin"]
        assert called == 1
    finally:
        shared_rules._entry_point_rules_loaded = prev_loaded
        shared_rules._entry_point_rules_loading = prev_loading


def test_control_catalog_cached_lookup_is_stable() -> None:
    catalog = load_catalog("soc2")
    first = catalog.controls_for(resource_type="aws_s3_bucket", actions=("create",))
    second = catalog.controls_for(resource_type="aws_s3_bucket", actions=("create",))
    assert first == second
    assert first is second

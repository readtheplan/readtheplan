from __future__ import annotations

import json
from pathlib import Path

import pytest

from readtheplan.agent_gate import SCHEMA, agent_gate_to_dict
from readtheplan.controls import ControlCatalog, ControlEntry, load_catalog
from readtheplan.plan import PlanSummary, ResourceChange, analyze_plan_file

FIXTURES = Path(__file__).parent / "fixtures"


def _write_plan(
    tmp_path: Path,
    actions: list[str],
    resource_type: str = "aws_s3_bucket",
) -> Path:
    plan = tmp_path / "plan.json"
    plan.write_text(
        json.dumps(
            {
                "resource_changes": [
                    {
                        "address": f"{resource_type}.example",
                        "type": resource_type,
                        "change": {"actions": actions},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return plan


def test_agent_gate_safe_changes_proceed(tmp_path: Path) -> None:
    summary = analyze_plan_file(_write_plan(tmp_path, ["create"]))

    gate = agent_gate_to_dict(summary)

    assert gate["schema"] == SCHEMA
    assert gate["decision"] == "proceed"
    assert gate["risk"] == "safe"
    assert gate["required_checks"] == []
    assert "continue" in gate["allowed_next_actions"]
    assert gate["prohibited_next_actions"] == ["auto_apply_without_policy"]
    assert gate["risk_counts"]["safe"] == 1


def test_agent_gate_review_changes_warn(tmp_path: Path) -> None:
    summary = analyze_plan_file(_write_plan(tmp_path, ["update"]))

    gate = agent_gate_to_dict(summary)

    assert gate["decision"] == "warn"
    assert gate["risk"] == "review"
    assert "rtp.check.peer_review" in gate["required_checks"]
    assert "rtp.check.change_evidence" in gate["required_checks"]
    assert "request_review" in gate["allowed_next_actions"]
    assert "apply_without_review" in gate["prohibited_next_actions"]


def test_agent_gate_dangerous_changes_block(tmp_path: Path) -> None:
    summary = analyze_plan_file(
        _write_plan(tmp_path, ["delete", "create"], "custom_resource")
    )

    gate = agent_gate_to_dict(summary)

    assert gate["decision"] == "block"
    assert gate["risk"] == "dangerous"
    assert "rtp.check.human_approval" in gate["required_checks"]
    assert "rtp.check.security_review" in gate["required_checks"]
    assert "apply" in gate["prohibited_next_actions"]
    assert "BLOCK" in gate["pr_comment"]


def test_agent_gate_irreversible_changes_block_with_recovery_check(
    tmp_path: Path,
) -> None:
    summary = analyze_plan_file(_write_plan(tmp_path, ["delete"]))

    gate = agent_gate_to_dict(summary)

    assert gate["decision"] == "block"
    assert gate["risk"] == "irreversible"
    assert "rtp.check.recovery_plan" in gate["required_checks"]


def test_agent_gate_can_include_framework_control_checks(tmp_path: Path) -> None:
    summary = analyze_plan_file(_write_plan(tmp_path, ["update"]))

    gate = agent_gate_to_dict(summary, load_catalog("soc2"))

    assert any(
        check.startswith("rtp.control.soc2.")
        for check in gate["required_checks"]
    )


def test_agent_gate_reuses_control_lookups_per_unique_operation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    catalog = load_catalog("soc2")
    original = ControlCatalog.controls_for
    calls: list[tuple[str, tuple[str, ...]]] = []

    def counting_controls_for(
        self: ControlCatalog,
        *,
        resource_type: str,
        actions: tuple[str, ...],
    ) -> tuple[ControlEntry, ...]:
        calls.append((resource_type, actions))
        return original(self, resource_type=resource_type, actions=actions)

    monkeypatch.setattr(ControlCatalog, "controls_for", counting_controls_for)
    repeated = ResourceChange(
        address="aws_s3_bucket.first",
        resource_type="aws_s3_bucket",
        actions=("update",),
        risk="review",
        explanation="fixture",
    )
    summary = PlanSummary(
        path=Path("fixture.json"),
        terraform_version=None,
        resource_changes=(
            repeated,
            ResourceChange(
                address="aws_s3_bucket.second",
                resource_type=repeated.resource_type,
                actions=repeated.actions,
                risk=repeated.risk,
                explanation=repeated.explanation,
            ),
            ResourceChange(
                address="aws_kms_key.example",
                resource_type="aws_kms_key",
                actions=("create",),
                risk="safe",
                explanation="fixture",
            ),
        ),
        plan_findings=(
            ResourceChange(
                address="terraform.plan.example",
                resource_type=repeated.resource_type,
                actions=repeated.actions,
                risk=repeated.risk,
                explanation=repeated.explanation,
            ),
        ),
    )

    gate = agent_gate_to_dict(summary, catalog)

    assert calls == [
        ("aws_s3_bucket", ("update",)),
        ("aws_kms_key", ("create",)),
    ]
    control_checks = [
        check for check in gate["required_checks"] if check.startswith("rtp.control.")
    ]
    assert control_checks == sorted(set(control_checks))


def test_pr_comment_shows_truncation_indicator(tmp_path: Path) -> None:
    plan = tmp_path / "plan.json"
    plan.write_text(
        json.dumps(
            {
                "resource_changes": [
                    {
                        "address": f"aws_s3_bucket.example{i}",
                        "type": "aws_s3_bucket",
                        "change": {"actions": ["delete"]},
                    }
                    for i in range(10)
                ]
            }
        ),
        encoding="utf-8",
    )
    summary = analyze_plan_file(plan)
    gate = agent_gate_to_dict(summary)
    comment = gate["pr_comment"]
    assert comment.count("aws_s3_bucket.example") == 5
    assert "...and 5 more" in comment


def test_plan_integrity_findings_block_even_with_only_safe_resource_changes() -> None:
    summary = analyze_plan_file(FIXTURES / "terraform_plan_integrity_risky.json")

    gate = agent_gate_to_dict(summary, load_catalog("soc2"))

    assert gate["decision"] == "block"
    assert gate["risk"] == "dangerous"
    assert gate["resource_change_count"] == 1
    assert gate["plan_finding_count"] == 13
    assert gate["total_changes"] == 14
    assert gate["risk_counts"] == {
        "safe": 1,
        "review": 4,
        "dangerous": 9,
        "irreversible": 0,
    }
    assert "1 resource change(s) and 13 plan-level finding(s)" in gate["reason"]
    assert "Plan-level findings: `13`" in gate["pr_comment"]
    assert "terraform.plan.errored" in gate["pr_comment"]
    assert "rtp.control.soc2.CC8.1" in gate["required_checks"]

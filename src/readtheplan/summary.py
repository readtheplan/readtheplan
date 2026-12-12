from __future__ import annotations

from readtheplan.controls import ControlCatalog, ControlEntry
from readtheplan.plan import PlanSummary


def summary_to_dict(
    summary: PlanSummary,
    catalog: ControlCatalog | None = None,
) -> dict[str, object]:
    payload = summary.to_dict()
    if catalog is None:
        return payload

    payload["framework"] = {
        "name": catalog.framework,
        "version": catalog.framework_version,
        "schema_version": catalog.schema_version,
    }

    controls_by_operation: dict[
        tuple[str, tuple[str, ...]], tuple[ControlEntry, ...]
    ] = {}

    def serialized_controls(
        resource_type: str,
        actions: tuple[str, ...],
    ) -> list[dict[str, str]]:
        key = (resource_type, actions)
        controls = controls_by_operation.get(key)
        if controls is None:
            controls = catalog.controls_for(
                resource_type=resource_type,
                actions=actions,
            )
            controls_by_operation[key] = controls
        # Keep output dictionaries independent even when the immutable catalog
        # lookup is reused for duplicate resource operations.
        return [control_to_dict(control) for control in controls]

    for change, change_payload in zip(summary.resource_changes, payload["changes"]):
        change_payload["controls"] = serialized_controls(
            change.resource_type,
            change.actions,
        )
    for finding, finding_payload in zip(
        summary.plan_findings, payload["plan_findings"]
    ):
        finding_payload["controls"] = serialized_controls(
            finding.resource_type,
            finding.actions,
        )
    return payload


def control_to_dict(control: ControlEntry) -> dict[str, str]:
    return {
        "id": control.id,
        "title": control.title,
        "rationale": control.rationale,
    }

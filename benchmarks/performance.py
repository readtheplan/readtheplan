#!/usr/bin/env python3
"""Repeatable, dependency-free performance benchmarks for readtheplan.

The benchmark itself only uses Python's standard library.  The application
dependencies are loaded when the selected case imports readtheplan.

Run from the repository root with, for example::

    python benchmarks/performance.py --case all --runs 5 --warmups 1

JSON is written to stdout.  ``--output`` can be used to save the same payload
to a file for comparison between revisions.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FIXTURE = (
    REPOSITORY_ROOT / "benchmarks" / "plans" / "10-large-platform-release" / "plan.json"
)
DEFAULT_KUBERNETES_FIXTURE = (
    REPOSITORY_ROOT / "tests" / "fixtures" / "kubernetes_infra_controllers_risky.yml"
)
CASE_LARGE_PLAN = "large-plan"
CASE_PROJECT_SCAN = "project-scan"
CASE_FRAMEWORK_SUMMARY = "framework-summary"
CASE_KUBERNETES_CONTROLLERS = "kubernetes-controllers"
CASE_PROJECT_DISCOVERY_LIMIT = "project-discovery-limit"
CASE_ALL = "all"


class BenchmarkError(RuntimeError):
    """Raised when a benchmark cannot produce a trustworthy result."""


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return parsed


def _nonnegative_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be zero or greater")
    return parsed


def _canonical_signature(value: Any) -> str:
    """Hash a JSON-compatible result without depending on mapping order."""
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _git_sha() -> str | None:
    """Return the current revision when this checkout has usable git metadata."""
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=REPOSITORY_ROOT,
            check=True,
            capture_output=True,
            text=True,
            timeout=2,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    sha = completed.stdout.strip()
    return sha or None


def _git_dirty() -> bool | None:
    """Report tracked worktree changes so a SHA is not mistaken for exact source."""
    try:
        completed = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"],
            cwd=REPOSITORY_ROOT,
            check=True,
            capture_output=True,
            text=True,
            timeout=2,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return bool(completed.stdout.strip())


def _metadata() -> dict[str, Any]:
    return {
        "python": {
            "implementation": platform.python_implementation(),
            "version": platform.python_version(),
            "version_string": sys.version,
        },
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "architecture": platform.architecture()[0],
            "os_name": os.name,
        },
        "git_sha": _git_sha(),
        "git_dirty": _git_dirty(),
    }


def _fixture_label(fixture: Path) -> str:
    """Use a checkout-relative fixture label when possible."""
    try:
        return fixture.relative_to(REPOSITORY_ROOT.resolve()).as_posix()
    except ValueError:
        return fixture.as_posix()


def _max_nested_depth(value: Any, depth: int = 0) -> int:
    """Return the maximum mapping/list depth of an already parsed fixture."""
    if isinstance(value, dict):
        children = value.values()
    elif isinstance(value, list):
        children = value
    else:
        return depth
    return max((depth, *(_max_nested_depth(child, depth + 1) for child in children)))


def _timing_summary(seconds: list[float]) -> dict[str, float]:
    if not seconds:
        return {"min_seconds": 0.0, "median_seconds": 0.0, "max_seconds": 0.0}
    return {
        "min_seconds": min(seconds),
        "median_seconds": statistics.median(seconds),
        "max_seconds": max(seconds),
    }


def _run_repeated(
    operation: Callable[[], Any],
    *,
    runs: int,
    warmups: int,
    signature: Callable[[Any], str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    """Run an operation and fail if any invocation changes its result."""
    expected_signature: str | None = None
    warmup_results: list[dict[str, Any]] = []
    measured_results: list[dict[str, Any]] = []

    for index in range(warmups):
        started = time.perf_counter()
        result = operation()
        elapsed = time.perf_counter() - started
        result_signature = signature(result)
        if expected_signature is None:
            expected_signature = result_signature
        elif result_signature != expected_signature:
            raise BenchmarkError(
                "correctness signature changed during warmup "
                f"({expected_signature} -> {result_signature})"
            )
        warmup_results.append(
            {
                "warmup": index + 1,
                "seconds": elapsed,
                "correctness_signature": result_signature,
            }
        )

    for index in range(runs):
        started = time.perf_counter()
        result = operation()
        elapsed = time.perf_counter() - started
        result_signature = signature(result)
        if expected_signature is None:
            expected_signature = result_signature
        elif result_signature != expected_signature:
            raise BenchmarkError(
                "correctness signature changed during measured run "
                f"({expected_signature} -> {result_signature})"
            )
        measured_results.append(
            {
                "run": index + 1,
                "seconds": elapsed,
                "correctness_signature": result_signature,
            }
        )

    # runs is validated by the CLI, but this guard keeps the helper safe for
    # direct callers and makes its return contract explicit.
    if expected_signature is None:
        raise BenchmarkError("at least one warmup or measured run is required")
    return warmup_results, measured_results, expected_signature


def _large_plan_case(
    *,
    fixture: Path,
    runs: int,
    warmups: int,
    resource_multiplier: int,
) -> dict[str, Any]:
    from readtheplan.plan import analyze_plan_file

    try:
        fixture_bytes = fixture.read_bytes()
        fixture_data = json.loads(fixture_bytes)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise BenchmarkError(f"cannot load Terraform benchmark fixture {fixture}: {exc}") from exc
    if not isinstance(fixture_data, dict):
        raise BenchmarkError(f"Terraform benchmark fixture must be a JSON object: {fixture}")
    fixture_changes = fixture_data.get("resource_changes")
    if not isinstance(fixture_changes, list) or not fixture_changes:
        raise BenchmarkError(f"Terraform benchmark fixture has no resource_changes: {fixture}")

    # Construct the repeated input once, outside the timer. The analyzer treats
    # plan dictionaries as immutable; stable correctness signatures across
    # repetitions guard that contract without timing an unrelated deep copy.
    workload = copy.deepcopy(fixture_data)
    workload["resource_changes"] = [
        copy.deepcopy(change)
        for _ in range(resource_multiplier)
        for change in fixture_changes
    ]
    workload_resource_count = len(workload["resource_changes"])
    workload_bytes = len(
        json.dumps(workload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )

    def operation() -> Any:
        return analyze_plan_file(workload)

    def result_signature(summary: Any) -> str:
        result = summary.to_dict()
        expected_count = workload_resource_count
        if result.get("resource_change_count") != expected_count:
            raise BenchmarkError(
                "Terraform benchmark returned an unexpected resource count: "
                f"{result.get('resource_change_count')} != {expected_count}"
            )
        return _canonical_signature(result)

    warmup_results, measured_results, expected_signature = _run_repeated(
        operation,
        runs=runs,
        warmups=warmups,
        signature=result_signature,
    )
    measured_seconds = [item["seconds"] for item in measured_results]
    return {
        "case": CASE_LARGE_PLAN,
        "workload": {
            "fixture": _fixture_label(fixture.resolve()),
            "fixture_bytes": len(fixture_bytes),
            "fixture_resource_count": len(fixture_changes),
            "resource_multiplier": resource_multiplier,
            "resource_count": workload_resource_count,
            "workload_bytes": workload_bytes,
        },
        "correctness_signature": expected_signature,
        "warmups": warmup_results,
        "runs": measured_results,
        "timing": _timing_summary(measured_seconds),
    }


def _framework_summary_case(
    *,
    fixture: Path,
    runs: int,
    warmups: int,
    framework: str,
    resource_multiplier: int,
) -> dict[str, Any]:
    """Benchmark framework control annotation plus deterministic JSON serialization."""
    from readtheplan.controls import load_catalog
    from readtheplan.plan import analyze_plan_file
    from readtheplan.summary import summary_to_dict

    try:
        fixture_bytes = fixture.read_bytes()
        fixture_data = json.loads(fixture_bytes)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise BenchmarkError(f"cannot load framework benchmark fixture {fixture}: {exc}") from exc
    if not isinstance(fixture_data, dict):
        raise BenchmarkError(f"framework benchmark fixture must be a JSON object: {fixture}")
    fixture_changes = fixture_data.get("resource_changes")
    if not isinstance(fixture_changes, list) or not fixture_changes:
        raise BenchmarkError(f"framework benchmark fixture has no resource_changes: {fixture}")

    framework_value = None if framework.casefold() == "none" else framework
    catalog = load_catalog(framework_value) if framework_value is not None else None
    workload = copy.deepcopy(fixture_data)
    workload["resource_changes"] = [
        copy.deepcopy(change)
        for _ in range(resource_multiplier)
        for change in fixture_changes
    ]
    workload_resource_count = len(workload["resource_changes"])
    summary = analyze_plan_file(workload)

    def operation() -> dict[str, Any]:
        payload = summary_to_dict(summary, catalog)
        serialized = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        return {"result": payload, "serialized": serialized}

    def result_signature(value: Any) -> str:
        if not isinstance(value, dict):
            raise BenchmarkError("framework summary benchmark did not return an object")
        payload = value.get("result")
        serialized = value.get("serialized")
        if not isinstance(payload, dict) or not isinstance(serialized, str):
            raise BenchmarkError("framework summary benchmark returned malformed output")
        if payload.get("resource_change_count") != workload_resource_count:
            raise BenchmarkError(
                "framework summary returned an unexpected resource count: "
                f"{payload.get('resource_change_count')} != {workload_resource_count}"
            )
        if framework_value is None:
            if "framework" in payload:
                raise BenchmarkError("framework summary unexpectedly included a catalog")
        else:
            framework_payload = payload.get("framework")
            if (
                not isinstance(framework_payload, dict)
                or framework_payload.get("name") != framework
            ):
                raise BenchmarkError(
                    "framework summary returned an unexpected framework: "
                    f"{framework_payload!r} != {framework!r}"
                )
            annotated = [
                *payload.get("changes", []),
                *payload.get("plan_findings", []),
            ]
            if not annotated or not all(
                isinstance(item.get("controls"), list) for item in annotated
            ):
                raise BenchmarkError("framework summary did not annotate every result entry")
        return _canonical_signature(
            {"framework": framework, "result": payload, "serialized": serialized}
        )

    # Establish output-size metadata before timing. The timed operation starts
    # at summary_to_dict, so fixture parsing and catalog loading are excluded.
    reference = operation()
    reference_signature = result_signature(reference)
    reference_payload = reference["result"]
    annotated_entries = [
        *reference_payload.get("changes", []),
        *reference_payload.get("plan_findings", []),
    ]
    control_annotation_count = sum(
        len(entry.get("controls", []))
        for entry in annotated_entries
        if isinstance(entry, dict)
    )

    warmup_results, measured_results, expected_signature = _run_repeated(
        operation,
        runs=runs,
        warmups=warmups,
        signature=result_signature,
    )
    if expected_signature != reference_signature:
        raise BenchmarkError("framework summary changed between setup and benchmark runs")
    measured_seconds = [item["seconds"] for item in measured_results]
    return {
        "case": CASE_FRAMEWORK_SUMMARY,
        "workload": {
            "fixture": _fixture_label(fixture.resolve()),
            "fixture_bytes": len(fixture_bytes),
            "fixture_resource_count": len(fixture_changes),
            "resource_multiplier": resource_multiplier,
            "resource_count": workload_resource_count,
            "framework": framework,
            "control_annotation_count": control_annotation_count,
            "serialized_output_bytes": len(reference["serialized"].encode("utf-8")),
        },
        "correctness_signature": expected_signature,
        "warmups": warmup_results,
        "runs": measured_results,
        "timing": _timing_summary(measured_seconds),
    }


def _project_scan_case(
    *,
    fixture: Path,
    runs: int,
    warmups: int,
    scan_file_count: int,
    framework: str,
    temp_root: Path | None,
) -> dict[str, Any]:
    from readtheplan.project_scan import scan_project

    try:
        fixture_bytes = fixture.read_bytes()
        fixture_data = json.loads(fixture_bytes)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise BenchmarkError(f"cannot load scan benchmark fixture {fixture}: {exc}") from exc
    if not isinstance(fixture_data, dict):
        raise BenchmarkError(f"scan benchmark fixture must be a JSON object: {fixture}")
    fixture_changes = fixture_data.get("resource_changes")
    if not isinstance(fixture_changes, list) or not fixture_changes:
        raise BenchmarkError(f"scan benchmark fixture has no resource_changes: {fixture}")

    framework_value = None if framework.casefold() == "none" else framework
    with tempfile.TemporaryDirectory(
        prefix="readtheplan-benchmark-",
        dir=temp_root,
    ) as temporary:
        scan_root = Path(temporary)
        # File creation is deliberately outside the timed operation: this case
        # measures discovery, bounded reads, and analysis of a multi-file tree.
        for index in range(scan_file_count):
            (scan_root / f"plan-{index:05d}.json").write_bytes(fixture_bytes)

        def operation() -> Any:
            return scan_project(
                scan_root,
                display_root="benchmark-project",
                framework=framework_value,
                max_files=scan_file_count,
            )

        expected_resource_count = len(fixture_changes) * scan_file_count

        def result_signature(payload: Any) -> str:
            if not isinstance(payload, dict):
                raise BenchmarkError("project scan benchmark did not return an object")
            if payload.get("discovered_file_count") != scan_file_count:
                raise BenchmarkError(
                    "project scan discovered an unexpected file count: "
                    f"{payload.get('discovered_file_count')} != {scan_file_count}"
                )
            if payload.get("scanned_file_count") != scan_file_count:
                raise BenchmarkError(
                    "project scan analyzed an unexpected file count: "
                    f"{payload.get('scanned_file_count')} != {scan_file_count}"
                )
            if payload.get("total_changes") != expected_resource_count:
                raise BenchmarkError(
                    "project scan returned an unexpected change count: "
                    f"{payload.get('total_changes')} != {expected_resource_count}"
                )
            # Include the normalized framework label even though scan_project
            # stores None for the ``none`` CLI spelling.
            return _canonical_signature({"framework": framework, "result": payload})

        warmup_results, measured_results, expected_signature = _run_repeated(
            operation,
            runs=runs,
            warmups=warmups,
            signature=result_signature,
        )

    measured_seconds = [item["seconds"] for item in measured_results]
    return {
        "case": CASE_PROJECT_SCAN,
        "workload": {
            "fixture": _fixture_label(fixture.resolve()),
            "fixture_bytes": len(fixture_bytes),
            "fixture_resource_count": len(fixture_changes),
            "scan_file_count": scan_file_count,
            "total_resource_changes": expected_resource_count,
            "total_input_bytes": len(fixture_bytes) * scan_file_count,
            "framework": framework,
        },
        "correctness_signature": expected_signature,
        "warmups": warmup_results,
        "runs": measured_results,
        "timing": _timing_summary(measured_seconds),
    }


def _project_discovery_limit_case(
    *,
    runs: int,
    warmups: int,
    discovery_file_count: int,
    discovery_max_files: int,
    temp_root: Path | None,
) -> dict[str, Any]:
    """Benchmark fail-fast discovery when a project exceeds its file limit."""
    from readtheplan.project_scan import ProjectScanError, discover_project_inputs

    if discovery_file_count <= discovery_max_files:
        raise BenchmarkError(
            "discovery_file_count must exceed discovery_max_files so the expected "
            "ProjectScanError is exercised"
        )

    with tempfile.TemporaryDirectory(
        prefix="readtheplan-discovery-benchmark-",
        dir=temp_root,
    ) as temporary:
        scan_root = Path(temporary)
        # Empty .tfstate names are recognized by their suffix. Creation is
        # deliberately setup: only fail-fast discovery is timed below.
        for index in range(discovery_file_count):
            (scan_root / f"state-{index:05d}.tfstate").write_bytes(b"")

        def operation() -> dict[str, str]:
            try:
                discover_project_inputs(scan_root, max_files=discovery_max_files)
            except ProjectScanError as exc:
                return {"status": "ProjectScanError", "error": str(exc)}
            raise BenchmarkError(
                "project discovery unexpectedly completed without the expected "
                "ProjectScanError"
            )

        def result_signature(result: Any) -> str:
            if not isinstance(result, dict) or result.get("status") != "ProjectScanError":
                raise BenchmarkError("project discovery returned an unexpected result")
            error = result.get("error")
            expected_phrase = f"more than {discovery_max_files} supported inputs"
            if not isinstance(error, str) or expected_phrase not in error:
                raise BenchmarkError(
                    "project discovery raised the wrong limit error: " f"{error!r}"
                )
            return _canonical_signature(
                {
                    "discovery_file_count": discovery_file_count,
                    "discovery_max_files": discovery_max_files,
                    "result": result,
                }
            )

        warmup_results, measured_results, expected_signature = _run_repeated(
            operation,
            runs=runs,
            warmups=warmups,
            signature=result_signature,
        )

    measured_seconds = [item["seconds"] for item in measured_results]
    return {
        "case": CASE_PROJECT_DISCOVERY_LIMIT,
        "workload": {
            "discovery_file_count": discovery_file_count,
            "discovery_max_files": discovery_max_files,
            "file_bytes": 0,
            "total_input_bytes": 0,
            "expected_result": "ProjectScanError",
            "expected_discovered_before_failure": discovery_max_files + 1,
        },
        "correctness_signature": expected_signature,
        "warmups": warmup_results,
        "runs": measured_results,
        "timing": _timing_summary(measured_seconds),
    }


def _kubernetes_controllers_case(
    *,
    runs: int,
    warmups: int,
    controller_multiplier: int,
) -> dict[str, Any]:
    """Benchmark nested Cluster API/Karpenter controller analysis in-process."""
    from readtheplan.adapters.kubernetes import KubernetesAdapter, parse_kubernetes_input

    fixture = DEFAULT_KUBERNETES_FIXTURE
    try:
        fixture_bytes = fixture.read_bytes()
        parsed = parse_kubernetes_input(fixture_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise BenchmarkError(f"cannot load Kubernetes benchmark fixture {fixture}: {exc}") from exc
    resources = parsed.get("resources")
    if not isinstance(resources, list) or not resources:
        raise BenchmarkError(f"Kubernetes benchmark fixture has no resources: {fixture}")

    fixture_resource_count = len(resources)
    parsed = copy.deepcopy(parsed)
    parsed["resources"] = [
        copy.deepcopy(resource)
        for _ in range(controller_multiplier)
        for resource in resources
    ]
    adapter = KubernetesAdapter()
    expected_resource_count = len(parsed["resources"])

    def operation() -> Any:
        return adapter.analyze(parsed, tool_name="Kubernetes")

    def result_signature(changes: Any) -> str:
        if not isinstance(changes, (list, tuple)):
            raise BenchmarkError("Kubernetes benchmark did not return a change sequence")
        if len(changes) != expected_resource_count:
            raise BenchmarkError(
                "Kubernetes benchmark returned an unexpected resource count: "
                f"{len(changes)} != {expected_resource_count}"
            )
        serialized = [change.to_dict() for change in changes]
        return _canonical_signature({"fixture": _fixture_label(fixture), "result": serialized})

    # Parsing YAML and constructing the adapter are setup. Only the nested
    # controller traversal and classification are included in measured calls.
    reference = operation()
    reference_signature = result_signature(reference)
    serialized_reference = [change.to_dict() for change in reference]
    risk_counts: dict[str, int] = {}
    for change in reference:
        risk_counts[change.risk] = risk_counts.get(change.risk, 0) + 1
    resource_type_counts = Counter(
        str(resource.get("kind", "<unknown>"))
        for resource in parsed["resources"]
        if isinstance(resource, dict)
    )

    warmup_results, measured_results, expected_signature = _run_repeated(
        operation,
        runs=runs,
        warmups=warmups,
        signature=result_signature,
    )
    if expected_signature != reference_signature:
        raise BenchmarkError("Kubernetes analysis changed between setup and benchmark runs")
    measured_seconds = [item["seconds"] for item in measured_results]
    return {
        "case": CASE_KUBERNETES_CONTROLLERS,
        "workload": {
            "fixture": _fixture_label(fixture.resolve()),
            "fixture_bytes": len(fixture_bytes),
            "fixture_manifest_count": fixture_resource_count,
            "controller_multiplier": controller_multiplier,
            "manifest_count": expected_resource_count,
            "max_nesting_depth": _max_nested_depth(parsed),
            "resource_types": sorted(resource_type_counts),
            "resource_type_counts": dict(sorted(resource_type_counts.items())),
            "serialized_output_bytes": len(
                json.dumps(
                    serialized_reference,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ),
        },
        "correctness_signature": expected_signature,
        "warmups": warmup_results,
        "runs": measured_results,
        "timing": _timing_summary(measured_seconds),
        "risk_counts": dict(sorted(risk_counts.items())),
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--case",
        choices=(
            CASE_LARGE_PLAN,
            CASE_PROJECT_SCAN,
            CASE_FRAMEWORK_SUMMARY,
            CASE_KUBERNETES_CONTROLLERS,
            CASE_PROJECT_DISCOVERY_LIMIT,
            CASE_ALL,
        ),
        default=CASE_ALL,
        help="Benchmark case to run (default: all).",
    )
    parser.add_argument(
        "--runs",
        type=_positive_int,
        default=5,
        help="Measured repetitions per case (default: 5).",
    )
    parser.add_argument(
        "--warmups",
        type=_nonnegative_int,
        default=1,
        help="Warmup repetitions excluded from timing summaries (default: 1).",
    )
    parser.add_argument(
        "--resource-multiplier",
        type=_positive_int,
        default=1,
        help=(
            "Repeat the large fixture resource_changes list for large-plan and "
            "framework-summary (default: 1)."
        ),
    )
    parser.add_argument(
        "--controller-multiplier",
        type=_positive_int,
        default=1,
        help="Repeat the Kubernetes controller fixture resources (default: 1).",
    )
    parser.add_argument(
        "--scan-file-count",
        type=_positive_int,
        default=20,
        help="Number of repeated fixture files in the project-scan case (default: 20).",
    )
    parser.add_argument(
        "--discovery-file-count",
        type=_positive_int,
        default=100,
        help=(
            "Number of empty recognized .tfstate files for project-discovery-limit "
            "(default: 100)."
        ),
    )
    parser.add_argument(
        "--discovery-max-files",
        type=_positive_int,
        default=10,
        help=(
            "Fail-fast discovery max_files limit for project-discovery-limit "
            "(default: 10)."
        ),
    )
    parser.add_argument(
        "--framework",
        default="soc2",
        help="Project-scan framework catalog, or 'none' to disable it (default: soc2).",
    )
    parser.add_argument(
        "--fixture",
        type=Path,
        default=DEFAULT_FIXTURE,
        help="Terraform plan JSON fixture (default: committed large platform fixture).",
    )
    parser.add_argument(
        "--temp-root",
        type=Path,
        help="Existing directory for temporary benchmark workloads (default: OS temp).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Also write the JSON result to this path.",
    )
    return parser


def run_benchmarks(args: argparse.Namespace) -> dict[str, Any]:
    fixture = args.fixture
    if not fixture.is_absolute():
        fixture = Path.cwd() / fixture
    fixture = fixture.resolve()
    temp_root = args.temp_root
    if temp_root is not None:
        if not temp_root.is_absolute():
            temp_root = Path.cwd() / temp_root
        temp_root = temp_root.resolve()
        if not temp_root.is_dir():
            raise BenchmarkError(f"temporary workload root does not exist: {temp_root}")
    cases: dict[str, Any] = {}
    fixture_cases = (CASE_LARGE_PLAN, CASE_PROJECT_SCAN, CASE_FRAMEWORK_SUMMARY, CASE_ALL)
    if args.case in fixture_cases and not fixture.is_file():
        raise BenchmarkError(f"benchmark fixture does not exist: {fixture}")

    if args.case in (CASE_LARGE_PLAN, CASE_ALL):
        cases[CASE_LARGE_PLAN] = _large_plan_case(
            fixture=fixture,
            runs=args.runs,
            warmups=args.warmups,
            resource_multiplier=args.resource_multiplier,
        )
    if args.case in (CASE_FRAMEWORK_SUMMARY, CASE_ALL):
        if args.framework.casefold() != "none":
            from readtheplan.controls import available_frameworks

            if args.framework not in available_frameworks():
                available = ", ".join(available_frameworks()) or "(none)"
                raise BenchmarkError(
                    f"unknown framework {args.framework!r}; available: {available}; "
                    "use --framework none to disable catalogs"
                )
        cases[CASE_FRAMEWORK_SUMMARY] = _framework_summary_case(
            fixture=fixture,
            runs=args.runs,
            warmups=args.warmups,
            framework=args.framework,
            resource_multiplier=args.resource_multiplier,
        )
    if args.case in (CASE_PROJECT_SCAN, CASE_ALL):
        if args.framework.casefold() != "none":
            from readtheplan.controls import available_frameworks

            if args.framework not in available_frameworks():
                available = ", ".join(available_frameworks()) or "(none)"
                raise BenchmarkError(
                    f"unknown framework {args.framework!r}; available: {available}; "
                    "use --framework none to disable catalogs"
                )
        cases[CASE_PROJECT_SCAN] = _project_scan_case(
            fixture=fixture,
            runs=args.runs,
            warmups=args.warmups,
            scan_file_count=args.scan_file_count,
            framework=args.framework,
            temp_root=temp_root,
        )
    if args.case in (CASE_KUBERNETES_CONTROLLERS, CASE_ALL):
        if not DEFAULT_KUBERNETES_FIXTURE.is_file():
            raise BenchmarkError(
                f"Kubernetes benchmark fixture does not exist: {DEFAULT_KUBERNETES_FIXTURE}"
            )
        cases[CASE_KUBERNETES_CONTROLLERS] = _kubernetes_controllers_case(
            runs=args.runs,
            warmups=args.warmups,
            controller_multiplier=args.controller_multiplier,
        )
    if args.case in (CASE_PROJECT_DISCOVERY_LIMIT, CASE_ALL):
        cases[CASE_PROJECT_DISCOVERY_LIMIT] = _project_discovery_limit_case(
            runs=args.runs,
            warmups=args.warmups,
            discovery_file_count=args.discovery_file_count,
            discovery_max_files=args.discovery_max_files,
            temp_root=temp_root,
        )
    return {
        "schema_version": 1,
        "runner": "benchmarks/performance.py",
        "configuration": {
            "case": args.case,
            "runs": args.runs,
            "warmups": args.warmups,
            "resource_multiplier": args.resource_multiplier,
            "controller_multiplier": args.controller_multiplier,
            "scan_file_count": args.scan_file_count,
            "discovery_file_count": args.discovery_file_count,
            "discovery_max_files": args.discovery_max_files,
            "temp_root": str(temp_root) if temp_root is not None else None,
            "framework": args.framework,
        },
        "metadata": _metadata(),
        "cases": cases,
    }


def main(argv: list[str] | None = None) -> int:
    # Make direct invocation from any working directory behave like invocation
    # from the repository root, while preserving an already configured path.
    source_root = str(REPOSITORY_ROOT / "src")
    if source_root not in sys.path:
        sys.path.insert(0, source_root)
    args = _parser().parse_args(argv)
    try:
        payload = run_benchmarks(args)
        encoded = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(encoded, encoding="utf-8", newline="\n")
        sys.stdout.write(encoded)
    except (BenchmarkError, OSError, ValueError) as exc:
        print(f"benchmark error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# readtheplan benchmarks

Source-derived Terraform plan JSON fixtures used to exercise readtheplan against larger and more varied infrastructure shapes than the unit tests.

These fixtures are anonymized plan JSON documents derived from public Terraform AWS examples. They are committed so the benchmark can run without cloud credentials, Terraform provider downloads, or live AWS access.

## Rerun

```bash
scripts/run-benchmarks.sh
```

The script regenerates every `analysis.md` file and refreshes `benchmarks/results.md` from the committed `plan.json` files.

## Performance runner

`performance.py` is a pure-standard-library, Windows-friendly runner for
repeatable before/after measurements. It analyzes the committed large plan
in-process, serializes a framework-annotated summary, scans a temporary
directory containing repeated copies of that plan, traverses a nested Cluster
API/Karpenter controller fixture in-process, and measures fail-fast project
discovery at a file limit. Setup (fixture loading, YAML/JSON parsing, catalog
loading, and temporary-file creation) is outside the timed region; each timed
run covers the application operation itself. Every warmup and measured run
records a monotonic-clock duration and a SHA-256 correctness signature. A
changed signature fails the run instead of allowing a faster but incorrect
result to look like an improvement.

```text
python benchmarks/performance.py --case all --runs 5 --warmups 1 --output performance.json
```

Useful controls:

- `--case large-plan|framework-summary|project-scan|kubernetes-controllers|project-discovery-limit|all`
  selects the user-facing workload.
- `--runs N` controls measured repetitions; `--warmups N` controls repetitions
  excluded from the timing summary.
- `--resource-multiplier N` repeats the large fixture's `resource_changes` in
  the analysis and framework-summary cases.
- `--controller-multiplier N` repeats the controller fixture manifests.
- `--scan-file-count N` controls how many copies are scanned.
- `--discovery-file-count N` controls how many empty recognized `.tfstate`
  files are created for the discovery-limit case (default: 100).
- `--discovery-max-files N` sets the discovery `max_files` limit (default: 10).
- `--temp-root PATH` uses an existing directory instead of the operating
  system's default temporary directory for scan/discovery workloads.
  The file count must exceed the limit so the expected `ProjectScanError` is
  exercised.
- `--framework soc2` selects the catalog for the project scan and
  `framework-summary` cases; use `--framework none` for a no-catalog/plain
  summary comparison.

`framework-summary` measures `summary_to_dict` control annotation plus compact
JSON serialization after loading the catalog and analyzing the fixture. The
`kubernetes-controllers` case uses the committed
`tests/fixtures/kubernetes_infra_controllers_risky.yml`; its parser and adapter
construction are setup, while nested controller classification is timed.

`project-discovery-limit` creates the requested empty `.tfstate` files before
timing and then measures `discover_project_inputs` until it raises the expected
file-limit `ProjectScanError`. The exception type/message is part of the
correctness signature, so a scan that silently completes or fails for another
reason cannot appear faster.

JSON includes per-run timings, median/min/max summaries, workload sizes, Python
and platform metadata, and the current git SHA plus tracked-worktree dirty state
when available. Keep results from the same machine/interpreter together when
comparing revisions; the checked-in `results.md` remains the fixture inventory,
not a timing baseline.
The latest measured optimization report is in
[`performance-results.md`](performance-results.md).

## Real-scan feedback

Use [docs/corpus/README.md](../docs/corpus/README.md) for the local
real-plan feedback loop. Raw real Terraform plan JSON stays private by default;
only synthetic, public-redacted, or minimized fixtures belong in this repo.

## Scope

- AWS only, matching the current rule catalog.
- Ten plans: small, medium, and one large mixed release.
- Rule gaps are documented in [follow-ups.md](follow-ups.md), not fixed here.

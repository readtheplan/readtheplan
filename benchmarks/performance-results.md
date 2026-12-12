# Local performance comparison

Compared the v0.5.1 source tree (703619b) with this patch on Windows using
CPython 3.13.13. Each tree ran in its own process with the same interpreter,
dependencies, benchmark runner and synthetic fixtures. Median elapsed time
excludes one warmup and includes five samples per workload. All five SHA-256
result signatures matched across revisions. These numbers describe this
machine and these inputs.

| Workload | v0.5.1 | With patch |
| --- | ---: | ---: |
| Large plan, 2,580 changes | 24.74 ms | 19.42 ms |
| SOC 2 summary and JSON, 2,580 changes | 32.71 ms | 22.22 ms |
| SOC 2 project scan, 20 files of 129 changes each | 4,147.92 ms | 295.62 ms |
| Kubernetes controllers, 520 manifests | 42.99 ms | 49.74 ms |
| Discovery limit of 10 in 1,000 files | 7.29 ms | 7.16 ms |

The repeated scan benefited most from sharing the embedded parser and
packaged catalog across files. The small controller run regressed. In a
second run in reverse order with 13 samples after three warmups, 1,950
manifests took 141.27 ms before and 130.78 ms after. Discovery in 3,000
files took 14.81 ms before and 10.41 ms after. Both signatures matched again.
Controller and discovery timings varied, so these measurements do not
establish a consistent speedup for either workload.

## Reproduce

Use this revision's runner in both checkouts, with the same Python environment
and the corresponding source tree first on the import path. Run each command
in a fresh process and compare the correctness_signature fields across trees.

    python benchmarks/performance.py --case all --runs 5 --warmups 1 --resource-multiplier 20 --controller-multiplier 40 --scan-file-count 20 --discovery-file-count 1000
    python benchmarks/performance.py --case kubernetes-controllers --runs 13 --warmups 3 --controller-multiplier 150
    python benchmarks/performance.py --case project-discovery-limit --runs 13 --warmups 3 --discovery-file-count 3000

# Windows local benchmarks

Baseline is the D: workspace at the start of this release pass, including prior local improvements. The same host and virtual environment were used. Results characterize these fixtures only.

| Workload | Before | After |
|---|---:|---:|
| Dashboard, 3 scans, cold / median / p95 | 101.22 / 3.23 / 4.69 ms | 19.27 / 2.81 / 3.11 ms |
| Dashboard, 5,000 scans, cold / median / p95 | 19.27 / 4.76 / 6.68 ms | 21.39 / 2.90 / 3.08 ms |
| Bundled Python example, median of three | 0.990 s | 0.894 s |
| 1,000 files, initial / two warm scans together | 1.706 / 2.709 s | 1.565 / 3.103 s |
| 6,000 files, initial / two full scans together | 6.185 / 12.586 s | 7.019 / 13.655 s |
| Full concurrent throughput, 12,000 files total | 953 files/s | 879 files/s |
| 3,000 origins, wall / CPU | 539 / 531 ms | 573 / 563 ms |
| 500 excerpts, wall / CPU | 118 / 109 ms | 91 / 94 ms |
| 3,000 findings, wall / CPU | 36 / 31 ms | 44 / 47 ms |
| Median Python peak working set, three processes | 127,234,048 B | 126,373,888 B |

## Method and interpretation

Dashboard timings use an in-process ASGI client and temporary SQLite. The first request is shown separately. Median and p95 use the last 30 of 32 requests. One repository holds three scans, then 25 repositories hold 5,000. Most repeat requests hit the one-second cache. Synchronous JSON logging for every read gave 6.96 / 8.10 ms medians in an intermediate run. Routine successful reads now log at debug level, keeping request IDs and logging errors, slow requests and writes at info.

Bandit and Ruff produced 32 raw and 24 merged sample findings on every measured run. Capacity runs used real Ruff 0.17.8 and generated short Python files with zero skipped and 1,000 parsed. Single values measure scan duration. Pairs include retrieval and use a shared temporary database. Warm repeats reuse eligible results. A separate post-change 6,000-file warm pair took 11.389 s. Full-pair throughput declined about 7.8%. Keep defaults unchanged. File enumeration now checks Windows reparse attributes. Disk load and repeated filesystem inspection are candidates for profiling, not established causes. The capacity measurements are individual trials.

The earlier 3.4% memory comparison measured 123,129,856 and 127,361,024 bytes in different runs. This pass alternated the pre-change and current stage benchmark three times each. Before values were 127,221,760, 127,557,632 and 127,234,048 bytes. After values were 127,258,624, 125,980,672 and 126,373,888. The median fell 0.68% in this comparison. This does not establish a fix for the older increase. The stage benchmark includes interpreter and library loading and excludes child analyzers. It cannot diagnose total scan memory or a leak.

## Reproduce

Use the same activated Python environment for both revisions. Run from the backend directory with no simultaneous tests. Repeat the last command for each size and mode.

~~~powershell
python history_bench.py
python sample_bench.py
python local_bench.py
$env:BENCH_FILES="1000"
$env:BENCH_MODE="auto"
python large_bench.py
$env:BENCH_FILES="6000"
$env:BENCH_MODE="full"
python large_bench.py
~~~

On Linux use `BENCH_FILES=6000 BENCH_MODE=full python large_bench.py`. The scripts use disposable inputs and leave default application limits unchanged.


## v0.6.0 local development measurements

Windows, Intel Core i3-1115G4, 8 GB installed, CPU only. The starting point for this comparison is the approved v0.5.0-rc.1 working tree. These are individual trials on a shared machine.

| Standard profile, 6,000 files | Single (s) | Two concurrent full scans (s) |
|---|---:|---:|
| Earlier historical reference | 6.185 | 12.586 |
| Previous release measurement | 7.019 | 13.655 |
| Fresh pre-change baseline | 9.691 | 19.929 |
| Integration | 7.595 | 10.949 |
| Final rerun | 9.078 | 13.28 |

The original 13.5% and 8.5% increases motivated inspection of Windows file enumeration. Reusing a single file metadata lookup retained regular-file, reparse-point and resolved-path checks. A 62-file comparison read the same 368,052 bytes. The two original timings were 37.78 and 26.17 ms, versus 29.05 and 21.44 ms after consolidation. This isolates one cost. It cannot explain all variability. The standard workload used Ruff 0.17.8, 1,000 parsed files per scan and no skips. Keep limits unchanged.

### Quantum-only measurements

| Trial | Files per job | Mode | Wall s | CPU s | Peak MiB |
|---|---:|---|---:|---:|---:|
| 1 | 1000 | cold | 1.256 | 1.000 | 181.8 |
| 1 | 1000 | warm | 1.075 | 0.812 | 182.9 |
| 1 | 1000 | pair | 2.070 | 2.328 | 184.9 |
| 1 | 6000 | cold | 6.981 | 6.297 | 186.0 |
| 1 | 6000 | warm | 6.381 | 5.672 | 191.1 |
| 1 | 6000 | pair | 10.052 | 15.156 | 195.7 |
| 2 | 1000 | cold | 1.523 | 1.312 | 181.5 |
| 2 | 1000 | warm | 1.430 | 1.094 | 182.6 |
| 2 | 1000 | pair | 1.815 | 2.078 | 185.0 |
| 2 | 6000 | cold | 7.488 | 6.719 | 185.7 |
| 2 | 6000 | warm | 5.915 | 5.312 | 190.7 |
| 2 | 6000 | pair | 9.115 | 13.062 | 194.7 |

Each size uses a new Python process and SQLite database. One in every 100 small Python files contains a hash call. Pair rows measure two simultaneous warm scans together. The harness asserts every eligible file was reused on warm runs, including files without observations. Ingestion and hashing still run. CPU seconds cover the Python process. Peak is the cumulative Windows process working set high water mark, excluding the browser and other processes. No pre-change quantum analyzer existed. Large files, dense inventories and complex lockfiles need separate measurements.

To repeat, run `large_bench.py` with `BENCH_MODE=full`, then `quantum_bench.py 1000` and `quantum_bench.py 6000` from the backend directory using Python. See [testing](TESTING.md).


## Final Windows hardening measurements

Three 6,000-file trials per column on the same Intel Core i3-1115G4 with 8 GB RAM. Each cell shows median (minimum to maximum). Pairs report elapsed seconds to complete both jobs. Standard uses Ruff and 1,000 parsed files per job. Quantum uses one hash call per 100 files. Each warm run reuses all 6,000 candidate hashes. Negative percentages indicate a reduction. Memory is cumulative Python process peak, unlike the separate sampled process-tree check.

| Workload | Prior report | Before fixes | After fixes | Median change vs fresh baseline |
|---|---:|---:|---:|---:|
| Standard full | 9.078 | 7.845 (7.045 to 9.190) | 5.494 (5.145 to 5.683) | -30.0% |
| Standard pair | 13.28 | 12.763 (11.664 to 13.597) | 8.824 (8.625 to 9.701) | -30.9% |
| Quantum cold | 7.488 | 8.525 (7.679 to 16.536) | 5.422 (5.341 to 9.748) | -36.4% |
| Quantum cached | 5.915 | 8.618 (7.553 to 9.307) | 5.192 (4.140 to 7.947) | -39.8% |
| Quantum cached pair | 9.115 | 11.833 (11.659 to 13.133) | 8.226 (7.127 to 13.259) | -30.5% |
| Peak MiB | 195 | 195.801 (193.617 to 196.859) | 195.555 (194.801 to 196.234) | -0.1% |

The initial mixed-load benchmark invalidated its cache during source edits and is excluded from the paired table. Later runs used a frozen copy of the pre-change source. The third post-change inventory run returned an early 404 as recovery began the job. That incomplete trial was replaced in full after fixing the benchmark wait. The replacement overlapped other tests. The first two successful post-change runs preceded the final metadata-only correction. Working paths differed in length and disk and CPU activity varied. These are local observations, not controlled causal effects.

The previous 13.5% single and 8.5% pair regressions were relative to 6.185 and 12.586 seconds. Current standard medians are below both historical reference times. Profiling showed time in reads, Windows path resolution and metadata calls. The fix sizes the local read to the already checked file size plus one and rejects size drift. Inventory avoids an extra stat and verifies the bytes against the ingestion digest. No configured limit was increased.

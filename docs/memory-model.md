# Bounded-memory model

The toolkit promises that resident memory does not grow with the size of the
dataset. This document states the bound precisely, explains how it is achieved
and shows the measurements that back it.

## The problem

Aggregating `hash → frequency` records naively needs one dictionary entry per
distinct digest. A dataset with 50 million distinct digests would need several
gigabytes for the dictionary alone, regardless of how the file is read.

## The design

Two mechanisms bound memory: a **spill buffer** for aggregation and **fixed-size
sketches** for statistics.

### 1. Aggregation with external merge sort

```
add(key, count):
    buffer[key] = (total + count, records + 1)   # records = source records for key
    if len(buffer) >= max_memory_keys:
        write sorted(buffer.items()) to run-<run>-000NNN.tsv  # key<TAB>total<TAB>records
        buffer.clear()

finish():
    if runs:
        write the remaining buffer as a final run
        yield k-way merge of all runs, summing total and records per key
    else:
        yield sorted(buffer)
```

* Resident memory: `O(max_memory_keys)` entries of `(key, total, records)`.
* Disk: one sorted text run per spill, `O(source records)` at worst, deleted when the
  aggregator closes. Each run's files carry a per-run token
  (`run-<pid>-<nonce>-000001.tsv`), so two processes can share `--temp-dir`
  without overwriting each other's spills.
* Merge: `heapq.merge` over one reader per run, so only `O(fan_in)` records are
  resident at any moment. When the number of runs exceeds `--merge-fan-in`,
  extra merge rounds reduce it before the final pass.

Run files and the directory this tool creates are private: mode `0600` for
files, `0700` for directories. Each run also writes an `owner-<run>.json` marker
naming its process; on start-up a run deletes the spill files of markers whose
process is gone, so a `SIGKILL`ed run cannot leave digests behind forever. Files
from versions that predate the markers are only reclaimed once they are an hour
old, because they carry no proof of ownership.

Because merging only ever *sums* counts for equal keys, the result is exactly the
same as the in-memory result. This equality is asserted in
`tests/test_aggregator.py` (caps 1, 2, 7, 64, 10 000) and
`tests/test_integration.py` (caps 250, 500, 50 000 on 20 000 digests).

Each run line also carries the number of source records that collapsed into the
key. Summing that column during the merge yields exact `duplicate_groups` (keys
with two or more records) and `duplicate_events` (records beyond the first)
without a resident set of keys. The previous implementation kept every
duplicated key in memory, so the bound did not hold for heavily duplicated
inputs; `tests/test_bounded_processing.py` pins the bounded behaviour.


### 2. Fixed-size statistics

The statistics accumulator never stores per-key data beyond the top-K heap:

| Structure | Size |
| --- | --- |
| Totals (`unique`, `sum`, `sum of squares`, `min`, `max`) | `O(1)` |
| Count-frequency table (`count value → number of keys`) | `O(distinct count values)`, capped by `--max-distinct-counts` |
| Log histogram (`floor(log2(count))` buckets) | `O(histogram bins)`, capped by `--histogram-bins` (≤ 64) |
| Top-K heap | `O(--top-k)` |

The count-frequency table is what makes median, Gini, entropy and HHI **exact**:
they depend only on how many keys share each count, not on which keys they are.
For real-world frequency data the number of distinct count values is small (the
demo dataset has 303 distinct values across 25 000 digests). If a dataset exceeds
`--max-distinct-counts`, the table is dropped and the report switches to
`distribution_detail: "coarse"`, where quantiles are interpolated from the log
histogram and Gini/entropy/HHI are reported as `null` rather than guessed.

### Total bound

```
resident memory  =  O(max_memory_keys)  +  O(max_distinct_counts)
                    + O(histogram_bins) + O(top_k) + O(number of spill runs)
```

The buffer, statistics and top-K terms do not depend on file size, line count or
line length. The spill-run term is bounded by `ceil(source records / max_memory_keys)`, because
a key that returns after a spill is written again;
it is the list of run-file paths the merge still has to read, and it is the only
term that grows with the dataset. Line length is bounded separately by
`--max-line-bytes`, and the reader never holds more than one line plus the drain
chunk.

## Measurements

Environment: CPython 3.13.15, Linux, `make demo` workload — two files (colon and
CSV), 54 000 accepted records, 25 000 unique digests, 1 018 460 observations,
2.4 MB of input, 1 162 malformed lines.

| `--max-memory-keys` | Peak resident buffer | Spill runs | Merge rounds | Bytes spilled | Peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 500 | 500 | 108 | 1 | 4.8 MB | 24.6 MiB |
| 100 000 | 25 000 | 0 | 0 | 0 | 27.7 MiB |

Identical in both runs: `unique_hashes` (25 000), `total_observations`
(1 018 460) and the entire `frequency` block, including median, p95, Gini,
entropy, HHI and the histogram.

The 500-key run writes 108 spill files to a private temporary directory and
merges them, at most 32 at a time, in two passes (32-way fan-in), yet still reports the same statistics
as the run that holds every key in memory.

Reproduce with:

```console
$ make demo
```

## Scaling expectations

For a dataset with `U` distinct digests and `N` records:

| Quantity | Growth |
| --- | --- |
| Wall-clock time | `O(N)` parse + `O(U log U)` spill sort + `O(U log fan_in)` merge |
| Resident memory | constant in `U` and `N` |
| Disk (temporary) | `O(N)` bytes of run files at worst, removed on completion |

Choosing `--max-memory-keys` trades spill volume against resident memory: larger
buffers mean fewer runs and less merge work; smaller buffers prove the bound on
modest hardware. A reasonable default for a laptop is 50 000 – 500 000 keys.

## Failure modes and limits

* **Disk exhaustion**: spill runs need free space of up to about twice the run-file
  encoding of the records spilled (≈ 50 bytes per digest per run it appears in). A full disk raises an
  `OSError` and the run aborts with exit code `1`; run files are cleaned up by
  `close()` on the normal and error paths. `close()` is idempotent and tolerates a
  temp directory already removed by an external actor, so cleanup never masks the
  run result or the original exception.
* **Merge depth**: with `--merge-fan-in 2` and many runs, merge rounds grow
  logarithmically; each round is still bounded in memory.
* **Coarse statistics**: exceeding `--max-distinct-counts` degrades quantile
  accuracy to the histogram bucket width and nulls Gini/entropy/HHI. The report
  always states which mode was used.
* **Peak RSS measurement**: `peak_rss_bytes` uses `resource.getrusage` and is
  unavailable on platforms without it (reported as `null`, rendered as
  `unavailable`). It is suppressed entirely under `--deterministic`.

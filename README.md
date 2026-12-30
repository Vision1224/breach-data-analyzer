# breach-data-analyzer

Privacy-preserving, offline analysis toolkit for **synthetic** hash-frequency datasets.

`breach-data-analyzer` reads `hash → frequency` records, aggregates duplicates in
bounded memory, classifies every malformed line, computes distribution statistics
and emits JSON, plain-text and Markdown reports. It runs on the Python standard
library alone and never touches the network.

[![CI](https://github.com/Vision1224/breach-data-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/Vision1224/breach-data-analyzer/actions/workflows/ci.yml)

```console
$ breach-analyzer generate --out data.txt --unique 25000 --observations 500000 --seed 20260101
$ breach-analyzer analyze data.txt --max-memory-keys 500 --report-dir reports/
```

---

## Scope and ethics (read this first)

This project exists to demonstrate **data-engineering technique**, not to enable
harm. Its boundaries are enforced in code, not only in prose:

| Boundary | How it is enforced |
| --- | --- |
| Synthetic data only | The bundled generator is the only supported source of input; every fixture is fabricated. |
| No plaintext secrets | The parser accepts only well-formed hex digests. Non-hex tokens are counted and discarded, and never stored, logged or echoed. A password sitting in the frequency field (`<digest>:<password>`, the shape of a cracked list) is caught the same way. |
| No brute force | There is no wordlist, no digest resolver and no cracking helper anywhere in the package (asserted by a test). |
| No external lookups | No networking module is imported by the package (asserted by a test); the privacy block of every report states `external_lookups_performed: 0`. |
| No account identification | The toolkit only ever handles digests and integer counts. There is no identity, email or username field. |
| No silent ingestion of real dumps | If more than `--max-plaintext-ratio` (default 25 %) of a file's non-blank lines look like plaintext secrets, that file is **refused** with exit code `3` and named in the message. Cracked lists (`<digest>:<password>`), `email:password` combo lists and lists of all-digit passwords read as counts all count toward the refusal. |

See [docs/ethics.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/docs/ethics.md) and [SECURITY.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/SECURITY.md).

## What it does

| Capability | Implementation |
| --- | --- |
| Streaming parsing | Line-at-a-time reader with a hard `--max-line-bytes` bound; gzip inputs are decompressed on the fly. |
| Format handling | Auto-detects `hash:count`, `hash<tab or space>count`, `hash,count` and bare-hash files. |
| Duplicate aggregation | Within-file, across-file and across-spill-run aggregation, verified to be identical in every configuration. |
| Bounded memory | Resident dictionary capped by `--max-memory-keys`; overflow is sorted and spilled to run files, then k-way merged (with multi-round merging for large fan-in). |
| Frequency statistics | min, median, p90/p95/p99, mean, standard deviation, coefficient of variation, Gini, Shannon entropy, effective unique keys, HHI, top-K share and a log-scale histogram. |
| Malformed-record detection | 14 stable reason codes with per-file counts and bounded line-number evidence (no raw content). |
| Reporting | Canonical JSON (schema 1.0), aligned plain text, and Markdown — all rendered from one report dictionary. |
| Reproducibility | Seeded generator, `--deterministic` reports, SHA-256 of every input stream, regenerable fixtures and examples. |

## Install

No runtime dependencies. Python 3.9 – 3.13.

```console
$ git clone https://github.com/Vision1224/breach-data-analyzer.git
$ cd breach-data-analyzer
$ python -m venv .venv && . .venv/bin/activate
$ pip install -e ".[dev]"
```

Or without installing (the package works straight from `src/`):

```console
$ PYTHONPATH=src python -m breach_analyzer version
```

## Quickstart

```console
# 1. Fabricate a dataset: 25 000 digests, 500 000 observations, 8 % duplicate
#    records, 2 % malformed records, 0.5 % password-shaped decoys.
$ breach-analyzer generate --out demo/output/dataset.txt \
    --seed 20260101 --unique 25000 --observations 500000 \
    --duplicate-rate 0.08 --malformed-rate 0.02 --plaintext-rate 0.005 \
    --distribution lognormal

# 2. Analyse it with a 500-key resident buffer, writing all three report formats.
$ breach-analyzer analyze demo/output/dataset.txt \
    --max-memory-keys 500 --report-dir demo/output/reports

# 3. Validate the JSON report against the published schema.
$ breach-analyzer validate-report demo/output/reports/report.json
OK demo/output/reports/report.json conforms to .../report.schema.json (schema 1.0)
```

A complete, self-checking demonstration (generation → bounded analysis → schema
validation) runs from a checkout in about a second:

```console
$ make demo
```

## Sample output

Trimmed from [`docs/examples/report-duplicates.txt`](https://github.com/Vision1224/breach-data-analyzer/blob/main/docs/examples/report-duplicates.txt),
which aggregates three fixtures (one file plus two overlapping files):

```text
==============================================================================
 BREACH-DATA-ANALYZER  ·  OFFLINE HASH-FREQUENCY REPORT
 tool 1.0.1  ·  schema 1.0
==============================================================================
generated .................................... suppressed (deterministic mode)
inputs .................................................... 3 file(s), 1.0 KiB

INPUTS
------------------------------------------------------------------------------
  path                                    size  format       records    bad
  fixtures/duplicates.txt                688 B  colon             16      0
  fixtures/overlap_a.txt                 172 B  colon              4      0
  fixtures/overlap_b.txt                 172 B  colon              4      0

AGGREGATION  (bounded memory, external merge)
------------------------------------------------------------------------------
  unique hashes ........................................................... 10
  total observations ...................................................... 90
  duplicate records ................................... 14 (58.33% of records)
  observations per digest ................................................ 9
  duplicate merge events .................................................. 14
  spill runs ............................................................... 0
  resident buffer cap .................................. 50,000 keys (peak 10)

FREQUENCY DISTRIBUTION
------------------------------------------------------------------------------
  min / median / mean .............................................. 1 / 6 / 9
  gini .............................................................. 0.3978
  shannon entropy ................................................ 2.9206 bits
  effective unique keys ................................................. 7.57
  HHI (0-10000) .................................................... 1,511.1111
  histogram
                         1        1  #############
                       4-7        2  ###########################
                     16-31        3  ########################################
  most frequent digests (masked)
      1. 31864f…               18  20.00%
      2. 339b48…               17  18.89%

PRIVACY
------------------------------------------------------------------------------
  validation mode .............................................. strict-hashes
  plaintext candidates rejected ............................................ 0
  external lookups ......................................................... 0
  network access ........................................ none (fully offline)
```

## Bounded memory, measured

`--max-memory-keys` caps the resident aggregation dictionary. When it fills, the
buffer is sorted and written to a run file; the final result comes from a k-way
merge of the runs. Resident memory is therefore `O(max-memory-keys)` while disk
usage is `O(source records)` at worst and is cleaned up automatically.

Measured on the demo workload (2 files, 54 000 records, 25 000 unique digests,
1 018 460 observations, 2.4 MB of input) on CPython 3.13 / Linux:

| Configuration | Peak resident buffer | Spill runs | Merge rounds | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `--max-memory-keys 500` | 500 | 108 | 1 | 24.6 MiB |
| `--max-memory-keys 100000` | 25 000 | 0 | 0 | 27.7 MiB |

The frequency statistics, unique count and observation totals are **identical**
in both runs — spilling changes resource usage, never results. The demo asserts
this on every invocation, and `tests/test_integration.py` repeats it on a
20 000-digest dataset with caps of 250, 500 and 50 000.

Details, including the memory-bound derivation: [docs/memory-model.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/docs/memory-model.md).

## Command-line reference

```
breach-analyzer <command> [options]

  analyze          analyse one or more dataset files
  generate         write a reproducible synthetic dataset
  validate-report  validate a JSON report against the published schema
  version          print version and environment information
```

Frequently used `analyze` options (full list in [docs/usage.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/docs/usage.md)):

| Option | Default | Purpose |
| --- | --- | --- |
| `--input-format` | `auto` | `auto`, `colon`, `whitespace`, `csv`, `plain` |
| `--report-format` | `text` | `text`, `json`, `markdown` |
| `--report-dir DIR` | – | write `report.json`, `report.txt`, `report.md` |
| `--max-memory-keys N` | `50000` | resident aggregation cap |
| `--merge-fan-in N` | `32` | runs merged per pass |
| `--top-k N` | `10` | most frequent digests to report |
| `--max-line-bytes N` | `4096` | hard per-line bound |
| `--strict-hashes` / `--no-strict-hashes` | on | strict: known digest lengths only. permissive: any hex key of 8+ characters. non-hex tokens are rejected either way |
| `--include-full-hashes` | off | disable digest masking |
| `--max-malformed-ratio F` | `0.5` | malformed share that flips the verdict to FAIL |
| `--max-plaintext-ratio F` | `0.25` | plaintext share of a file's non-blank lines that triggers refusal |
| `--deterministic` | off | omit timestamps/durations/RSS for byte-stable output |

Exit codes: `0` success, `1` configuration or input error, `2` malformed
threshold exceeded, `3` input refused by the privacy guard, `4` report
validation failure.

## Report contract

Reports are versioned documents (`schema_version: "1.0"`) with ten top-level
sections: `schema_version`, `tool`, `run`, `inputs`, `parsing`, `aggregation`,
`frequency`, `privacy`, `status`, `warnings`.

* Machine-readable schema: [`src/breach_analyzer/schemas/report.schema.json`](https://github.com/Vision1224/breach-data-analyzer/blob/main/src/breach_analyzer/schemas/report.schema.json)
* Field-by-field reference: [docs/report-schema.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/docs/report-schema.md)
* Reference artifacts: [`docs/examples/`](https://github.com/Vision1224/breach-data-analyzer/tree/main/docs/examples)

`breach-analyzer validate-report` enforces the schema using a dependency-free
validator, so a report can be checked in any environment that can run the tool.

## Malformed records

Every rejected line is classified with one of fourteen stable reason codes
(`empty_line`, `missing_count`, `non_integer_count`, `negative_count`,
`zero_count`, `count_too_large`, `too_many_fields`, `invalid_hash_length`,
`invalid_hash_charset`, `plaintext_suspected`, `line_too_long`,
`invalid_encoding`, `binary_content`, `unsupported_format`).

Counts are reported per file and in aggregate; up to `--issues-limit` individual
records are retained with **line number and reason only** — never the content.
Full table: [docs/formats.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/docs/formats.md).

A cracked-password list puts the password where the frequency belongs
(`<digest>:<password>`). Such a line is `plaintext_suspected`, not
`non_integer_count`, so it counts toward `--max-plaintext-ratio`; the same
applies to a password in an extra field (`<digest>:<password>:<extra>`) and to
the tab, space and comma layouts. A field that is a broken number (`12a`, `1.5`,
`0x10`) stays `non_integer_count`, a signed one (`-3`) stays `negative_count`,
and an all-hexadecimal field is treated as digest-shaped material rather than a
password. A line longer than `--max-line-bytes` cannot be inspected, so it is
counted as a plaintext candidate while keeping the `line_too_long` reason code.

### All-digit passwords read as counts

`<digest>:123456` is a valid frequency line and a cracked password line at the
same time. The value is a decimal integer, so no single line gives it away, and
the tool has no way to tell: **a numeric password and a count are the same bytes.**
Any statement about them is a guess about shape, and the guard makes that guess
only from evidence a real frequency column does not show — never from digit
length, because a top-300 export legitimately holds counts in the millions.

A file is refused (exit `3`, named in the message, no value echoed) when at least
five records were accepted and either of these holds:

* more than 25 % of the counts are well-known PIN or date shapes of four to ten
  digits: repeated digits (`1111`, `111111`), counting runs up or down (`1234`,
  `654321`, `1234567890`), a repeated block (`19871987`) or a date (`20012002`);
* more than 40 % of the records repeat one of at least two four- to ten-digit
  values, each on three or more *different* digests — the shape of a PIN list that
  reuses a few passwords. A repeat on the same digest (the same export given
  twice) is not evidence.

Leading zeros are not evidence on their own: zero-padded counts (`000005`) are a
normal export format. They matter only when the padded value is itself a PIN shape
or repeats. The check runs on each file and again on all inputs together, so a
cracked dump split into many small files is still refused; the message names the
files that contributed and nothing else.

What it catches: reused PINs, PIN and date shapes, and cracked lists split across
many small files. The count is judged **as written**, so padding cannot hide a
PIN: `0911` is a four-digit date and `0000` is a four-digit PIN, while the
ordinary padded counts `000005` and `000120` still run.

What it can miss: a list of arbitrary numeric passwords where each value appears
only once or twice, a PIN-shaped share under 25 %, a repeated-value share under
40 %, files with fewer than five accepted records, and a single non-pattern value
repeated on every line (indistinguishable from a flat export where every digest
has the same count). Three gaps are worth stating plainly:

* a 3-digit PIN (`911`) and an 11- to 12-digit one (`12345678901`) fall outside
  the four-to-ten-digit window, so they are never PIN shapes;
* a few tiny PIN files next to a very large clean file stay under both shares,
  because the clean records dominate the combined totals;
* a padded PIN whose written form and value both match no shape (`004821` is a
  padded `4821`, `00911` a padded `911`) is only caught when it repeats —
  zero-padded PINs that do show a shape (`0911`, `0000`, `001234`) are refused.

What it can refuse by mistake: a synthetic export whose counts are rounded into a
few buckets (`1000`, `5000`, `10000`) or otherwise repeat one of a handful of
values on many digests.

`--no-fail-on-unsafe` overrides the refusal. The run then analyses the counts as
data and records the signal in `warnings`, so the decision stays visible.

## Architecture

```text
                    ┌──────────────┐
   dataset files ──▶│ parsing.py   │  bounded line reader, format detection,
   (*.txt, *.gz)    │              │  hash validation, malformed classification
                    └──────┬───────┘
                           │ (key, count)
                    ┌──────▼───────┐      spill runs (sorted)
                    │aggregator.py │◀──────────────────────┐
                    │ bounded dict │  external merge sort  │
                    └──────┬───────┘───────────────────────┘
                           │ (key, total) sorted
                    ┌──────▼───────┐
                    │  stats.py    │  exact totals, count-frequency table,
                    │              │  log histogram, bounded top-K
                    └──────┬───────┘
                    ┌──────▼───────┐
                    │reporting.py  │  JSON / text / Markdown from one dict
                    └──────┬───────┘
                    ┌──────▼───────┐
                    │ schema.py    │  report validation
                    └──────────────┘
```

| Module | Responsibility |
| --- | --- |
| `privacy.py` | digest classification, masking, plaintext heuristics |
| `parsing.py` | streaming parser, formats, malformed reason codes |
| `aggregator.py` | bounded aggregation, spill files, k-way merge |
| `stats.py` | quantiles, Gini, entropy, HHI, histogram, top-K |
| `analysis.py` | pipeline orchestration and privacy enforcement |
| `reporting.py` | report assembly and three renderers |
| `schema.py` | dependency-free JSON Schema subset validator |
| `generator.py` | seeded synthetic dataset generator |
| `memory.py` | RSS measurement helpers |
| `cli.py` | argument parsing, exit codes, report routing |

More detail: [docs/architecture.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/docs/architecture.md).

## Tests

```console
$ python -m pytest            # the whole suite
$ python -m pytest --cov=breach_analyzer --cov-report=term-missing
```

Coverage of the suite:

* **Positive paths** — every input format, gzip, multi-file runs, every statistic.
* **Negative paths** — each malformed reason code, invalid options, missing files.
* **Failure paths** — privacy refusal, threshold breach, schema violations, bad CLI usage.
* **Invariants** — spilled and in-memory runs agree; deterministic reports are byte-identical;
  resident buffer never exceeds the cap; the package imports no networking module.

## Reproducibility

```console
$ make fixtures   # regenerate fixtures/ byte-for-byte
$ make examples   # regenerate docs/examples/ byte-for-byte
$ git diff --exit-code
```

Both scripts are deterministic; CI fails if regenerating them changes a tracked
file. `--deterministic` reports exclude timestamps, durations, RSS and runtime
details, so two runs on the same inputs produce identical bytes.

## Documentation

| Document | Contents |
| --- | --- |
| [docs/usage.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/docs/usage.md) | full CLI reference, recipes, exit codes |
| [docs/formats.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/docs/formats.md) | input layouts, malformed reason codes, parsing rules |
| [docs/memory-model.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/docs/memory-model.md) | bounded-memory design and measurements |
| [docs/report-schema.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/docs/report-schema.md) | every report field |
| [docs/architecture.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/docs/architecture.md) | module map, data flow, design decisions |
| [docs/ethics.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/docs/ethics.md) | privacy scope and responsible-use statement |
| [fixtures/README.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/fixtures/README.md) | what each synthetic fixture exercises |
| [CHANGELOG.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/CHANGELOG.md) | release history |
| [CONTRIBUTING.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/CONTRIBUTING.md) | development workflow |
| [SECURITY.md](https://github.com/Vision1224/breach-data-analyzer/blob/main/SECURITY.md) | security model and reporting |

## Non-goals

* Resolving digests, matching against real breaches, or inferring identities.
* Parsing arbitrary breach-dump schemas (emails, salts, usernames). Only
  `digest → frequency` records are in scope, and only synthetic ones.
* Distributed or GPU acceleration. This is a single-process, deterministic tool.
* Serving data over a network. Every report is a local file or stdout.

## License

MIT — see [LICENSE](https://github.com/Vision1224/breach-data-analyzer/blob/main/LICENSE).

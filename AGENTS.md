# Repository guide for AI agents

## What this repository is

`breach-data-analyzer` is a zero-dependency Python toolkit that analyses
**synthetic** hash-frequency datasets offline: streaming parsing, bounded-memory
duplicate aggregation, frequency statistics, malformed-record classification and
JSON/text/Markdown reporting.

Hard scope limits (do not violate, do not weaken the tests that enforce them):

* No network access, no breach-database lookups, no digest resolution, no
  cracking, no account identification.
* Synthetic data only. Never commit dataset artifacts or credential material.
* Digests stay masked in reports unless the user explicitly asks for
  `--include-full-hashes`.
* Non-hexadecimal tokens are never aggregation keys, in any mode. Do not
  reintroduce a flag that relaxes this: `privacy.plaintext_tokens_aggregated`
  is pinned to `false` and `tests/test_review_regressions.py` enforces it.
* The all-digit password check (`analysis._count_shape_signals`) must never use
  digit length as evidence. It refuses on PIN/date shapes above 25 % of records or
  on repeated four- to ten-digit values above 40 % of records, so real exports
  with large, distinct or zero-padded counts keep running. Thresholds and the
  documented limits live in README ("All-digit passwords read as counts").
* Every field is checked for plaintext, including the frequency. A cracked
  list (`<digest>:<password>`) must stay `plaintext_suspected` and count
  toward `--max-plaintext-ratio`; `tests/test_cracked_list_guard.py` enforces
  it for the colon, tab, space and comma layouts.
* The plaintext ratio divides by non-blank lines and is applied per input file,
  so padding with blank lines or prefixing a clean file cannot hide a cracked one.
  A numeric password list (`<digest>:123456`) is caught by the count-shape guard
  on each file and on all inputs together; `tests/test_review_round2_regressions.py`
  and `tests/test_review_round3_regressions.py` pin it.
* Spill run files are private (`0600` in a `0700` directory), carry a per-run
  token, and are reclaimed by the next run when their owner marker is dead. Never
  widen those permissions or reuse fixed run-file names.

## Layout

```
src/breach_analyzer/   package (privacy, parsing, aggregator, stats, reporting,
                       schema, generator, memory, analysis, cli)
src/breach_analyzer/schemas/report.schema.json   report contract
tests/                 395 pytest tests (unit → CLI in-process → CLI subprocess →
                       integration), 97 % combined coverage
fixtures/              committed synthetic fixtures (regenerable)
docs/                  usage, formats, memory model, report schema, architecture,
                       ethics, examples/
scripts/               make_fixtures.py, make_examples.py, demo.py
```

## CI conventions (EES #3)

`.github/workflows/ci.yml` must stay pinned and bounded: every `uses:` refers to
a full 40-character commit SHA, each job declares `timeout-minutes`, checkout
runs with `persist-credentials: false`, permissions are `contents: read`, and the
only triggers are `pull_request` and `push` to `main`. `tests/test_review_regressions.py`
asserts all of this, so a mutable tag such as `@v4` fails the suite.

## Commands

```console
$ python -m pytest                     # full suite, ~3 s
$ python -m pytest -q tests/test_cli.py
$ make fixtures && make examples       # regenerate deterministic artifacts
$ git diff --exit-code                 # must be clean after regeneration
$ make demo                            # end-to-end bounded-memory demonstration
$ PYTHONPATH=src python -m breach_analyzer analyze fixtures/small.txt --quiet
```

## Invariants to preserve

1. **Spilled and in-memory aggregation produce identical results.** Any change to
   `aggregator.py` must keep `tests/test_aggregator.py` and
   `tests/test_integration.py` green.
2. **`peak_buffer_entries ≤ memory_bound_entries`** always holds.
3. **Reports validate** against `schemas/report.schema.json`; field changes need
   schema + docs + examples updates and a `schema_version` bump if not additive.
4. **Deterministic mode is byte-stable**: no timestamps, durations, RSS or runtime
   details may leak into the report.
5. **Fixtures and examples are byte-reproducible** from their scripts.
6. **Python 3.9 compatibility**: no `match`, no `X | Y` runtime annotations, no
   `tomllib`; use `from __future__ import annotations`.

## Conventions

* Standard library only at runtime; `pytest`/`pytest-cov` for dev.
* Type hints everywhere; docstrings explain intent, not mechanics.
* Reason codes and report field names are public API — additive changes only
  without a schema bump.

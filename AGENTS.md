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

## Layout

```
src/breach_analyzer/   package (privacy, parsing, aggregator, stats, reporting,
                       schema, generator, memory, analysis, cli)
src/breach_analyzer/schemas/report.schema.json   report contract
tests/                 215 pytest tests (unit → CLI in-process → CLI subprocess →
                       integration), 96 % statement coverage
fixtures/              committed synthetic fixtures (regenerable)
docs/                  usage, formats, memory model, report schema, architecture,
                       ethics, examples/
scripts/               make_fixtures.py, make_examples.py, demo.py
```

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

# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] - review corrections

Corrections for the independent review of revision `29006cd`.

### Security

* **Removed the `--allow-plaintext-aggregation` escape hatch.** With
  `--no-strict-hashes` it let non-hexadecimal tokens become aggregation keys, so
  plaintext-shaped values were held in memory, written to spill files and
  rendered (masked, but partially disclosed) into reports. Non-hexadecimal tokens
  are now rejected in every mode and `privacy.plaintext_tokens_aggregated` is
  pinned to `false`.
* **Closed two heuristic gaps.** Tokens shorter than four characters and tokens
  containing whitespace bypassed `looks_like_plaintext`, so they were accepted as
  keys even without the opt-in flag. Permissive mode now accepts hexadecimal keys
  only, with a minimum length of eight characters.

### Changed

* `privacy.mode` reports `permissive-hex` instead of `permissive`, naming exactly
  what the mode allows. `run.parameters.allow_plaintext_aggregation` is gone from
  the report schema.

### CI

* Actions are pinned to immutable commit SHAs (EES #3), every job declares
  `timeout-minutes`, checkout runs with `persist-credentials: false`, and the
  `workflow_dispatch` trigger was dropped so the workflow runs on pull requests
  and pushes to `main` only.

### Tests

* `tests/test_review_regressions.py` adds 14 regression tests that fail against
  revision `29006cd` and pass after these corrections, including an end-to-end
  check that no plaintext token reaches spill files or rendered reports.

## [1.0.0] - 2026-12-22

First complete release: the toolkit is functional, reproducible and tested.

### Added

* **Streaming parser** with a hard per-line byte bound, transparent gzip input and
  deterministic auto-detection of `colon`, `whitespace`, `csv` and `plain`
  layouts.
* **Duplicate aggregation** within files, across files and across spill runs.
* **Bounded-memory aggregation** via sorted spill runs and k-way external merge,
  with configurable resident cap and merge fan-in.
* **Frequency statistics**: min/median/p90/p95/p99/max, mean, standard deviation,
  coefficient of variation, Gini, Shannon entropy, effective unique keys, HHI,
  top-K share and a log-scale histogram.
* **Malformed-record detection** with 14 stable reason codes, per-file counts and
  bounded line-number evidence that never includes record content.
* **Privacy guard**: strict hex-digest validation, plaintext-token rejection,
  digest masking by default and refusal of inputs that look like plaintext dumps.
* **Reports** in canonical JSON (schema 1.0), aligned plain text and Markdown,
  all rendered from one report dictionary.
* **Report schema** (`schemas/report.schema.json`) and a dependency-free
  validator exposed as `breach-analyzer validate-report`.
* **Synthetic dataset generator** with seeded, byte-reproducible output,
  configurable distributions, duplicate/malformed/plaintext injection and
  per-format emission.
* **CLI** with `analyze`, `generate`, `validate-report` and `version`
  subcommands and documented exit codes (`0`–`4`).
* **Deterministic mode** (`--deterministic`) that omits timestamps, durations and
  RSS so reports are byte-identical across runs.
* **Test suite** of 215 tests (97 % combined coverage) covering positive,
  negative, failure and invariant scenarios, including a 20 000-digest
  bounded-memory integration test and a fixture-reproducibility check.
* **Fixtures and example reports** that are regenerable byte-for-byte by
  `make fixtures` and `make examples`.
* **Documentation**: usage reference, input formats, memory model, report schema,
  architecture and privacy scope.
* **CI** workflow running the suite on Python 3.9 – 3.13 plus a reproducibility
  check on fixtures and example reports.

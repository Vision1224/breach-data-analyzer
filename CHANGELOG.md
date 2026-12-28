# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] - PIN shape judged on the count as written

* Add an end-to-end redaction kit that checks fake secrets across CLI report and error channels.

The last review of the count-shape guard found one number-only limit: a PIN hidden
behind padding. `tests/test_review_round3_regressions.py` covers both sides.

### Fixed

* **A padded PIN slipped through.** The PIN and date shape is now judged on the
  count *as written*, so `0911` is a four-digit date and `0000` is a four-digit
  PIN. A zero-valued count written with four or more digits is `plaintext_suspected`
  rather than `zero_count`, because a zero count is written `0`. Ordinary padded
  counts (`000005`, `000120`, `00100`) still run: repeats are still tracked by
  value, so padding never turns a count into a PIN.

### Changed

* README states the remaining gaps: 3-digit and 11- to 12-digit PINs, a few tiny
  files next to a very large clean file, and a padded PIN whose written form and
  value match no shape.

## [Unreleased] - count-shape guard reworked after the third review

The third review of the cracked-list guard found that the all-digit password check
refused real-looking data and still missed PIN lists. The check now uses evidence
a real frequency column does not show, never digit length.
`tests/test_review_round3_regressions.py` covers each finding.

### Fixed

* **A top-300 export with large distinct counts was refused.** Counts falling
  smoothly from 37,000,000 to 223,000, all distinct, tripped the old "most counts
  have six to eight digits" rule. Digit length is no longer a signal at all, so
  the export runs.
* **Zero-padded counts were refused.** `000005` is a normal export format;
  leading zeros now only matter when the padded value is itself a PIN or date
  shape, or repeats on many digests.
* **PIN shapes were only recognised at six to eight digits.** They are now
  recognised from four to ten digits: repeated digits (`1111`), counting runs up
  or down (`1234`, `654321`, `1234567890`), repeated blocks (`19871987`) and dates
  (`20012002`).
* **Many tiny PIN files slipped through the five-record minimum.** The check now
  also runs over the combined input, and the refusal names the files that
  contributed (name only), never a value.
* **A 45-49 % share of repeated PIN-like values passed.** The repeated-value
  threshold is 40 % of records, counting only repeats that appear on different
  digests, so giving the same export twice is not a signal.

### Changed

* A run with `--no-fail-on-unsafe` that trips the count-shape check now records
  the signal in `warnings` instead of staying silent.
* README states plainly that a numeric password and a count are the same bytes,
  what the heuristic catches and what it can miss.

## [Unreleased] - guard hardening after review

The first review of the cracked-list guard found seven ways around it and one
older safety issue, and the second review added an eighth: all-digit passwords
read as counts. Each finding is fixed below with a regression test in
`tests/test_review_round2_regressions.py`.

### Fixed

* **Blank lines diluted the plaintext ratio.** The ratio now divides by non-blank
  lines, so 20 cracked lines padded with 200 blank lines is 100 %, not 9 %.
* **The ratio was computed over all inputs together.** It is now applied to each
  input file on its own and the refusal names the file (name only, never a
  record). The combined ratio is still checked, so splitting a cracked dump
  across files does not evade the guard either.
* **Several plaintext shapes were not counted.** A frequency field that starts
  with `-` (`-secret`), starts with a digit without being a broken number
  (`1qaz2wsx`, `2fast4u`) or is hexadecimal (`cafe`, `deadbeef`) is now
  `plaintext_suspected`. Broken numbers (`12a`, `1.5`, `0x1F`, `+7`, `12_000`),
  signed values (`-3`), short hex fragments (`abc`) and all-digit values keep
  their existing codes. Lines past `--max-line-bytes` cannot be inspected and are
  now counted as plaintext candidates (reason code stays `line_too_long`).
* **Two runs sharing `--temp-dir` collided.** Run files carry a per-run token
  (`run-<pid>-<nonce>-000001.tsv`) and `close()` removes only the files the run
  created, so a second run no longer truncates or deletes the first run's spills.
* **A UTF-8 BOM made the first clean line look like plaintext.** A leading BOM is
  stripped before format detection and parsing.
* **Spill files were world-readable and never reclaimed.** Run files are created
  `0600` inside a `0700` directory; each run writes an `owner-<run>.json` marker
  naming its process, and a later run removes the files of markers whose process
  is gone. Files from versions without markers are reclaimed after an hour.
* **A backtick in an input file name injected HTML into the Markdown report.**
  File names are escaped in every format: entities and an outrunning code-span
  fence in Markdown, `\u003c`-style escapes in JSON, control characters as `\xNN`
  in the text report.
* **All-digit passwords were read as counts.** A file with at least five accepted
  records is refused (exit `3`, by file name) when more than half of its counts
  have six to eight digits, more than 5 % carry leading zeros, or one such value
  covers more than half of the records. Heavy-tailed counts — many digests
  sharing 1, 2 or 100000 — and the bundled generator's output are accepted.

### Changed

* Refusal messages state the denominator ("non-blank lines") and the file name.
* The report warning now says "plaintext-like or unverifiable line(s)" because an
  over-long line is counted even though it is not a token.
* `docs/examples/report-malformed.md` regenerated: the over-long fixture line now
  counts as a plaintext candidate.

## [Unreleased] - cracked-list privacy guard

A cracked-password list writes `<digest>:<password>`, putting the password
exactly where the frequency belongs. Such lines were classified
`non_integer_count`, so they never counted toward `--max-plaintext-ratio`: a
file that was 40 % cracked passwords was analysed and reported as a pass, and a
file that was 100 % cracked passwords exited `2` on the malformed threshold
instead of being refused with exit `3`.

### Fixed

* **Cracked lists bypassed the plaintext refusal.** `StreamingParser` now
  classifies a non-numeric frequency field as `plaintext_suspected` when it is
  secret-shaped, so it counts toward the plaintext ratio and the run is refused
  with exit `3`. A digit-led broken number (`12a`, `1.5`, `0x10`, `+7`) keeps
  `non_integer_count`, and an all-hexadecimal field is treated as digest-shaped
  material rather than a password, so existing reason codes for those shapes are
  unchanged. A password in an extra field (`<digest>:<password>:<extra>`) is
  caught the same way, and `too_many_fields` is reserved for lines whose extra
  fields are not secret-shaped.
* **Format detection hid cracked lists from the guard.** Auto-detection credited
  a layout only when the frequency parsed as an integer, so a cracked list using
  tabs, spaces or commas scored zero everywhere, fell back to `colon` and was
  reported as `missing_count`. A secret-shaped frequency now credits its layout,
  so the colon, tab, space and comma layouts all reach the guard.

### Changed

* `privacy.py` gains `looks_like_malformed_number` and
  `looks_like_plaintext_secret`; `parsing.py` funnels every plaintext rejection
  through `StreamingParser._reject_plaintext`, which increments the candidate
  counter and records a fixed detail only. No rejected value is stored, logged,
  spilled or rendered.

### Tests

* `tests/test_cracked_list_guard.py` adds 19 test functions (54 cases):
  classification of password-shaped frequency fields, unchanged codes for
  malformed numbers, refusal with exit `3` for a 40 % mix and a 100 % cracked
  file across all four separators, report counters, and a grep of every report
  and spill file for the placeholder passwords.

## [Unreleased] - bounded-processing corrections (OH-14)

Verification and corrections for the OH-14 assignment: external-merge bounds,
deterministic aggregation, temporary-file cleanup and failure recovery.

### Fixed

* **Unbounded duplicate-group tracking.** `BoundedAggregator` kept every
  duplicated key in a resident `set`, so resident memory grew with the number of
  distinct duplicated digests regardless of `--max-memory-keys` — a 10-key buffer
  retained 5 000 keys for a 5 000-key duplicated input. Spill runs now carry a
  per-key record count (`<key>\\t<total>\\t<records>`); the merge sums that column
  and counts keys with two or more records. `duplicate_groups` and
  `duplicate_events` stay exact for every spill/merge shape, and the resident set
  is gone (tracemalloc peak for 20 000 duplicated keys fell from ~3 MiB to
  ~0.04 MiB at a 64-key cap).
* **Cleanup could mask the run result.** `BoundedAggregator.close()` raised
  `FileNotFoundError` when the temp directory had already been removed by an
  external actor, which propagated out of `analyze()`'s `finally` block. `close()`
  now treats a missing directory as already clean, stays idempotent, and never
  raises from the cleanup path.

### Changed

* Spill and intermediate merge files are three-column `key<TAB>total<TAB>records`
  text files. `docs/memory-model.md`, `docs/architecture.md` and
  `docs/report-schema.md` document the record column and the exact bound
  (`O(max_memory_keys)` plus `O(distinct keys / max_memory_keys)` run paths).

### Tests

* `tests/test_bounded_processing.py` adds 28 synthetic-hexadecimal-fixture tests
  covering the merge fan-in open-file bound, duplicate-counter exactness across
  caps and merge shapes, bounded duplicate memory, cleanup on the normal and
  error paths, `close()` recovery when the temp directory vanishes, and
  byte-stable, cap-invariant statistics.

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

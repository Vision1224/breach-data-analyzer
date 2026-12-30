# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - unreleased

### Fixed

- `validate-report` on a very deeply nested file prints one error line instead of a
  Python traceback.

- Error and status messages show control characters in file names as escapes, so a name
  cannot add fake lines or clear the terminal.

- A report over several files now names each file that had no valid records.
  Before, an empty file was hidden in the totals with no warning.

### Packaging

- README links are absolute, a changelog link was added to the package metadata, and
  the source distribution no longer carries an incomplete copy of the tests.

## [1.0.0] - 2026-12-28

First release.

### Features

* Streaming parser for `hash:count`, `hash<tab or space>count`, `hash,count` and
  bare-hash files, with a hard per-line bound and gzip input.
* Duplicate aggregation within files and across files in bounded memory, using
  sorted spill runs and a k-way merge.
* Frequency statistics: quantiles, mean, standard deviation, Gini, Shannon
  entropy, HHI, top-K share and a log-scale histogram.
* Malformed-record classification with 14 stable reason codes and line numbers,
  never line content.
* JSON (schema 1.0), plain-text and Markdown reports, plus
  `breach-analyzer validate-report`.
* Seeded synthetic dataset generator and a `--deterministic` mode for
  byte-stable reports.

### Privacy

* Only hexadecimal digests are accepted. Plaintext-looking lines are counted and
  discarded, and files that look like cracked-password or PIN lists are refused
  with exit code `3`.
* Digests are masked in reports unless `--include-full-hashes` is given.
* No networking module is imported.

### Reliability

* A truncated or corrupt gzip input is reported as an input error.
* If spill files cannot be removed, the report warnings give their number and
  directory without replacing the analysis result. On Linux and macOS a later
  run using the same `--temp-dir` tries to reclaim them.

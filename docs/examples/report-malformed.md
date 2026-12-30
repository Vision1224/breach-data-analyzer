# Offline hash-frequency analysis report

- **Tool**: `breach-data-analyzer` 1.0.1 (schema 1.0)
- **Generated**: suppressed (deterministic mode)
- **Duration**: suppressed (deterministic mode)
- **Peak RSS**: unavailable

## Inputs

| Path | Size | Format | Records | Malformed | SHA-256 |
| --- | ---: | --- | ---: | ---: | --- |
| `fixtures/malformed.txt` | 5.3 KiB | colon | 3 | 11 | `2a51753fdb30730e…` |

## Parsing

| Metric | Value |
| --- | ---: |
| Lines read | 15 |
| Accepted records | 3 |
| Observations | 24 |
| Blank lines | 1 |
| Malformed records | 11 |

### Malformed records by reason

| Reason | Count |
| --- | ---: |
| `binary_content` | 1 |
| `count_too_large` | 1 |
| `invalid_encoding` | 1 |
| `invalid_hash_length` | 1 |
| `line_too_long` | 1 |
| `missing_count` | 1 |
| `negative_count` | 1 |
| `non_integer_count` | 1 |
| `plaintext_suspected` | 1 |
| `too_many_fields` | 1 |
| `zero_count` | 1 |

## Aggregation

| Metric | Value |
| --- | ---: |
| Unique hashes | 1 |
| Total observations | 24 |
| Duplicate records | 2 |
| Duplicate merge events | 2 |
| Spill runs | 0 |
| Merge rounds | 0 |
| Resident buffer cap (keys) | 50,000 |
| Bytes spilled | 0 B |

## Frequency distribution

| Metric | Value |
| --- | ---: |
| Min count | 24 |
| Median count | 24 |
| Mean count | 24 |
| P90 count | 24 |
| P95 count | 24 |
| P99 count | 24 |
| Max count | 24 |
| Std deviation | 0 |
| Coefficient of variation | 0 |
| Gini coefficient | 0 |
| Shannon entropy (bits) | 0 |
| Effective unique keys | 1 |
| HHI | 10,000 |
| Quantile method | exact_nearest_rank |

### Top 1 digests (masked)

| Rank | Prefix | Count | Share |
| ---: | --- | ---: | ---: |
| 1 | `503d49…` | 24 | 100.00% |

## Privacy

| Control | State |
| --- | --- |
| Validation mode | strict-hashes |
| Plaintext candidates rejected | 2 |
| Digests masked | yes |
| External lookups | 0 |
| Network access | none (fully offline) |
| Credential cracking | not implemented |
| Raw record content stored | no |

## Status

**PASS** — malformed ratio 73.33% (threshold 99.00%), 3 records parsed.

### Warnings

- 2 plaintext-like or unverifiable line(s) were rejected by the privacy guard and never stored

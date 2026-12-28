# Report schema reference

Reports are JSON documents with `schema_version: "1.0"`. The machine-readable
schema lives at
[`src/breach_analyzer/schemas/report.schema.json`](../src/breach_analyzer/schemas/report.schema.json)
and is enforced by `breach-analyzer validate-report`.

Reference artifacts: [`docs/examples/`](examples).

## Top level

| Field | Type | Description |
| --- | --- | --- |
| `schema_version` | string | Always `"1.0"` for this release. |
| `tool` | object | `name`, `version`, and `runtime` (`python`, `implementation`, `platform`) or `null` under `--deterministic`. |
| `run` | object | Execution metadata; see below. |
| `inputs` | array | One entry per input file; at least one. |
| `parsing` | object | Aggregate parser counters. |
| `aggregation` | object | Duplicate aggregation and memory evidence. |
| `frequency` | object | Distribution statistics and top-K digests. |
| `privacy` | object | What the run did and did not do with the data. |
| `status` | object | Verdict derived from the malformed ratio. |
| `warnings` | array of strings | Human-readable advisories. |

## `run`

| Field | Type | Description |
| --- | --- | --- |
| `generated_at` | string or null | UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`), `null` under `--deterministic`. |
| `deterministic` | boolean | Whether timestamps/durations/RSS were suppressed. |
| `duration_seconds` | number or null | Wall-clock duration of the analysis. |
| `peak_rss_bytes` | integer or null | Peak resident set size of the process. |
| `parameters` | object | Every effective option, so a report is self-describing. |

## `inputs[]`

| Field | Type | Description |
| --- | --- | --- |
| `path` | string | Path exactly as supplied on the command line. |
| `size_bytes` | integer | On-disk size (compressed size for `.gz`). |
| `sha256` | string | SHA-256 of the **decompressed byte stream**, so a `.gz` input and its plain form share a digest. |
| `format_detected` | string | `colon`, `whitespace`, `csv` or `plain`. |
| `lines_read` | integer | Physical lines read, including rejected ones. |
| `blank_lines` | integer | Skipped blank lines. |
| `header_lines` | integer | Skipped CSV header lines. |
| `records` | integer | Accepted records. |
| `observations` | integer | Sum of accepted frequencies. |
| `malformed_total` | integer | Rejected records. |
| `malformed_by_reason` | object | `reason code → count`. |
| `hash_algorithms` | object | `algorithm → number of records`. |
| `bytes_read` | integer | Bytes consumed from the stream. |
| `max_line_bytes` | integer | Longest accepted line, in bytes. |
| `plaintext_candidates` | integer | Lines rejected as plaintext-shaped (key, frequency or extra field) or unverifiable because they exceeded `--max-line-bytes`. |
| `uppercase_normalised` | integer | Digests lower-cased before aggregation. |
| `issues` | array | Up to `--issues-limit` entries: `line_number`, `reason`, `detail`. Never contains dataset content. |

## `parsing`

Same counters as a single `inputs[]` entry, summed across files, plus
`formats_detected` (sorted array of layouts seen).

## `aggregation`

| Field | Type | Description |
| --- | --- | --- |
| `unique_hashes` | integer | Distinct digests after aggregation. |
| `total_observations` | integer | Sum of all frequencies. |
| `duplicate_records` | integer | `records − unique_hashes`: records whose digest already appeared. |
| `duplicate_ratio` | number | `duplicate_records / records`, in `[0, 1]`. |
| `observations_per_unique` | number | `total_observations / unique_hashes`. |
| `duplicate_groups` | integer | Distinct digests that were observed more than once; computed exactly from summed per-key record counts during the merge, without a resident key set. |
| `duplicate_events` | integer | Individual duplicate collisions (`total records − unique digests`), exact for any spill/merge shape. |
| `spills` | integer | Buffer flushes to run files. |
| `runs_created` | integer | Run files written, including intermediate merge outputs. |
| `merge_rounds` | integer | Extra merge passes needed to respect `--merge-fan-in`. |
| `peak_buffer_entries` | integer | Largest resident buffer size observed; never exceeds `memory_bound_entries`. |
| `bytes_spilled` | integer | Total bytes written to run files. |
| `memory_bound_entries` | integer | The configured cap (`--max-memory-keys`). |
| `merge_fan_in` | integer | Runs merged per pass. |

## `frequency`

| Field | Type | Description |
| --- | --- | --- |
| `unique_hashes`, `total_observations` | integer | Repeated from aggregation for convenience. |
| `min_count`, `max_count` | integer or null | Extreme per-digest frequencies. |
| `mean_count`, `stddev_count` | number | Population statistics over per-digest frequencies. |
| `coefficient_of_variation` | number or null | `stddev / mean`. |
| `median_count`, `p90_count`, `p95_count`, `p99_count` | number or null | Lower-inclusive nearest-rank quantiles (exact mode) or histogram interpolation (coarse mode). |
| `gini` | number or null | Gini coefficient of the frequency distribution, `[0, 1]`. |
| `entropy_bits` | number or null | Shannon entropy of the observation distribution across digests. |
| `effective_unique` | number or null | `2**entropy_bits`: equally-likely digest count with the same entropy. |
| `hhi` | number or null | Herfindahl-Hirschman index on a 0–10 000 scale. |
| `top_k`, `top_k_share` | integer, number | Requested K and the share of observations it covers. |
| `quantile_method` | string | `exact_nearest_rank`, `log_histogram` or `none`. |
| `distribution_detail` | string | `exact` or `coarse` (count table overflowed). |
| `distinct_count_values` | integer or null | Size of the count-frequency table (`null` in coarse mode). |
| `histogram` | array | Buckets of `lower`, `upper`, `keys`, `label`. |
| `top_hashes` | array | `rank`, `hash_prefix` (masked), `count`, `share`, plus `hash` when `--include-full-hashes` is set. |

### How the statistics are defined

With per-digest frequencies `x₁ … xₙ`, `N = Σxᵢ`:

* **Mean / stddev** — population moments over the `n` digests.
* **Quantiles** — smallest observed frequency whose cumulative key count reaches
  the requested rank.
* **Gini** — `Σᵢ Σⱼ |xᵢ − xⱼ| / (2n²μ)`, computed exactly from the count table.
* **Entropy** — `−Σᵢ pᵢ log₂ pᵢ` with `pᵢ = xᵢ/N`.
* **HHI** — `10 000 · Σᵢ pᵢ²`.

## `privacy`

| Field | Type | Description |
| --- | --- | --- |
| `mode` | string | `strict-hashes`, or `permissive-hex` when `--no-strict-hashes` accepts hex keys of any supported length. Non-hexadecimal tokens are rejected in both modes. |
| `plaintext_candidates_rejected` | integer | Lines discarded as plaintext-shaped (key, frequency or extra field) or unverifiable (too long). |
| `plaintext_tokens_aggregated` | boolean | Always `false`: the parser never stores a non-hexadecimal token as a key in any mode. Retained in the schema so consumers can assert the invariant. |
| `digests_masked` | boolean | `true` unless `--include-full-hashes`. |
| `mask_visible_characters` | integer | Prefix length kept when masking. |
| `external_lookups_performed` | integer | Always `0`; schema enforces the maximum. |
| `network_access` | string | Always `none (fully offline)`. |
| `credential_cracking` | string | Always `not implemented`. |
| `raw_record_content_in_report` | boolean | Always `false`. |
| `inputs_are_synthetic` | boolean | Statement of the tool's scope. |
| `files_scanned` | integer | Number of input files. |

## `status`

| Field | Type | Description |
| --- | --- | --- |
| `malformed_ratio` | number | `malformed_total / lines_read`. |
| `malformed_threshold` | number | `--max-malformed-ratio`. |
| `threshold_exceeded` | boolean | Whether the ratio exceeded the threshold. |
| `records_parsed` | integer | Accepted records. |
| `result` | string | `pass` or `fail`. |

## Guarantees the schema enforces

* `privacy.external_lookups_performed` has `maximum: 0`.
* `aggregation.peak_buffer_entries` and `memory_bound_entries` are non-negative
  integers, and the tests additionally assert `peak_buffer_entries ≤
  memory_bound_entries`.
* `frequency.gini` and `top_k_share` are bounded by `[0, 1]`; `hhi` by
  `[0, 10 000]`.
* `inputs` has `minItems: 1`, so a report always identifies its source.
* `schema_version` is an `enum` of the supported versions.

## Versioning policy

`schema_version` follows the report shape, not the package version. Adding an
optional field is a minor change; renaming or removing a field, or changing a
field's meaning, requires a new `schema_version` and a corresponding entry in
[CHANGELOG.md](../CHANGELOG.md).

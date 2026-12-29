# Usage reference

Complete command-line reference for `breach-analyzer` (installed console script)
or `python -m breach_analyzer` (no installation required).

```text
breach-analyzer <command> [options]

commands
  analyze          analyse one or more dataset files
  generate         write a reproducible synthetic dataset
  validate-report  validate a JSON report against the published schema
  version          print version and environment information
```

Global flag: `--version` prints the tool version and exits.

## Exit codes

| Code | Meaning | Typical cause |
| ---: | --- | --- |
| `0` | success | run completed and the malformed ratio is within threshold |
| `1` | configuration or input error | missing file, invalid option value, bad usage |
| `2` | malformed-record threshold exceeded | `--max-malformed-ratio` breached |
| `3` | input refused by the privacy guard | too many plaintext-like tokens |
| `4` | report validation failure | `validate-report` on a non-conforming document |

Exit code `2` still writes the full report: the run completed, the verdict is
`FAIL`. Exit code `3` writes nothing, because the input was never accepted.

## `analyze`

```
breach-analyzer analyze [options] PATH [PATH ...]
```

Each `PATH` must be a regular file. `.gz` files are decompressed transparently.
Paths are recorded in the report exactly as supplied, so relative paths keep
reports machine independent.

### Input handling

| Option | Default | Description |
| --- | --- | --- |
| `--input-format` | `auto` | `auto`, `colon`, `whitespace`, `csv` or `plain`. `auto` samples up to 20 usable lines (non-blank, decodable, within the line bound and without NUL bytes) per file. |
| `--max-line-bytes` | `4096` | Hard bound. Longer lines are rejected as `line_too_long` and the remainder is drained without buffering. |
| `--max-count` | `9223372036854775807` | Largest accepted frequency; larger values are rejected as `count_too_large`. |
| `--csv-header` | off | Skip the first data line of a CSV input when it is not a record. |
| `--strict-hashes` / `--no-strict-hashes` | on | Strict mode accepts only hex digests whose length matches MD5/SHA-1/SHA-224/SHA-256/SHA-384/SHA-512. Permissive mode (`--no-strict-hashes`) accepts hex keys of any length from 8 characters up, which covers truncated digests. Non-hexadecimal tokens are rejected in **both** modes; no option can turn a plaintext token into an aggregation key. |
| `--issues-limit` | `50` | Number of individual malformed records retained per input (line number and reason only). |

### Aggregation and memory

| Option | Default | Description |
| --- | --- | --- |
| `--max-memory-keys` | `50000` | Resident aggregation cap before spilling to disk. |
| `--merge-fan-in` | `32` | Maximum runs merged per pass; more runs trigger extra merge rounds. |
| `--temp-dir` | system temp | Where run files are written. When omitted a private directory is created and removed. |
| `--max-distinct-counts` | `100000` | Cap on the exact count-frequency table used for Gini/entropy/HHI. Beyond it the report switches to coarse (histogram) quantiles. |
| `--histogram-bins` | `64` | Bucket cap of the always-maintained log histogram. |

### Reporting

| Option | Default | Description |
| --- | --- | --- |
| `--report-format` | `text` | `text`, `json` or `markdown` for stdout or `--output`. |
| `--output FILE` | stdout | Write the rendered report to `FILE`. |
| `--report-dir DIR` | – | Write `report.json`, `report.txt` and `report.md` into `DIR` (created if needed). |
| `--top-k` | `10` | How many of the most frequent digests to list. |
| `--include-full-hashes` | off | Emit complete digests instead of masked prefixes. |
| `--mask-visible` | `6` | Characters kept visible before the ellipsis when masking. Capped at half the digest length when digests are masked. |
| `--deterministic` | off | Omit `generated_at`, `duration_seconds`, `peak_rss_bytes` and runtime details so two runs on the same inputs are byte-identical. |
| `--quiet` | off | Suppress the stderr scope banner and the "wrote …" notice. Threshold warnings are always printed. |

### Verdicts and safety

| Option | Default | Description |
| --- | --- | --- |
| `--max-malformed-ratio` | `0.5` | Malformed share above which `status.result` becomes `fail` and the exit code is `2`. |
| `--max-plaintext-ratio` | `0.25` | Plaintext-like share above which the input is refused (exit `3`). |
| `--no-fail-on-unsafe` | off | Downgrade the refusal to a warning and continue. |

## `generate`

```
breach-analyzer generate --out FILE [options]
```

Writes a synthetic dataset and prints a JSON summary (`path`, `lines`, `records`,
`malformed`, `observations`, `unique`, `sha256`, `parameters`) to stdout.

| Option | Default | Description |
| --- | --- | --- |
| `--out FILE` | required | Destination file (parent directories are created). |
| `--seed` | `20260101` | PRNG seed; the same seed and options produce identical bytes. |
| `--unique` | `500` | Number of distinct digests. |
| `--observations` | `20000` | Total frequency mass across the base records. |
| `--algorithm` | `sha1` | `md5`, `sha1` or `sha256`. |
| `--distribution` | `zipf` | `zipf`, `lognormal` or `uniform`. |
| `--duplicate-rate` | `0.05` | Extra records repeating an earlier digest, as a share of `--unique`. |
| `--malformed-rate` | `0.02` | Malformed lines, as a share of `--unique`. |
| `--plaintext-rate` | `0.01` | Fabricated password-shaped decoys, as a share of `--unique`. |
| `--uppercase-rate` | `0.0` | Share of digests emitted in upper case. |
| `--input-format` | `colon` | Layout of the emitted records: `colon`, `whitespace`, `csv` or `plain`. |
| `--csv-header` | off | Emit a `hash,count` header row (CSV only). |
| `--quiet` | off | Suppress the stderr banner and the "wrote …" notice. The JSON summary is always printed. |

Every emitted value is fabricated. The "plaintext" decoys are placeholders such
as `NotARealPassword!1`; they exist to exercise the privacy guard.

## `validate-report`

```
breach-analyzer validate-report FILE      # or: validate-report -   (stdin)
```

Validates a JSON report against `schemas/report.schema.json` using the bundled
dependency-free validator and prints `OK <file> conforms to <$id>`. Violations
are printed one per line and the exit code is `4`.

## `version`

Prints the tool version, report schema version, Python version, platform and the
scope banner.

## Recipes

### Force spilling to prove the memory bound

```console
$ breach-analyzer analyze data.txt --max-memory-keys 100 --report-format json \
    | python -c 'import json,sys; a=json.load(sys.stdin)["aggregation"]; print(a["spills"], a["peak_buffer_entries"])'
```

### Compare two caps for identical results

```console
$ breach-analyzer analyze data.txt --max-memory-keys 100  --deterministic --report-format json > small.json
$ breach-analyzer analyze data.txt --max-memory-keys 50000 --deterministic --report-format json > large.json
$ python - <<'PY'
import json
a, b = json.load(open("small.json")), json.load(open("large.json"))
print("frequency identical:", a["frequency"] == b["frequency"])
PY
```

### Audit a dataset without disclosing digests

```console
$ breach-analyzer analyze data.txt --report-format markdown --output audit.md
```

Masks every digest to six characters, reports only counts for rejected lines and
records `external_lookups_performed: 0` in the privacy block.

### Fail a pipeline on bad data

```console
$ breach-analyzer analyze daily/*.txt --max-malformed-ratio 0.01 --quiet > report.txt
$ echo $?      # 2 when more than 1 % of lines are malformed
```

### CI gate on schema conformance

```console
$ breach-analyzer analyze data.txt --report-format json --output report.json
$ breach-analyzer validate-report report.json
```

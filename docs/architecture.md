# Architecture

## Data flow

```text
                 ┌────────────────────────────────────────────┐
 dataset file ──▶│ StreamingParser (parsing.py)               │
 (*.txt / *.gz)  │  • bounded readline (max_line_bytes)       │
                 │  • format detection from ≤ 20 sample lines │
                 │  • digest + frequency validation           │
                 │  • malformed classification (14 codes)     │
                 │  • SHA-256 of the byte stream              │
                 └───────────────────┬────────────────────────┘
                                     │ ParsedRecord(key, count)
                 ┌───────────────────▼────────────────────────┐
                 │ BoundedAggregator (aggregator.py)          │
                 │  • dict capped at max_memory_keys          │
                 │  • sorted spill runs (key,total,records)   │
                 │  • k-way merge with fan-in rounds          │
                 │  • bounded duplicate counters (no key set) │
                 └───────────────────┬────────────────────────┘
                                     │ (key, total) ordered by key
                 ┌───────────────────▼────────────────────────┐
                 │ StatsAccumulator (stats.py)                │
                 │  • exact totals, count-frequency table     │
                 │  • log histogram (bounded buckets)         │
                 │  • bounded top-K heap                      │
                 └───────────────────┬────────────────────────┘
                 ┌───────────────────▼────────────────────────┐
                 │ analyze() (analysis.py)                    │
                 │  • privacy guard, warnings, status         │
                 │  • assembles the report dict               │
                 └───────────────────┬────────────────────────┘
                 ┌───────────────────▼────────────────────────┐
                 │ reporting.py  →  JSON | text | Markdown    │
                 │ schema.py     →  report validation         │
                 └────────────────────────────────────────────┘
```

## Modules

| Module | Lines | Responsibility | Depends on |
| --- | ---: | --- | --- |
| `errors.py` | ~50 | Exception hierarchy with stable `code` attributes. | – |
| `privacy.py` | ~90 | Digest classification, masking, plaintext heuristic. | – |
| `memory.py` | ~70 | Peak/current RSS helpers, byte formatting. | – |
| `parsing.py` | ~430 | Streaming parser, format detection, malformed codes. | `errors`, `privacy` |
| `aggregator.py` | ~400 | Bounded aggregation, spill runs, merge, private spill files, stale-run reclamation. | `errors` |
| `stats.py` | ~330 | Quantiles, Gini, entropy, HHI, histogram, top-K. | – |
| `generator.py` | ~260 | Seeded synthetic dataset generator. | `errors`, `parsing` |
| `reporting.py` | ~430 | Report assembly and three renderers. | `memory` |
| `schema.py` | ~110 | JSON Schema subset validator. | `errors` |
| `analysis.py` | ~330 | Pipeline orchestration, privacy enforcement. | all of the above |
| `cli.py` | ~330 | Argument parsing, exit codes, report routing. | `analysis`, `reporting`, `schema`, `generator` |

The dependency graph is acyclic and every module except `analysis.py` and
`cli.py` can be used in isolation. There are no third-party runtime imports.

## Design decisions

### Report dictionary as the single source of truth

`analyze()` returns a plain `dict`. Every renderer is a pure function of that
dictionary, so JSON, text and Markdown can never disagree, and the schema can be
validated independently of rendering. Adding a format means adding one function
to `RENDERING`.

### Bounded memory by construction, not by hope

Memory bounds live in the data structures, not in comments:

* the parser reads with `readline(max_line_bytes + 1)` and drains over-long lines;
* the aggregator spills at a configured entry count;
* the statistics accumulator caps its count table, histogram and top-K heap.

`tests/test_integration.py` asserts `peak_buffer_entries ≤ --max-memory-keys` on a
20 000-digest dataset, so a regression that removes the bound fails the build.

### Determinism as a first-class mode

`--deterministic` removes every non-reproducible field (`generated_at`,
`duration_seconds`, `peak_rss_bytes`, runtime versions). Combined with sorted JSON
keys and ordered iteration everywhere, two runs on the same inputs produce
identical bytes. The committed fixtures and example reports are generated the same
way, so `git diff --exit-code` after `make fixtures examples` is a real check.

### Privacy enforced at the boundary

The parser is the only component that sees raw text. It:

1. rejects anything that is not a well-formed hex digest (strict mode),
2. counts plaintext-looking tokens without storing them,
3. stores only `line_number` + `reason` + a fixed `detail` string for rejected
   records — never the record itself.

Reports mask digests by default. Two tests assert the package imports no
networking module and contains no cracking/wordlist markers.

### Statistics that stay honest

Exact quantiles, Gini, entropy and HHI are computed from a count-frequency table
(`count value → number of keys`). When that table would exceed
`--max-distinct-counts`, the accumulator drops it and the report switches to
`distribution_detail: "coarse"`, where quantiles come from the log histogram and
the exact-only metrics are `null`. The report never presents an approximation as
an exact figure.

### Errors carry codes

`BreachAnalyzerError` subclasses each define a `code`. The CLI maps
`UnsafeInputError → 3`, `ReportValidationError → 4` and other toolkit errors to
`1`, so automation can branch on the exit code without parsing messages.

## Extension points

| Goal | Where to change |
| --- | --- |
| New input layout | add a member to `RecordFormat`, a branch in `StreamingParser._parse_line`, and a scorer in `detect_format` |
| New malformed reason | add to `MalformedReason` and raise it from `_parse_line`/`_validate_key` |
| New statistic | add to `StatsAccumulator` and to `summary()`; extend the schema and `docs/report-schema.md` |
| New output format | add a renderer to `reporting.RENDERERS` and a CLI choice |
| New report field | extend `assemble_report`, the schema, the renderers and `docs/report-schema.md` — then bump `schema_version` if the change is not additive |

## Testing strategy

| Layer | File | Focus |
| --- | --- | --- |
| Unit | `test_privacy.py`, `test_stats.py` | pure functions and numeric definitions |
| Unit | `test_parsing.py`, `test_aggregator.py` | every branch, every malformed code, spill/merge equivalence |
| Contract | `test_reporting.py` | schema conformance, renderer stability, violation detection |
| Pipeline | `test_analysis.py` | fixtures end-to-end, privacy guard, threshold verdicts |
| Interface | `test_cli.py` | subprocess runs, exit codes, artifact writing |
| Integration | `test_integration.py` | 20 000-digest dataset, bounded memory, multi-round merge, byte stability |

Fixtures are regenerated deterministically by `scripts/make_fixtures.py`, so the
tests exercise content that is reproducible from source control alone.

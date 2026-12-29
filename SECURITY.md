# Security policy

## Scope of this tool

`breach-data-analyzer` is an offline, single-process analysis tool. It reads local
files, writes local files and never opens a socket. Its security model is
therefore about **data handling** rather than remote attack surface.

### Guarantees enforced in code and tests

| Guarantee | Enforcement |
| --- | --- |
| No network access | The package imports no networking module; `tests/test_privacy.py::test_package_has_no_network_capability` fails if one appears. |
| No digest resolution or cracking | No wordlist, resolver or cracking helper exists; `test_no_digest_resolution_helpers` fails if one appears. |
| No raw dataset content in reports | Rejected records are stored as `line_number` + `reason` + fixed detail only. |
| Digest masking by default | Top-K digests are truncated to `--mask-visible` characters unless `--include-full-hashes` is passed. |
| Refusal of plaintext input | Above `--max-plaintext-ratio`, measured over a file's non-blank lines, that file is refused with exit code `3`; the message names the file and no record content. |
| No configuration stores plaintext | Non-hexadecimal tokens are rejected in strict and permissive modes alike; the `--allow-plaintext-aggregation` escape hatch of revision `29006cd` was removed after review, and `privacy.plaintext_tokens_aggregated` is pinned to `false`. |
| No cracked-list bypass | A password in the frequency field (`<digest>:<password>`) or in an extra field is classified `plaintext_suspected` and counts toward the ratio; only the fixed reason detail is retained, never the value. `tests/test_cracked_list_guard.py` covers the colon, tab, space and comma layouts and greps every report and spill file for the placeholder passwords. |
| No numeric-password bypass | An all-digit password (`<digest>:123456`) is a valid count line, so a file is refused when its count column looks like passwords: more than 25 % well-known PIN or date shapes of four to ten digits, or more than 40 % of records repeating one of at least two four- to ten-digit values on different digests. Digit length alone is never used, so large real counts and zero-padded counts run. Values are never echoed. `tests/test_review_round2_regressions.py` and `tests/test_review_round3_regressions.py` cover refusal, the accepted real-looking cases and the generator's own output. |
| Private spill files | Run files are created `0600` inside a `0700` directory. Each run writes an `owner-<run>.json` marker with its process id, and on Linux and macOS a later run using the same `--temp-dir` tries to reclaim the files of markers whose process is gone. After a hard kill, check that directory yourself if it matters. |
| Escaped report text | File names are escaped in JSON (`<`, `>`, `&` as JSON escapes), in Markdown (entity-escaped inside a code span whose fence outruns any backtick, with pipes escaped for the table) and in the text report (control characters written as `\xNN`). A file name cannot inject HTML or forge a table row. |
| Bounded resource use | Line length, resident keys, statistics tables and top-K are all capped. |
| No secrets in the repository | No credentials, tokens or dataset artifacts are committed; `demo/output/` is git-ignored. |

### Known limitations

* The plaintext heuristic is a safety net, not a classifier. It can miss
  plaintext that happens to be valid hexadecimal (for example a hex-encoded
  secret), and it can reject legitimate non-hex identifiers.
* Two shapes still land in `non_integer_count` rather than `plaintext_suspected`:
  a very short hexadecimal fragment (`abc`, `ab`) and a broken number (`12a`,
  `1.5`, `0x10`, `+7`). Neither is ever stored or echoed, but neither counts
  toward `--max-plaintext-ratio`.
* The count-shape guard judges shape only, and a numeric password and a count are
  the same bytes. A list of arbitrary numeric passwords where each value appears
  only once or twice is accepted, as is a PIN-shaped share under 25 %, a
  repeated-value share under 40 % and a list in a file of fewer than five records.
  A synthetic export whose counts are rounded into a few buckets can be refused by
  mistake. `--no-fail-on-unsafe` overrides the refusal and records the signal in
  `warnings`; the counts are then analysed as data.
* Spill run files are written in plain text to a temporary directory. They are
  created `0600` in a `0700` directory, contain digests and counts only, and are
  removed when the aggregator closes. After a `SIGKILL` they stay until a later
  run on Linux or macOS, using the same `--temp-dir`, reclaims them; a run killed
  while the private default directory was in use, or on another system, needs
  manual deletion. Use `--temp-dir` on an encrypted volume if the
  digests themselves are sensitive.
* Reports contain statistics about the dataset. Treat them as sensitive if the
  dataset itself is sensitive, even when digests are masked.

## Operational guidance

1. Run the tool on synthetic data (`breach-analyzer generate`).
2. Keep `--include-full-hashes` off unless you have a specific need and a safe
   destination for the report.
3. Point `--temp-dir` at a private directory with enough free space.
4. Treat exit code `3` as a stop signal: the input was refused, not analysed.

## Reporting a vulnerability

Open a private security advisory on the repository, or email the maintainers if a
private channel is available. Please include:

* the affected version (`breach-analyzer version`),
* a minimal reproduction using synthetic data,
* the impact you believe it has.

Do not include real credential material in a report. A synthetic reproduction is
always sufficient.

We aim to acknowledge reports within seven days and to publish a fix or a
mitigation note for confirmed issues.

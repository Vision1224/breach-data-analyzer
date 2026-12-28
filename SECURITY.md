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
| Refusal of plaintext input | Above `--max-plaintext-ratio` the run exits with code `3` and names no content. |
| No configuration stores plaintext | Non-hexadecimal tokens are rejected in strict and permissive modes alike; the `--allow-plaintext-aggregation` escape hatch of revision `29006cd` was removed after review, and `privacy.plaintext_tokens_aggregated` is pinned to `false`. |
| No cracked-list bypass | A password in the frequency field (`<digest>:<password>`) or in an extra field is classified `plaintext_suspected` and counts toward the ratio; only the fixed reason detail is retained, never the value. `tests/test_cracked_list_guard.py` covers the colon, tab, space and comma layouts and greps every report and spill file for the placeholder passwords. |
| Bounded resource use | Line length, resident keys, statistics tables and top-K are all capped. |
| No secrets in the repository | No credentials, tokens or dataset artifacts are committed; `demo/output/` is git-ignored. |

### Known limitations

* The plaintext heuristic is a safety net, not a classifier. It can miss
  plaintext that happens to be valid hexadecimal (for example a hex-encoded
  secret), and it can reject legitimate non-hex identifiers.
* Two shapes still slip past the guard and land in `non_integer_count`: a
  password in the frequency field that begins with a digit or sign (`123456`,
  `1qaz2wsx`) because it looks like a broken number, and one that is entirely
  hexadecimal (`deadbeef`). Neither is ever stored or echoed, but neither counts
  toward `--max-plaintext-ratio`.
* A frequency field that is itself a bare integer is indistinguishable from a
  password that is all digits, so `<digest>:123456` is accepted as a count.
* Spill run files are written in plain text to a temporary directory. They
  contain digests and counts only, and are removed when the aggregator closes,
  but a crash or `SIGKILL` can leave them behind. Use `--temp-dir` on an
  encrypted volume if that matters.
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

# Privacy scope and responsible use

## Purpose

`breach-data-analyzer` is a **data-engineering demonstration**. It shows how to
stream, aggregate and summarise large `digest → frequency` datasets within a
fixed memory budget. It is not an intelligence tool, a credential tool or a
breach-search service.

## What the tool does

* Reads `hash:count` style records from local files.
* Aggregates repeated digests and computes distribution statistics.
* Classifies malformed lines with stable reason codes.
* Writes JSON, text and Markdown reports to local files or stdout.

## What the tool never does

| Capability | Status |
| --- | --- |
| Resolving a digest to plaintext | **Not implemented.** There is no hash-table, wordlist or cracking code path. |
| Querying breach databases or any network service | **Not implemented.** The package imports no networking module; a test enforces this. |
| Identifying accounts, people or addresses | **Not implemented.** No identity fields exist in the data model. |
| Storing or echoing raw record content | **Not implemented.** Rejected records are recorded as line number + reason only. |
| Emitting unmasked digests by default | **Not implemented.** Digests are masked to six characters unless `--include-full-hashes` is passed explicitly. |
| Accepting plaintext-looking tokens silently | **Not implemented.** Non-hex tokens are rejected and counted; above `--max-plaintext-ratio` the run is refused. |

## Data policy

1. **Use synthetic data.** `breach-analyzer generate` produces fabricated digests
   and fabricated decoy tokens from a seed. Every committed fixture is produced
   this way.
2. **Do not feed real dumps to this tool.** Even though the tool only reads
   digests, aggregating real material is outside its purpose, and the privacy
   guard may refuse the input.
3. **Never commit dataset artifacts.** `demo/output/`, spill run directories and
   generated datasets are git-ignored on purpose.

## The privacy guard

The parser treats every token as untrusted:

* Strict mode accepts only hexadecimal tokens whose length matches MD5, SHA-1,
  SHA-224, SHA-256, SHA-384 or SHA-512.
* Anything else is classified `plaintext_suspected` and counted.
* The frequency field is checked too, because a cracked-password list writes
  `<digest>:<password>`. A field there that is neither a decimal integer nor a
  broken number (`12a`, `1.5`, `0x10`) is classified `plaintext_suspected` and
  counted, as is a password in an extra field. A signed value such as `-3`
  stays `negative_count`.
* If `plaintext_candidates / lines_read` exceeds `--max-plaintext-ratio`
  (default 25 %), the run stops with exit code `3` and a message that names no
  dataset content.

This is a safety net, not a classifier. It cannot prove that a file is harmless;
it can only refuse input that is obviously not a digest list.

## Reporting guarantees

Every report contains a `privacy` block stating, verifiably:

```json
{
  "mode": "strict-hashes",
  "plaintext_candidates_rejected": 0,
  "digests_masked": true,
  "external_lookups_performed": 0,
  "network_access": "none (fully offline)",
  "credential_cracking": "not implemented",
  "raw_record_content_in_report": false,
  "inputs_are_synthetic": true
}
```

The schema pins `external_lookups_performed` to a maximum of `0`, so a report
that claims otherwise cannot validate.

## Legal and ethical expectations

Users are responsible for complying with the laws that apply to them, including
data-protection rules on personal data. Analysing digests is not a licence to
re-identify people, and this tool provides no means to do so.

If you believe the project could be misused, open an issue describing the
concern. Security-relevant reports are handled per [SECURITY.md](../SECURITY.md).

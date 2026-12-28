# Synthetic fixtures

Every file here is fabricated by [`scripts/make_fixtures.py`](../scripts/make_fixtures.py)
from the fixed seed `424242`. No real credential material is present, and none of
these digests correspond to any real password.

Regenerate byte-for-byte with:

```console
$ python scripts/make_fixtures.py    # or: make fixtures
$ git diff --exit-code fixtures
```

## Files

| File | Contents | Exercises |
| --- | --- | --- |
| `small.txt` | 40 SHA-1 digests, frequencies 1–40, `colon` layout | baseline parsing, quantiles, histogram |
| `small.txt.gz` | gzip of `small.txt` (`mtime=0` for reproducibility) | transparent decompression; identical content digest |
| `duplicates.txt` | 10 digests across 16 records; six digests repeated twice | within-file duplicate aggregation |
| `overlap_a.txt` | 4 digests at frequency 3 | cross-file duplicates with `overlap_b.txt` |
| `overlap_b.txt` | 4 digests at frequency 5, 2 shared with `overlap_a.txt` | cross-file duplicate aggregation |
| `malformed.txt` | 3 valid records plus one instance of every reachable malformed reason, raw binary and invalid UTF-8 bytes | malformed classification, line-length draining |
| `mixed_algorithms.txt` | MD5, SHA-1 and SHA-256 records interleaved | mixed-algorithm detection and warning |
| `uppercase.txt` | 8 upper-case digests | lower-casing before aggregation |
| `formats/whitespace.txt` | 10 tab-separated records | whitespace layout detection |
| `formats/hash_counts.csv` | `hash,count` header plus 10 records | CSV layout and `--csv-header` |
| `formats/plain_hashes.txt` | 10 bare digests | `plain` layout (implicit count 1) |
| `plaintext_guard.txt` | 5 fabricated password-shaped tokens and 1 digest | privacy guard refusal (exit code 3) |

## Expected numbers

| File | Lines | Accepted records | Observations | Malformed |
| --- | ---: | ---: | ---: | ---: |
| `small.txt` | 40 | 40 | 820 | 0 |
| `duplicates.txt` | 16 | 16 | 58 | 0 |
| `overlap_a.txt` | 4 | 4 | 12 | 0 |
| `overlap_b.txt` | 4 | 4 | 20 | 0 |
| `malformed.txt` | 15 | 3 | 24 | 11 (1 blank line) |
| `mixed_algorithms.txt` | 12 | 12 | 42 | 0 |
| `uppercase.txt` | 8 | 8 | 36 | 0 |
| `formats/whitespace.txt` | 10 | 10 | 55 | 0 |
| `formats/hash_counts.csv` | 11 | 10 | 55 | 1 without `--csv-header` |
| `formats/plain_hashes.txt` | 10 | 10 | 10 | 0 |
| `plaintext_guard.txt` | 6 | 1 | 2 | 5 |

These numbers are asserted by the test suite, so a change to the generator that
alters them will fail the build.

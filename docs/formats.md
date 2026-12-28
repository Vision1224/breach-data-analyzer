# Input formats and parsing rules

## Record layouts

| Format | Example | Notes |
| --- | --- | --- |
| `colon` | `5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8:123` | Default layout of most public frequency lists. |
| `whitespace` | `5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8<TAB>123` | Any run of spaces or tabs. |
| `csv` | `5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8,123` | Use `--csv-header` if the first line is a header. |
| `plain` | `5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8` | Implicit frequency of `1` per line. |

`--input-format auto` (the default) samples up to 20 non-empty lines per file
and picks the layout that parses the most of them. A sample line also counts for
a layout when its frequency field is secret-shaped, so a cracked list is still
detected as a two-field file and reaches the privacy guard. Ties are broken in
the order `colon`, `whitespace`, `csv`, `plain`, so detection is deterministic.
If no sample line parses, `colon` is assumed.

## Digest validation

A key is accepted only when it is hexadecimal **and** its length matches a known
digest size:

| Length | Algorithm |
| ---: | --- |
| 32 | MD5 |
| 40 | SHA-1 |
| 56 | SHA-224 |
| 64 | SHA-256 |
| 96 | SHA-384 |
| 128 | SHA-512 |

Accepted digests are lower-cased before aggregation, so `ABCDEF…` and `abcdef…`
are the same key. The count of normalised records appears as
`parsing.uppercase_normalised`.

## Frequency validation

* ASCII digits only — no sign, no separators, no decimals, no exponent.
* Leading zeros are accepted (`007` → `7`).
* `0` is rejected as `zero_count`: a digest that was never observed carries no
  information and would distort the distribution.
* Values above `--max-count` are rejected as `count_too_large`.
* A field that is not an integer is classified by shape. A digit-led broken
  number (`12a`, `1.5`, `0x10`, `+7`) is `non_integer_count`. Anything else that
  is not hexadecimal is a password: a cracked list writes `<digest>:<password>`,
  so the line is `plaintext_suspected` and counts toward
  `--max-plaintext-ratio`. An all-hexadecimal field is digest-shaped material
  and is reported as `non_integer_count`.

## Malformed reason codes

| Reason | Meaning | Example line |
| --- | --- | --- |
| `empty_line` | Blank record, only when `skip_blank_lines` is disabled. | *(empty)* |
| `missing_count` | Layout requires a frequency but none was supplied. | `5baa61…:` |
| `non_integer_count` | Frequency is not a plain decimal integer and is not secret-shaped. | `5baa61…:abc` |
| `negative_count` | Frequency starts with `-`. | `5baa61…:-3` |
| `zero_count` | Frequency is exactly `0`. | `5baa61…:0` |
| `count_too_large` | Frequency exceeds `--max-count`. | `5baa61…:9999999999999999999999` |
| `too_many_fields` | More than two fields, none of them secret-shaped. | `5baa61…:12:34` |
| `invalid_hash_length` | Hex token whose length is not a known digest size. | `0123456789abcdef0123:5` |
| `invalid_hash_charset` | Empty key field or otherwise unusable token. | `:5` |
| `plaintext_suspected` | Non-hexadecimal token, or a password in the frequency or an extra field: refused by the privacy guard. | `NotARealPassword!1:5`, `5baa61…:Summer2024!` |
| `line_too_long` | Record exceeded `--max-line-bytes`. | 5 000 `x` characters |
| `invalid_encoding` | Record is not valid UTF-8. | raw `0xff 0xfe` |
| `binary_content` | Record contains a NUL byte. | raw `0x00 0x01` |
| `unsupported_format` | Internal guard; not reachable through the CLI. | – |

Ordering matters for diagnosis: the **key is validated before the frequency**, so
a CSV header (`hash,count`) is reported as `plaintext_suspected`, while a valid
digest with a broken frequency is reported as `non_integer_count`.

## Bounds

| Bound | Enforced by | Behaviour on breach |
| --- | --- | --- |
| Line length | `--max-line-bytes` (default 4 096) | `line_too_long`; the rest of the line is drained without buffering |
| Frequency | `--max-count` | `count_too_large` |
| Retained evidence | `--issues-limit` (default 50 per file) | further records are counted but not listed |
| Resident keys | `--max-memory-keys` | buffer is sorted and spilled to a run file |
| Exact count table | `--max-distinct-counts` | statistics switch to coarse mode |
| Histogram buckets | `--histogram-bins` | overflow lands in the highest bucket |

## Blank lines and headers

* Blank lines are skipped and counted in `parsing.blank_lines`; they are not
  malformed records.
* `--csv-header` skips a leading non-record line and counts it in
  `parsing.header_lines`.

## Worked example

`fixtures/malformed.txt` contains three valid records and one instance of each
reachable malformed reason:

```console
$ breach-analyzer analyze fixtures/malformed.txt --quiet | sed -n '/PARSING/,/AGGREGATION/p'
PARSING
------------------------------------------------------------------------------
  lines read .............................................................. 15
  accepted records ......................................................... 3
  observations ............................................................ 24
  blank lines .............................................................. 1
  malformed ...................................................... 11 (73.33%)
    binary_content                       1
    count_too_large                      1
    invalid_encoding                     1
    invalid_hash_length                  1
    line_too_long                        1
    missing_count                        1
    negative_count                       1
    non_integer_count                    1
    plaintext_suspected                  1
    too_many_fields                      1
    zero_count                           1
```

The `line_too_long` record is followed by a valid record, which proves the
reader drains the over-long line and keeps parsing.

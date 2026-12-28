"""Tests for the streaming parser: formats, bounds and malformed detection."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from breach_analyzer.errors import InputError
from breach_analyzer.parsing import (
    MalformedReason,
    ParserConfig,
    RecordFormat,
    StreamingParser,
    detect_format,
)

SHA1_A = "a" * 40
SHA1_B = "b" * 40


def parse(data: bytes, **config) -> tuple[StreamingParser, list]:
    parser = StreamingParser(ParserConfig(**config))
    return parser, list(parser.parse_bytes(data))


def reasons(parser: StreamingParser) -> dict:
    return dict(parser.stats.malformed)


def test_colon_records_are_parsed_with_counts() -> None:
    parser, records = parse(f"{SHA1_A}:5\n{SHA1_B}:7\n".encode())
    assert [(record.key, record.count) for record in records] == [(SHA1_A, 5), (SHA1_B, 7)]
    assert parser.stats.records == 2
    assert parser.stats.observations == 12
    assert parser.detected_format is RecordFormat.COLON


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (f"{SHA1_A}\t3\n".encode(), RecordFormat.WHITESPACE),
        (f"{SHA1_A},3\n".encode(), RecordFormat.CSV),
        (f"{SHA1_A}\n".encode(), RecordFormat.PLAIN),
        (f"{SHA1_A}:3\n".encode(), RecordFormat.COLON),
    ],
)
def test_format_autodetection(payload: bytes, expected: RecordFormat) -> None:
    parser, records = parse(payload)
    assert parser.detected_format is expected
    assert len(records) == 1


def test_plain_format_implies_count_of_one() -> None:
    _, records = parse(f"{SHA1_A}\n{SHA1_B}\n".encode(), record_format=RecordFormat.PLAIN)
    assert [record.count for record in records] == [1, 1]


def test_explicit_format_overrides_detection() -> None:
    parser, records = parse(f"{SHA1_A} 4\n".encode(), record_format=RecordFormat.WHITESPACE)
    assert parser.detected_format is RecordFormat.WHITESPACE
    assert records[0].count == 4


def test_uppercase_digests_are_normalised() -> None:
    parser, records = parse(f"{SHA1_A.upper()}:2\n".encode())
    assert records[0].key == SHA1_A
    assert parser.stats.uppercase_normalised == 1


def test_blank_lines_are_skipped_by_default() -> None:
    parser, records = parse(f"\n\n{SHA1_A}:1\n\n".encode())
    assert len(records) == 1
    assert parser.stats.blank_lines == 3
    assert parser.stats.malformed_total == 0


def test_blank_lines_rejected_when_skipping_disabled() -> None:
    parser, records = parse(b"\n\n", skip_blank_lines=False)
    assert records == []
    assert reasons(parser) == {MalformedReason.EMPTY_LINE.value: 2}


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        (f"{SHA1_A}:", MalformedReason.MISSING_COUNT),
        (f"{SHA1_A}:abc", MalformedReason.NON_INTEGER_COUNT),
        (f"{SHA1_A}:-3", MalformedReason.NEGATIVE_COUNT),
        (f"{SHA1_A}:0", MalformedReason.ZERO_COUNT),
        (f"{SHA1_A}:12:34", MalformedReason.TOO_MANY_FIELDS),
        ("NotARealPassword!1:5", MalformedReason.PLAINTEXT_SUSPECTED),
        ("0123456789abcdef0123:5", MalformedReason.INVALID_HASH_LENGTH),
        (f"{SHA1_A}:9999999999999999999999", MalformedReason.COUNT_TOO_LARGE),
    ],
)
def test_malformed_reasons(line: str, reason: MalformedReason) -> None:
    parser, records = parse(f"{line}\n".encode())
    assert records == []
    assert reasons(parser) == {reason.value: 1}


def test_non_hex_digest_of_valid_length_is_rejected() -> None:
    parser, records = parse(("g" * 40 + ":1\n").encode())
    assert records == []
    assert reasons(parser) == {MalformedReason.PLAINTEXT_SUSPECTED.value: 1}
    assert parser.stats.plaintext_candidates == 1


def test_binary_and_invalid_encoding_are_rejected() -> None:
    parser, records = parse(b"\x00\x01binary\xff:1\n\xff\xfe\n")
    assert records == []
    assert reasons(parser) == {
        MalformedReason.BINARY_CONTENT.value: 1,
        MalformedReason.INVALID_ENCODING.value: 1,
    }


def test_overlong_line_is_rejected_without_reading_it_whole() -> None:
    payload = b"x" * 10_000 + b"\n" + f"{SHA1_A}:3\n".encode()
    parser, records = parse(payload, max_line_bytes=64)
    assert reasons(parser) == {MalformedReason.LINE_TOO_LONG.value: 1}
    assert [record.key for record in records] == [SHA1_A]
    assert parser.stats.max_line_bytes <= 64


def test_reader_never_buffers_more_than_the_bound() -> None:
    payload = b"y" * 100_000 + b"\n" + f"{SHA1_A}:1\n".encode()
    parser = StreamingParser(ParserConfig(max_line_bytes=64))
    consumed = list(parser.parse_bytes(payload))
    assert len(consumed) == 1
    assert parser.stats.max_line_bytes <= 64


def test_issues_are_capped_and_carry_line_numbers() -> None:
    payload = b"".join(f"bad-line-{index}:x\n".encode() for index in range(30))
    parser, _ = parse(payload, collect_issues_limit=5)
    assert parser.stats.malformed_total == 30
    assert len(parser.issues) == 5
    assert parser.issues[0].line_number == 1
    assert parser.issues[0].reason is MalformedReason.PLAINTEXT_SUSPECTED
    assert "bad-line" not in parser.issues[0].detail


def test_csv_header_can_be_skipped() -> None:
    parser, records = parse(
        f"hash,count\n{SHA1_A},4\n".encode(),
        record_format=RecordFormat.CSV,
        csv_has_header=True,
    )
    assert parser.stats.header_lines == 1
    assert [record.count for record in records] == [4]
    assert parser.stats.malformed_total == 0


def test_csv_header_is_rejected_without_the_flag() -> None:
    parser, records = parse(
        f"hash,count\n{SHA1_A},4\n".encode(), record_format=RecordFormat.CSV
    )
    assert len(records) == 1
    assert MalformedReason.PLAINTEXT_SUSPECTED.value in reasons(parser)


def test_max_count_is_enforced() -> None:
    parser, records = parse(f"{SHA1_A}:11\n".encode(), max_count=10)
    assert records == []
    assert reasons(parser) == {MalformedReason.COUNT_TOO_LARGE.value: 1}


def test_leading_zero_and_signed_counts() -> None:
    _, records = parse(f"{SHA1_A}:007\n".encode())
    assert records[0].count == 7
    parser, records = parse(f"{SHA1_A}:+7\n".encode())
    assert records == []
    assert reasons(parser) == {MalformedReason.NON_INTEGER_COUNT.value: 1}


def test_config_validation() -> None:
    with pytest.raises(InputError):
        ParserConfig(max_line_bytes=8).validate()
    with pytest.raises(InputError):
        ParserConfig(max_count=0).validate()


def test_missing_input_file_raises() -> None:
    parser = StreamingParser()
    with pytest.raises(InputError):
        list(parser.parse_path("/nonexistent/dataset.txt"))


def test_directory_input_raises(tmp_path: Path) -> None:
    parser = StreamingParser()
    with pytest.raises(InputError):
        list(parser.parse_path(str(tmp_path)))


def test_gzip_input_is_transparently_decompressed(fixtures_dir: Path) -> None:
    parser = StreamingParser()
    records = list(parser.parse_path(str(fixtures_dir / "small.txt.gz")))
    plain = StreamingParser()
    plain_records = list(plain.parse_path(str(fixtures_dir / "small.txt")))
    assert records == plain_records
    assert len(records) == 40


def test_truncated_gzip_input_raises_input_error(tmp_path: Path) -> None:
    import gzip

    payload = gzip.compress(f"{SHA1_A}:5\n".encode())
    path = tmp_path / "truncated.txt.gz"
    path.write_bytes(payload[:-8])
    parser = StreamingParser()
    with pytest.raises(InputError):
        list(parser.parse_path(str(path)))


def test_digest_matches_manual_sha256(tmp_path: Path) -> None:
    import hashlib

    payload = f"{SHA1_A}:1\n{SHA1_B}:2\n".encode()
    path = tmp_path / "data.txt"
    path.write_bytes(payload)
    parser = StreamingParser()
    list(parser.parse_path(str(path)))
    assert parser.digest.hexdigest() == hashlib.sha256(payload).hexdigest()


def test_non_seekable_stream_autodetection() -> None:
    class NonSeekable(io.RawIOBase):
        def __init__(self, data: bytes) -> None:
            self._buffer = io.BytesIO(data)

        def readable(self) -> bool:
            return True

        def readline(self, size: int = -1) -> bytes:  # type: ignore[override]
            return self._buffer.readline(size)

        def seekable(self) -> bool:
            return False

    parser = StreamingParser()
    records = list(parser.parse_stream(NonSeekable(f"{SHA1_A}\t2\n".encode())))
    assert [record.count for record in records] == [2]
    assert parser.detected_format is RecordFormat.WHITESPACE


def test_stats_dict_is_json_ready() -> None:
    parser, _ = parse(f"{SHA1_A}:1\nnot-hex:x\n".encode())
    payload = parser.stats.as_dict()
    assert payload["records"] == 1
    assert payload["malformed_by_reason"] == {MalformedReason.PLAINTEXT_SUSPECTED.value: 1}
    assert payload["hash_algorithms"] == {"sha1": 1}


def test_detect_format_defaults_to_colon_for_garbage() -> None:
    assert detect_format([]) is RecordFormat.COLON
    assert detect_format(["garbage", "more garbage"]) is RecordFormat.COLON


def test_permissive_mode_rejects_non_hex_tokens() -> None:
    parser, records = parse("NotARealPassword!1:2\n".encode(), strict_hashes=False)
    assert records == []
    assert parser.stats.plaintext_candidates == 1
    assert reasons(parser) == {MalformedReason.PLAINTEXT_SUSPECTED.value: 1}


def test_permissive_mode_without_aggregation_rejects_plaintext() -> None:
    parser, records = parse("NotARealPassword!1:2\n".encode(), strict_hashes=False)
    assert records == []
    assert reasons(parser) == {MalformedReason.PLAINTEXT_SUSPECTED.value: 1}

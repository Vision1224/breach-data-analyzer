"""Regression tests for six defects reported by an automated review.

Each section starts with a claim, exercises the reported boundary and then the
boundaries on either side of it. Every payload is synthetic and generated here.
"""

from __future__ import annotations

import hashlib
import io
import json
import statistics
import tracemalloc
from pathlib import Path

import pytest

from breach_analyzer import cli
from breach_analyzer.analysis import AnalysisOptions, analyze
from breach_analyzer.parsing import (
    MalformedReason,
    ParserConfig,
    RecordFormat,
    StreamingParser,
)
from breach_analyzer.privacy import mask
from breach_analyzer.reporting import render
from breach_analyzer.stats import LogHistogram, StatsAccumulator

MAX_LINE = 64
PASSWORD = "Summer2024!"


def _digest(index: int, length: int = 40) -> str:
    return hashlib.sha256(f"codex-review:{index}:{length}".encode()).hexdigest()[:length]


def _parse(payload: bytes, **config):
    parser = StreamingParser(ParserConfig(**config))
    return parser, list(parser.parse_bytes(payload))


# --------------------------------------------------------------------------- #
# 1. Format-detection sampling must use a fixed budget
# --------------------------------------------------------------------------- #


class _NonSeekableStream(io.RawIOBase):
    def __init__(self, data: bytes) -> None:
        self._buffer = io.BytesIO(data)

    def readable(self) -> bool:
        return True

    def readline(self, size: int = -1) -> bytes:  # type: ignore[override]
        return self._buffer.readline(size)

    def seekable(self) -> bool:
        return False


def _peak_parse_stream(stream: io.RawIOBase) -> int:
    parser = StreamingParser(ParserConfig())
    tracemalloc.start()
    try:
        for _ in parser.parse_stream(stream):
            pass
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def _peak_parse_bytes(payload: bytes) -> int:
    return _peak_parse_stream(io.BytesIO(payload))


@pytest.mark.parametrize(
    "unit", [b" " * 31 + b"\n", b"\xff" * 31 + b"\n"], ids=["whitespace", "invalid-utf8"]
)
def test_sampling_memory_does_not_grow_with_junk_lines(unit: bytes) -> None:
    small = unit * (200 * 1024 // len(unit))
    large = unit * (2 * 1024 * 1024 // len(unit))
    small_peak = _peak_parse_bytes(small)
    large_peak = _peak_parse_bytes(large)
    assert large_peak < small_peak * 2 + 256 * 1024, (small_peak, large_peak)


@pytest.mark.parametrize(
    "unit", [b" " * 31 + b"\n", b"\xff" * 31 + b"\n"], ids=["whitespace", "invalid-utf8"]
)
def test_non_seekable_sampling_memory_is_also_bounded(unit: bytes) -> None:
    small = unit * (200 * 1024 // len(unit))
    large = unit * (2 * 1024 * 1024 // len(unit))
    small_peak = _peak_parse_stream(_NonSeekableStream(small))
    large_peak = _peak_parse_stream(_NonSeekableStream(large))
    assert large_peak < small_peak * 2 + 256 * 1024, (small_peak, large_peak)


def test_sampling_still_detects_the_format_after_leading_blanks() -> None:
    payload = b"\n" * 100 + f"{_digest(0)}\t3\n".encode()
    parser, records = _parse(payload)
    assert parser.detected_format is RecordFormat.WHITESPACE
    assert [record.count for record in records] == [3]


FORMAT_SEPARATORS = {
    "tab": ("\t", RecordFormat.WHITESPACE),
    "space": (" ", RecordFormat.WHITESPACE),
    "comma": (",", RecordFormat.CSV),
    "colon": (":", RecordFormat.COLON),
}
JUNK_CASES = [
    ("blank", 1001),
    ("blank", 5000),
    ("blank", 200 * 1024),
    ("invalid", 1001),
    ("invalid", 5000),
    ("invalid", 100 * 1024),
]
SAMPLING_BUDGET_BOUNDARIES = [999, 1000, 1001, 128 * 1024 - 1, 128 * 1024, 128 * 1024 + 1]


def _junk_payload(kind: str, units: int) -> bytes:
    return (b"\n" if kind == "blank" else b"\xff\n") * units


def _records_payload(separator: str) -> bytes:
    return "".join(
        f"{_digest(1000 + index)}{separator}{index + 1}\n" for index in range(30)
    ).encode()


def _assert_all_records(
    parser: StreamingParser, records: list, expected_format: RecordFormat
) -> None:
    assert [record.count for record in records] == list(range(1, 31))
    assert parser.stats.records == 30
    assert parser.stats.observations == 465
    assert parser.detected_format is expected_format


@pytest.mark.parametrize("junk_kind,units", JUNK_CASES, ids=[f"{k}-{u}" for k, u in JUNK_CASES])
@pytest.mark.parametrize("layout", FORMAT_SEPARATORS, ids=FORMAT_SEPARATORS.keys())
def test_valid_records_after_a_large_junk_prefix(junk_kind: str, units: int, layout: str) -> None:
    separator, expected_format = FORMAT_SEPARATORS[layout]
    payload = _junk_payload(junk_kind, units) + _records_payload(separator)
    parser, records = _parse(payload)
    _assert_all_records(parser, records, expected_format)
    if junk_kind == "blank":
        assert parser.stats.blank_lines == units
    else:
        assert parser.stats.malformed[MalformedReason.INVALID_ENCODING.value] == units


@pytest.mark.parametrize("junk_bytes", SAMPLING_BUDGET_BOUNDARIES)
@pytest.mark.parametrize("layout", FORMAT_SEPARATORS, ids=FORMAT_SEPARATORS.keys())
def test_valid_records_at_the_sampling_budget_boundary(junk_bytes: int, layout: str) -> None:
    separator, expected_format = FORMAT_SEPARATORS[layout]
    payload = b"\n" * junk_bytes + _records_payload(separator)
    parser, records = _parse(payload)
    _assert_all_records(parser, records, expected_format)
    assert parser.stats.blank_lines == junk_bytes


@pytest.mark.parametrize("layout", FORMAT_SEPARATORS, ids=FORMAT_SEPARATORS.keys())
@pytest.mark.parametrize("units", [1001, 5000])
def test_non_seekable_detection_after_a_large_junk_prefix(layout: str, units: int) -> None:
    separator, expected_format = FORMAT_SEPARATORS[layout]
    payload = _junk_payload("blank", units) + _records_payload(separator)
    parser = StreamingParser(ParserConfig())
    records = list(parser.parse_stream(_NonSeekableStream(payload)))
    _assert_all_records(parser, records, expected_format)
    assert parser.stats.blank_lines == units


# --------------------------------------------------------------------------- #
# 2. An over-long physical line must not swallow the next record
# --------------------------------------------------------------------------- #


def test_overlong_line_ending_with_newline_keeps_the_next_record() -> None:
    junk = b"z" * MAX_LINE + b"\n"  # exactly max_line_bytes + 1 bytes including the newline
    valid = f"{_digest(1)}:7\n".encode()
    payload = junk + valid + b"not-hex:1\n"
    parser, records = _parse(payload, max_line_bytes=MAX_LINE)

    assert [record.count for record in records] == [7]
    assert parser.stats.records == 1
    assert parser.stats.lines_read == 3
    assert dict(parser.stats.malformed) == {
        MalformedReason.LINE_TOO_LONG.value: 1,
        MalformedReason.PLAINTEXT_SUSPECTED.value: 1,
    }
    assert [(issue.line_number, issue.reason.value) for issue in parser.issues] == [
        (1, MalformedReason.LINE_TOO_LONG.value),
        (3, MalformedReason.PLAINTEXT_SUSPECTED.value),
    ]


@pytest.mark.parametrize("junk_len", [MAX_LINE - 1, MAX_LINE, MAX_LINE + 1, MAX_LINE + 2])
@pytest.mark.parametrize("ending", [b"\n", b"\r\n"], ids=["lf", "crlf"])
def test_physical_line_boundary_never_drops_the_next_record(junk_len: int, ending: bytes) -> None:
    junk = b"z" * junk_len + ending
    payload = junk + f"{_digest(2)}:7\n".encode()
    parser, records = _parse(payload, max_line_bytes=MAX_LINE)

    assert [record.count for record in records] == [7]
    assert parser.stats.lines_read == 2
    expected = (
        MalformedReason.LINE_TOO_LONG.value
        if len(junk) > MAX_LINE
        else MalformedReason.PLAINTEXT_SUSPECTED.value
    )
    assert dict(parser.stats.malformed) == {expected: 1}


@pytest.mark.parametrize("junk_len", [MAX_LINE - 1, MAX_LINE, MAX_LINE + 1, MAX_LINE + 2])
@pytest.mark.parametrize("ending", [None, b"\n", b"\r\n"], ids=["eof", "lf", "crlf"])
def test_physical_line_boundary_as_the_last_line(junk_len: int, ending: bytes) -> None:
    junk = b"z" * junk_len + (ending or b"")
    parser, records = _parse(junk, max_line_bytes=MAX_LINE)

    assert records == []
    assert parser.stats.lines_read == 1
    expected = (
        MalformedReason.LINE_TOO_LONG.value
        if len(junk) > MAX_LINE
        else MalformedReason.PLAINTEXT_SUSPECTED.value
    )
    assert dict(parser.stats.malformed) == {expected: 1}


# --------------------------------------------------------------------------- #
# 3. A plaintext key must be validated in the too-many-fields branch
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("separator", [":", "\t", ",", " "], ids=["colon", "tab", "comma", "space"])
@pytest.mark.parametrize("position", [0, 1, 2], ids=["key", "second", "third"])
def test_plaintext_is_checked_in_every_field_position(separator: str, position: int) -> None:
    fields = [_digest(3), "1", "2"]
    fields[position] = PASSWORD
    line = separator.join(fields)
    payload = (line + "\n" + separator.join([_digest(4), "5"]) + "\n").encode()
    parser, records = _parse(payload)

    assert [record.count for record in records] == [5]
    assert parser.stats.plaintext_candidates == 1
    assert dict(parser.stats.malformed) == {MalformedReason.PLAINTEXT_SUSPECTED.value: 1}


def test_plaintext_key_and_extra_field_count_once_per_line() -> None:
    line = f"{PASSWORD}:1:{PASSWORD}"
    parser, records = _parse((line + "\n").encode())
    assert records == []
    assert parser.stats.plaintext_candidates == 1
    assert dict(parser.stats.malformed) == {MalformedReason.PLAINTEXT_SUSPECTED.value: 1}


def test_too_many_fields_with_plaintext_key_is_refused_at_cli(tmp_path: Path, capsys) -> None:
    dataset = tmp_path / "mixed.txt"
    dataset.write_text(f"{PASSWORD}:1:2\n{_digest(5)}:1\n", encoding="utf-8")
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE
    assert PASSWORD not in captured.out
    assert PASSWORD not in captured.err


def test_rejected_plaintext_key_never_reaches_artifacts(tmp_path: Path) -> None:
    dataset = tmp_path / "mixed.txt"
    dataset.write_text(f"{PASSWORD}:1:2\n{_digest(6)}:1\n", encoding="utf-8")
    spill_dir = tmp_path / "spill"
    report_dir = tmp_path / "reports"
    code = cli.main(
        [
            "analyze",
            str(dataset),
            "--no-fail-on-unsafe",
            "--max-memory-keys",
            "1",
            "--temp-dir",
            str(spill_dir),
            "--report-dir",
            str(report_dir),
            "--max-malformed-ratio",
            "1.0",
            "--quiet",
        ]
    )
    assert code == cli.EXIT_OK
    artifacts = sorted(report_dir.iterdir())
    if spill_dir.exists():
        artifacts += sorted(spill_dir.iterdir())
    for path in artifacts:
        assert PASSWORD not in path.read_text(encoding="utf-8", errors="replace")
        assert PASSWORD not in path.name


# --------------------------------------------------------------------------- #
# 4. A full digest is never shown unless --include-full-hashes is given
# --------------------------------------------------------------------------- #


def _requested_visible(visible: object, length: int) -> int:
    return {"length-1": length - 1, "length": length, "length+1": length + 1}.get(visible, 0)


@pytest.mark.parametrize("length", [32, 40, 64], ids=["md5", "sha1", "sha256"])
@pytest.mark.parametrize("visible", ["length-1", "length", "length+1", 0])
def test_mask_never_renders_a_complete_digest(length: int, visible: object) -> None:
    digest = ("abcdef0123456789" * 8)[:length]
    amount = _requested_visible(visible, length)
    masked = mask(digest, amount)
    assert digest not in masked
    if amount >= length:
        assert len(masked) <= length // 2 + 1


@pytest.mark.parametrize("length", [32, 40, 64], ids=["md5", "sha1", "sha256"])
@pytest.mark.parametrize("visible", ["length-1", "length", "length+1", 0])
def test_every_renderer_hides_a_complete_digest(
    tmp_path: Path, length: int, visible: object
) -> None:
    digest = ("abcdef0123456789" * 8)[:length]
    dataset = tmp_path / f"data-{length}.txt"
    dataset.write_text(f"{digest}:3\n", encoding="utf-8")
    amount = _requested_visible(visible, length)
    report = analyze(
        AnalysisOptions(
            paths=[str(dataset)],
            deterministic=True,
            top_k=1,
            mask_visible=amount,
        )
    )
    assert report["privacy"]["digests_masked"] is True
    for fmt in ("json", "text", "markdown"):
        rendered = render(report, fmt)
        assert digest not in rendered, f"{fmt} leaked a complete {length}-character digest"


def test_full_digest_is_visible_only_when_requested(tmp_path: Path) -> None:
    digest = _digest(7, 40)
    dataset = tmp_path / "data.txt"
    dataset.write_text(f"{digest}:3\n", encoding="utf-8")
    report = analyze(
        AnalysisOptions(
            paths=[str(dataset)],
            deterministic=True,
            top_k=1,
            mask_visible=40,
            include_full_hashes=True,
        )
    )
    assert report["privacy"]["digests_masked"] is False
    assert digest in render(report, "json")


# --------------------------------------------------------------------------- #
# 5. Histogram overflow labels and fallback quantiles must stay correct
# --------------------------------------------------------------------------- #

HISTOGRAM_VALUES = [1, 2, 3, 4, 8, 16, 32, 64, 128, 256, 512, 1024]
HISTOGRAM_ORDERS = {
    "ascending": HISTOGRAM_VALUES,
    "descending": list(reversed(HISTOGRAM_VALUES)),
    "mixed": [1024, 1, 512, 2, 256, 3, 128, 4, 64, 8, 32, 16],
}


@pytest.mark.parametrize("order", list(HISTOGRAM_ORDERS.values()), ids=list(HISTOGRAM_ORDERS))
def test_histogram_overflow_label_covers_every_value_it_holds(order: list[int]) -> None:
    histogram = LogHistogram(max_buckets=8)
    for value in order:
        histogram.add(value)
    buckets = histogram.as_list()
    assert sum(bucket["keys"] for bucket in buckets) == len(HISTOGRAM_VALUES)
    assert len(buckets) <= 8
    for value in HISTOGRAM_VALUES:
        assert any(bucket["lower"] <= value <= bucket["upper"] for bucket in buckets), (
            f"value {value} is outside every label: {buckets}"
        )


@pytest.mark.parametrize("order", list(HISTOGRAM_ORDERS.values()), ids=list(HISTOGRAM_ORDERS))
def test_histogram_fallback_quantiles_stay_inside_the_true_bucket(order: list[int]) -> None:
    coarse = StatsAccumulator(max_distinct_counts=1, histogram_bins=8)
    exact = StatsAccumulator()
    for index, value in enumerate(order):
        coarse.add(f"k{index}", value)
        exact.add(f"k{index}", value)
    summary = coarse.summary()
    assert summary["quantile_method"] == "log_histogram"
    buckets = summary["histogram"]
    for quantile, key in ((0.5, "median_count"), (0.9, "p90_count"), (0.99, "p99_count")):
        true_value = exact.quantile(quantile)
        fallback = summary[key]
        containing = [
            bucket for bucket in buckets if bucket["lower"] <= true_value <= bucket["upper"]
        ]
        assert containing, f"no label contains the true {key} {true_value}: {buckets}"
        assert any(bucket["lower"] <= fallback <= bucket["upper"] for bucket in containing), (
            f"fallback {key} {fallback} is outside the true bucket {containing}"
        )
        assert min(HISTOGRAM_VALUES) <= fallback <= max(HISTOGRAM_VALUES)


def test_histogram_label_is_never_narrower_than_a_value_in_it() -> None:
    histogram = LogHistogram(max_buckets=4)
    values = [1, 2, 3, 4, 5, 9, 17, 33, 65, 129, 257, 513, 1025]
    for value in values:
        histogram.add(value)
    for bucket in histogram.as_list():
        assert bucket["lower"] <= bucket["upper"]
    for value in values:
        assert any(bucket["lower"] <= value <= bucket["upper"] for bucket in histogram.as_list())


# --------------------------------------------------------------------------- #
# 6. Standard deviation must keep integer precision
# --------------------------------------------------------------------------- #


def test_standard_deviation_of_large_close_counts_is_not_zero() -> None:
    accumulator = StatsAccumulator()
    accumulator.add("a", 1_000_000_000)
    accumulator.add("b", 1_000_000_001)
    assert accumulator.summary()["stddev_count"] == pytest.approx(0.5)


@pytest.mark.parametrize(
    "values",
    [
        [1_000_000_000, 1_000_000_001],
        [1_000_000_000, 1_000_000_001, 1_000_000_002, 1_000_000_001],
        [10**15, 10**15 + 3, 10**15 + 7, 10**15 + 3, 10**15 + 11],
    ],
)
def test_standard_deviation_matches_pstdev_for_exact_integers(values: list[int]) -> None:
    accumulator = StatsAccumulator()
    for index, value in enumerate(values):
        accumulator.add(f"k{index}", value)
    # The report publishes stddev rounded to six decimal places.
    assert accumulator.summary()["stddev_count"] == pytest.approx(
        statistics.pstdev(values), abs=1e-6
    )


def test_stddev_is_never_zero_for_distinct_counts() -> None:
    accumulator = StatsAccumulator()
    for index, value in enumerate([100, 101, 100, 102]):
        accumulator.add(f"k{index}", value)
    assert accumulator.summary()["stddev_count"] > 0.0


# --------------------------------------------------------------------------- #
# Plaintext never reaches a report through a rejected extra field
# --------------------------------------------------------------------------- #


def test_too_many_fields_secret_never_reaches_a_rendered_report(tmp_path: Path) -> None:
    dataset = tmp_path / "mixed.txt"
    dataset.write_text(f"{_digest(8)}:1:{PASSWORD}\n{_digest(9)}:1\n", encoding="utf-8")
    report = analyze(
        AnalysisOptions(
            paths=[str(dataset)],
            deterministic=True,
            fail_on_unsafe=False,
            max_malformed_ratio=1.0,
        )
    )
    assert report["parsing"]["plaintext_candidates"] == 1
    payload = json.dumps(report)
    assert PASSWORD not in payload
    for fmt in ("text", "markdown"):
        assert PASSWORD not in render(report, fmt)


# --------------------------------------------------------------------------- #
# 7. Every field is checked even when the key has the wrong hash length
# --------------------------------------------------------------------------- #

PLAINTEXT_KEY_LENGTHS = [31, 32, 33, 39, 40, 41]
PLAINTEXT_POSITIONS = ["second", "third"]


def _hex_key(length: int) -> str:
    return _digest(500 + length, length)


def _line_with_plaintext_field(length: int, layout: str, position: str) -> tuple[str, str]:
    separator, _ = FORMAT_SEPARATORS[layout]
    token = f"FakePw{length}{position}!"
    key = _hex_key(length)
    if position == "second":
        return f"{key}{separator}{token}", token
    return f"{key}{separator}1{separator}{token}", token


@pytest.mark.parametrize("length", PLAINTEXT_KEY_LENGTHS)
@pytest.mark.parametrize("layout", FORMAT_SEPARATORS, ids=FORMAT_SEPARATORS.keys())
@pytest.mark.parametrize("position", PLAINTEXT_POSITIONS)
def test_plaintext_field_is_caught_regardless_of_key_hash_length(
    length: int, layout: str, position: str
) -> None:
    _, expected_format = FORMAT_SEPARATORS[layout]
    line, _ = _line_with_plaintext_field(length, layout, position)
    parser, records = _parse((line + "\n").encode(), record_format=expected_format)
    assert records == []
    assert parser.stats.plaintext_candidates == 1
    assert dict(parser.stats.malformed) == {MalformedReason.PLAINTEXT_SUSPECTED.value: 1}


@pytest.mark.parametrize("length", PLAINTEXT_KEY_LENGTHS)
@pytest.mark.parametrize("layout", FORMAT_SEPARATORS, ids=FORMAT_SEPARATORS.keys())
@pytest.mark.parametrize("position", PLAINTEXT_POSITIONS)
def test_cli_refuses_plaintext_field_regardless_of_key_hash_length(
    tmp_path: Path, capsys, length: int, layout: str, position: str
) -> None:
    _, expected_format = FORMAT_SEPARATORS[layout]
    line, token = _line_with_plaintext_field(length, layout, position)
    dataset = tmp_path / f"plaintext-{length}-{layout}-{position}.txt"
    dataset.write_text(line + "\n", encoding="utf-8")

    code = cli.main(["analyze", str(dataset), "--input-format", expected_format.value, "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE
    assert token not in captured.out
    assert token not in captured.err


def test_plaintext_fields_count_once_per_line() -> None:
    key = _hex_key(31)
    line = f"{key}:FakePwSecond!:FakePwThird!"
    parser, records = _parse(line.encode(), record_format=RecordFormat.COLON)
    assert records == []
    assert parser.stats.plaintext_candidates == 1
    assert dict(parser.stats.malformed) == {MalformedReason.PLAINTEXT_SUSPECTED.value: 1}


def test_wrong_length_key_plaintext_is_never_rendered(tmp_path: Path, capsys) -> None:
    key = _hex_key(31)
    token = "FakePwNeverShown!"
    dataset = tmp_path / "plaintext.txt"
    dataset.write_text(f"{key}:{token}\n", encoding="utf-8")
    code = cli.main(
        [
            "analyze",
            str(dataset),
            "--no-fail-on-unsafe",
            "--max-malformed-ratio",
            "1.0",
            "--report-format",
            "json",
            "--quiet",
        ]
    )
    captured = capsys.readouterr()
    assert code == cli.EXIT_OK
    assert json.loads(captured.out)["parsing"]["plaintext_candidates"] == 1
    assert token not in captured.out
    assert token not in captured.err


# --------------------------------------------------------------------------- #
# 8. Masking caps every key at half its length, not only classified digests
# --------------------------------------------------------------------------- #

MASK_KEY_LENGTHS = [31, 32, 33, 39, 40, 41]
VISIBLE_KINDS = ["half-1", "half", "half+1", "length"]


def _visible_amount(kind: str, length: int) -> int:
    half = length // 2
    return {"half-1": half - 1, "half": half, "half+1": half + 1, "length": length}[kind]


def _assert_half_cap(report: dict, key: str) -> None:
    prefixes = [item["hash_prefix"] for item in report["frequency"]["top_hashes"]]
    assert prefixes
    for prefix in prefixes:
        assert prefix.endswith("\u2026")
        assert len(prefix) - 1 <= len(key) // 2
    for fmt in ("json", "text", "markdown"):
        assert key not in render(report, fmt)


@pytest.mark.parametrize("length", MASK_KEY_LENGTHS)
@pytest.mark.parametrize("strict", [True, False], ids=["strict", "permissive"])
@pytest.mark.parametrize("visible_kind", VISIBLE_KINDS)
def test_mask_visible_never_shows_more_than_half_a_key(
    tmp_path: Path, length: int, strict: bool, visible_kind: str
) -> None:
    key = _hex_key(length)
    dataset = tmp_path / f"key-{length}-{strict}-{visible_kind}.txt"
    dataset.write_text(f"{key}:3\n", encoding="utf-8")
    report = analyze(
        AnalysisOptions(
            paths=[str(dataset)],
            deterministic=True,
            top_k=1,
            strict_hashes=strict,
            mask_visible=_visible_amount(visible_kind, length),
            fail_on_unsafe=False,
            max_malformed_ratio=1.0,
        )
    )
    if report["frequency"]["top_hashes"]:
        _assert_half_cap(report, key)
    else:
        # Strict mode deliberately refuses an unnamed key length.
        assert strict and length not in (32, 40)
        for fmt in ("json", "text", "markdown"):
            assert key not in render(report, fmt)


def test_permissive_sixteen_hex_key_shows_at_most_half(tmp_path: Path) -> None:
    key = _hex_key(16)
    dataset = tmp_path / "key-16.txt"
    dataset.write_text(f"{key}:3\n", encoding="utf-8")
    report = analyze(
        AnalysisOptions(
            paths=[str(dataset)],
            deterministic=True,
            top_k=1,
            strict_hashes=False,
            mask_visible=15,
        )
    )
    _assert_half_cap(report, key)

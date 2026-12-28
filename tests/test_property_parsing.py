"""Property-based tests for parsing, merging and duplicate aggregation.

The generators below span the whole accepted input space: every supported digest
length, both key cases, all record layouts, optional blank lines, both line
endings, an optional BOM and an optional final newline. Each test asserts exact
records and exact statistics rather than bounds.
"""
from __future__ import annotations

import hashlib
import io
import os
import tempfile
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from hypothesis import given, settings
from hypothesis import strategies as st

from breach_analyzer.aggregator import BoundedAggregator
from breach_analyzer.parsing import (
    ParsedRecord,
    ParserConfig,
    RecordFormat,
    StreamingParser,
)
from breach_analyzer.privacy import HASH_ALGORITHMS

HEX_CHARS = "0123456789abcdefABCDEF"
HASH_LENGTHS = tuple(sorted(HASH_ALGORITHMS))
LINE_ENDINGS = ("\n", "\r\n")
SEPARATORS = {
    RecordFormat.COLON: (":", ": ", " : "),
    RecordFormat.WHITESPACE: (" ", "\t", "  "),
    RecordFormat.CSV: (",", ", ", " , "),
    RecordFormat.PLAIN: ("",),
}
PADDINGS = ("", " ", "  ")
CSV_HEADER = "digest,frequency"


@st.composite
def hex_digest(draw) -> str:
    """Draw a hex key of one of the six digest lengths, in either case."""
    length = draw(st.sampled_from(HASH_LENGTHS))
    return draw(st.text(alphabet=HEX_CHARS, min_size=length, max_size=length))


@st.composite
def permissive_hex_key(draw) -> str:
    """Draw any hex key accepted by permissive mode: eight or more characters."""
    length = draw(st.integers(min_value=8, max_value=128))
    return draw(st.text(alphabet=HEX_CHARS, min_size=length, max_size=length))


@st.composite
def decimal_count(draw) -> Tuple[str, int, int]:
    """Draw a positive frequency, optionally zero-padded as real exports are."""
    value = draw(st.integers(min_value=1, max_value=10**12))
    leading_zeros = draw(st.integers(min_value=0, max_value=3))
    return "0" * leading_zeros + str(value), value, leading_zeros


@dataclass(frozen=True)
class ValidFile:
    payload: bytes
    records: Tuple[ParsedRecord, ...]
    detected_format: RecordFormat
    lines_read: int
    blank_lines: int
    header_lines: int
    observations: int
    algorithms: Counter
    bytes_read: int
    max_line_bytes: int
    uppercase_normalised: int
    counts_leading_zero: int
    digest: str


def _strip_bom(text: str) -> str:
    return text[1:] if text.startswith("\ufeff") else text


def _render_line(
    record_format: RecordFormat,
    key: str,
    count_field: str,
    separator: str,
    padding: str,
) -> str:
    body = key if record_format is RecordFormat.PLAIN else key + separator + count_field
    return padding + body + padding


@st.composite
def valid_file(
    draw,
    record_format: Optional[RecordFormat] = None,
    csv_header: bool = False,
    permissive: bool = False,
) -> ValidFile:
    if csv_header:
        record_format = RecordFormat.CSV
    elif record_format is None:
        record_format = draw(
            st.sampled_from(
                (
                    RecordFormat.COLON,
                    RecordFormat.WHITESPACE,
                    RecordFormat.CSV,
                    RecordFormat.PLAIN,
                )
            )
        )

    record_count = draw(st.integers(min_value=1, max_value=25))
    separator = draw(st.sampled_from(SEPARATORS[record_format]))
    padding = draw(st.sampled_from(PADDINGS))
    ending = draw(st.sampled_from(LINE_ENDINGS))
    final_newline = draw(st.booleans())
    bom = draw(st.booleans())
    blank_before = set(
        draw(
            st.lists(
                st.integers(min_value=0, max_value=record_count - 1),
                unique=True,
                max_size=3,
            )
        )
    )

    raw_records: List[Tuple[str, str, int, int]] = []
    for _ in range(record_count):
        key = draw(permissive_hex_key() if permissive else hex_digest())
        if record_format is RecordFormat.PLAIN:
            raw_records.append((key, "", 1, 0))
        else:
            count_field, value, leading_zeros = draw(decimal_count())
            raw_records.append((key, count_field, value, leading_zeros))

    logical_lines: List[str] = []
    if csv_header:
        logical_lines.append(CSV_HEADER)
    for index, (key, count_field, _value, _leading) in enumerate(raw_records):
        if index in blank_before:
            logical_lines.append("")
        logical_lines.append(
            _render_line(record_format, key, count_field, separator, padding)
        )

    if bom:
        logical_lines[0] = "\ufeff" + logical_lines[0]

    payload_text = ending.join(logical_lines)
    if final_newline:
        payload_text += ending
    payload = payload_text.encode("utf-8")

    records = tuple(
        ParsedRecord(key=key.lower(), count=value)
        for key, _count_field, value, _leading in raw_records
    )
    algorithms = Counter(
        HASH_ALGORITHMS.get(len(key), "unknown") if permissive else HASH_ALGORITHMS[len(key)]
        for key, _c, _v, _l in raw_records
    )
    blank_lines = sum(1 for line in logical_lines if not _strip_bom(line).strip())
    counts_leading_zero = sum(
        1
        for _key, _count_field, _value, leading in raw_records
        if record_format is not RecordFormat.PLAIN and leading > 0
    )
    max_line_bytes = max(
        len(chunk.encode("utf-8")) for chunk in payload_text.splitlines(keepends=True)
    )
    return ValidFile(
        payload=payload,
        records=records,
        detected_format=record_format,
        lines_read=len(logical_lines),
        blank_lines=blank_lines,
        header_lines=1 if csv_header else 0,
        observations=sum(record.count for record in records),
        algorithms=algorithms,
        bytes_read=len(payload),
        max_line_bytes=max_line_bytes,
        uppercase_normalised=sum(
            1 for key, _c, _v, _l in raw_records if key != key.lower()
        ),
        counts_leading_zero=counts_leading_zero,
        digest=hashlib.sha256(payload).hexdigest(),
    )


def _assert_file_result(parser: StreamingParser, case: ValidFile) -> None:
    records = list(parser.parse_bytes(case.payload))
    assert tuple(records) == case.records
    assert parser.detected_format is case.detected_format
    stats = parser.stats
    assert stats.lines_read == case.lines_read
    assert stats.blank_lines == case.blank_lines
    assert stats.header_lines == case.header_lines
    assert stats.records == len(case.records)
    assert stats.observations == case.observations
    assert stats.algorithms == case.algorithms
    assert stats.bytes_read == case.bytes_read
    assert stats.max_line_bytes == case.max_line_bytes
    assert stats.uppercase_normalised == case.uppercase_normalised
    assert stats.counts_leading_zero == case.counts_leading_zero
    assert stats.malformed_total == 0
    assert stats.plaintext_candidates == 0
    assert parser.issues == []
    assert parser.digest.hexdigest() == case.digest


@given(case=valid_file())
@settings(max_examples=100, deadline=None)
def test_auto_detected_valid_file_round_trips(case: ValidFile) -> None:
    _assert_file_result(StreamingParser(ParserConfig()), case)


@given(case=valid_file())
@settings(max_examples=100, deadline=None)
def test_explicit_format_valid_file_round_trips(case: ValidFile) -> None:
    parser = StreamingParser(ParserConfig(record_format=case.detected_format))
    _assert_file_result(parser, case)


@given(case=valid_file(csv_header=True))
@settings(max_examples=50, deadline=None)
def test_csv_header_is_counted_and_records_round_trip(case: ValidFile) -> None:
    parser = StreamingParser(ParserConfig(csv_has_header=True))
    _assert_file_result(parser, case)


@given(case=valid_file(permissive=True))
@settings(max_examples=100, deadline=None)
def test_permissive_hex_keys_round_trip(case: ValidFile) -> None:
    parser = StreamingParser(ParserConfig(strict_hashes=False))
    _assert_file_result(parser, case)


def test_permissive_auto_detection_of_truncated_hex_layouts() -> None:
    key = "0123456789"
    for record_format, separator, expected_count in (
        (RecordFormat.COLON, ":", 5),
        (RecordFormat.WHITESPACE, " ", 5),
        (RecordFormat.CSV, ",", 5),
        (RecordFormat.PLAIN, "", 1),
    ):
        payload = (key + separator + "5\n" if separator else key + "\n").encode()
        parser = StreamingParser(ParserConfig(strict_hashes=False))
        assert list(parser.parse_bytes(payload)) == [
            ParsedRecord(key=key, count=expected_count)
        ]
        assert parser.detected_format is record_format
        assert parser.stats.malformed_total == 0


class _NonSeekable:
    """Minimal binary stream with no seek support, forcing the sampling replay."""

    def __init__(self, data: bytes) -> None:
        self._stream = io.BytesIO(data)

    def readline(self, size: int = -1) -> bytes:
        return self._stream.readline(size)

    def seekable(self) -> bool:
        return False


def _assert_stream_result(parser: StreamingParser, case: ValidFile) -> None:
    records = list(parser.parse_stream(_NonSeekable(case.payload)))
    assert tuple(records) == case.records
    assert parser.detected_format is case.detected_format
    stats = parser.stats
    assert stats.lines_read == case.lines_read
    assert stats.blank_lines == case.blank_lines
    assert stats.header_lines == case.header_lines
    assert stats.records == len(case.records)
    assert stats.observations == case.observations
    assert stats.algorithms == case.algorithms
    assert stats.bytes_read == case.bytes_read
    assert stats.max_line_bytes == case.max_line_bytes
    assert stats.uppercase_normalised == case.uppercase_normalised
    assert stats.counts_leading_zero == case.counts_leading_zero
    assert stats.malformed_total == 0
    assert stats.plaintext_candidates == 0
    assert parser.issues == []
    assert parser.digest.hexdigest() == case.digest


@given(case=valid_file())
@settings(max_examples=50, deadline=None)
def test_non_seekable_stream_round_trips(case: ValidFile) -> None:
    _assert_stream_result(StreamingParser(ParserConfig()), case)


@st.composite
def add_operations(draw) -> List[Tuple[str, int]]:
    return draw(
        st.lists(
            st.tuples(hex_digest(), st.integers(min_value=0, max_value=10**6)),
            max_size=40,
        )
    )


def _reference_aggregation(
    pairs: Sequence[Tuple[str, int]],
    max_unique: int,
    fan_in: int,
) -> Dict[str, object]:
    """Independent model of the spill/merge algorithm used by the aggregator."""
    buffer: Dict[str, List[int]] = {}
    runs: List[Dict[str, Tuple[int, int]]] = []
    spills = 0
    peak = 0
    bytes_spilled = 0
    merge_writes = 0
    merge_rounds = 0

    def run_bytes(run: Dict[str, Tuple[int, int]]) -> int:
        return sum(
            len(f"{key}\t{run[key][0]}\t{run[key][1]}\n".encode("ascii"))
            for key in sorted(run)
        )

    def spill() -> None:
        nonlocal spills, bytes_spilled
        if not buffer:
            return
        run = {key: (value[0], value[1]) for key, value in buffer.items()}
        runs.append(run)
        bytes_spilled += run_bytes(run)
        buffer.clear()
        spills += 1

    for key, count in pairs:
        if key in buffer:
            buffer[key][0] += count
            buffer[key][1] += 1
        else:
            buffer[key] = [count, 1]
            peak = max(peak, len(buffer))
            if len(buffer) >= max_unique:
                spill()

    if runs:
        if buffer:
            spill()
        while len(runs) > fan_in:
            merged_runs: List[Dict[str, Tuple[int, int]]] = []
            for index in range(0, len(runs), fan_in):
                group = runs[index : index + fan_in]
                if len(group) == 1:
                    merged_runs.append(group[0])
                    continue
                merged: Dict[str, List[int]] = {}
                for run in group:
                    for key, (total, records) in run.items():
                        if key in merged:
                            merged[key][0] += total
                            merged[key][1] += records
                        else:
                            merged[key] = [total, records]
                merged_run = {key: (value[0], value[1]) for key, value in merged.items()}
                bytes_spilled += run_bytes(merged_run)
                merge_writes += 1
                merged_runs.append(merged_run)
            merge_rounds += 1
            runs = merged_runs
        totals: Dict[str, List[int]] = {}
        for run in runs:
            for key, (total, records) in run.items():
                if key in totals:
                    totals[key][0] += total
                    totals[key][1] += records
                else:
                    totals[key] = [total, records]
        result = {key: value[0] for key, value in totals.items()}
        duplicate_groups = sum(1 for value in totals.values() if value[1] >= 2)
    else:
        result = {key: value[0] for key, value in buffer.items()}
        duplicate_groups = sum(1 for value in buffer.values() if value[1] >= 2)

    return {
        "result": result,
        "duplicate_groups": duplicate_groups,
        "duplicate_events": len(pairs) - len(result),
        "spills": spills,
        "peak": peak,
        "runs_created": spills + merge_writes,
        "merge_rounds": merge_rounds,
        "bytes_spilled": bytes_spilled,
    }


@given(
    pairs=add_operations(),
    max_unique=st.integers(min_value=1, max_value=8),
    fan_in=st.integers(min_value=2, max_value=6),
)
@settings(max_examples=100, deadline=None)
def test_aggregation_matches_independent_model(
    pairs: List[Tuple[str, int]],
    max_unique: int,
    fan_in: int,
) -> None:
    expected = _reference_aggregation(pairs, max_unique, fan_in)
    with tempfile.TemporaryDirectory() as temp_dir:
        with BoundedAggregator(
            max_unique_in_memory=max_unique,
            temp_dir=temp_dir,
            merge_fan_in=fan_in,
        ) as aggregator:
            aggregator.extend(pairs)
            result = list(aggregator.finish())
            stats = aggregator.stats
        assert os.listdir(temp_dir) == []

    assert result == [
        (key, expected["result"][key]) for key in sorted(expected["result"])
    ]
    assert stats.peak_buffer_entries == expected["peak"]
    assert stats.spills == expected["spills"]
    assert stats.runs_created == expected["runs_created"]
    assert stats.merge_rounds == expected["merge_rounds"]
    assert stats.bytes_spilled == expected["bytes_spilled"]
    assert stats.duplicate_groups == expected["duplicate_groups"]
    assert stats.duplicate_events == expected["duplicate_events"]


def test_close_removes_owned_temp_directory() -> None:
    aggregator = BoundedAggregator(max_unique_in_memory=2)
    owned_path = aggregator.temp_dir
    assert os.path.isdir(owned_path)
    aggregator.add("a" * 40, 1)
    aggregator.add("b" * 40, 1)
    list(aggregator.finish())
    aggregator.close()
    assert not os.path.exists(owned_path)

"""Regression tests for the second review of the cracked-list guard.

Eight findings, each reproduced below with synthetic data generated in the test:

1. Blank lines diluted the plaintext ratio, so a small cracked file padded with
   blank lines was analysed.
2. The ratio was computed over all inputs together, so a clean file hid a fully
   cracked one.
3. Several plaintext shapes were not counted: a leading ``-``, a leading digit
   that is not a broken number, hex-letters-only passwords, and lines longer
   than ``--max-line-bytes``.
4. Two runs sharing ``--temp-dir`` wrote the same spill file names; one crashed.
5. A UTF-8 BOM made the first clean line look like plaintext.
6. Spill files were world-readable and stale runs were never reclaimed.
7. A backtick in an input file name injected raw HTML into the Markdown report.
8. All-digit passwords were read as counts, so a PIN list appeared in the report.

No real credential material is used: digests are derived from a fixed prefix and
the passwords are obvious placeholders.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from breach_analyzer import cli
from breach_analyzer.aggregator import BoundedAggregator
from breach_analyzer.analysis import AnalysisOptions, analyze
from breach_analyzer.parsing import MalformedReason, ParserConfig, StreamingParser
from breach_analyzer.reporting import render_json, render_markdown, render_text

#: Obvious placeholders shaped like passwords, never real credentials.
FAKE_PASSWORDS = ("Summer2024!", "hunter2-toy", "P@ssw0rd-demo", "Winter9!Pass")


def _digest(index: int) -> str:
    return hashlib.sha1(f"review-round2:{index}".encode()).hexdigest()


def _valid_lines(count: int) -> list[str]:
    return [f"{_digest(index)}:{index + 1}" for index in range(count)]


def _cracked_lines(count: int, offset: int = 5000) -> list[str]:
    return [
        f"{_digest(offset + index)}:{FAKE_PASSWORDS[index % len(FAKE_PASSWORDS)]}"
        for index in range(count)
    ]


def _write(path: Path, lines: list[str]) -> Path:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _parse(payload: bytes, **config) -> tuple[StreamingParser, list]:
    parser = StreamingParser(ParserConfig(**config))
    return parser, list(parser.parse_bytes(payload))


def _reasons(parser: StreamingParser) -> dict[str, int]:
    return dict(parser.stats.malformed)


def _dead_pid() -> int:
    """A process id that has been reaped, so ``kill(pid, 0)`` fails."""
    process = subprocess.Popen([sys.executable, "-c", "pass"])
    process.wait()
    return process.pid


def _hex_key(index: int) -> str:
    return f"{index:040x}"


# --------------------------------------------------------------------------- #
# 1. Blank lines must not dilute the plaintext ratio
# --------------------------------------------------------------------------- #


def test_blank_lines_do_not_dilute_the_plaintext_ratio(tmp_path: Path, capsys) -> None:
    dataset = _write(tmp_path / "padded.txt", _cracked_lines(20) + [""] * 200)
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE, captured.out
    assert "refused" in captured.err


def test_blank_lines_do_not_cause_a_refusal_on_a_clean_file(tmp_path: Path, capsys) -> None:
    dataset = _write(tmp_path / "clean.txt", _valid_lines(200) + [""] * 200)
    code = cli.main(["analyze", str(dataset), "--quiet"])
    capsys.readouterr()
    assert code == cli.EXIT_OK


def test_ratio_is_measured_over_non_blank_lines(tmp_path: Path) -> None:
    dataset = _write(tmp_path / "padded.txt", _cracked_lines(20) + _valid_lines(60) + [""] * 200)
    report = analyze(
        AnalysisOptions(
            paths=[str(dataset)],
            fail_on_unsafe=False,
            max_malformed_ratio=1.0,
            deterministic=True,
        )
    )
    parsing = report["parsing"]
    assert parsing["blank_lines"] == 200
    assert parsing["plaintext_candidates"] == 20
    # 20 of 80 non-blank lines is 25 %, exactly at the threshold, so no refusal.
    assert parsing["lines_read"] - parsing["blank_lines"] == 80


# --------------------------------------------------------------------------- #
# 2. Each input is judged on its own and named when refused
# --------------------------------------------------------------------------- #


def test_a_clean_file_does_not_hide_a_cracked_file(tmp_path: Path, capsys) -> None:
    clean = _write(tmp_path / "clean_big.txt", _valid_lines(500))
    cracked = _write(tmp_path / "cracked_small.txt", _cracked_lines(50))

    code = cli.main(["analyze", str(clean), str(cracked), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE, captured.out
    assert cracked.name in captured.err
    for password in FAKE_PASSWORDS:
        assert password not in captured.err
        assert password not in captured.out


def test_file_order_does_not_matter(tmp_path: Path, capsys) -> None:
    clean = _write(tmp_path / "clean_big.txt", _valid_lines(500))
    cracked = _write(tmp_path / "cracked_small.txt", _cracked_lines(50))

    code = cli.main(["analyze", str(cracked), str(clean), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE
    assert cracked.name in captured.err


def test_files_below_the_threshold_still_analyse_together(tmp_path: Path, capsys) -> None:
    first = _write(tmp_path / "a.txt", _cracked_lines(5, offset=1) + _valid_lines(95))
    second = _write(tmp_path / "b.txt", _cracked_lines(5, offset=200) + _valid_lines(95))

    code = cli.main(["analyze", str(first), str(second), "--quiet"])
    capsys.readouterr()
    assert code == cli.EXIT_OK


# --------------------------------------------------------------------------- #
# 3. Plaintext shapes that used to escape the counter
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "token",
    ["1qaz2wsx", "2fast4u", "deadbeef", "cafe", "-secret", "123abc", "1a2b3c4d"],
)
def test_password_shapes_are_counted_as_plaintext(token: str) -> None:
    parser, records = _parse(f"{_digest(0)}:{token}\n".encode())
    assert records == []
    assert parser.stats.plaintext_candidates == 1
    assert _reasons(parser) == {MalformedReason.PLAINTEXT_SUSPECTED.value: 1}


@pytest.mark.parametrize(
    ("token", "reason"),
    [
        ("12a", MalformedReason.NON_INTEGER_COUNT),
        ("1.5", MalformedReason.NON_INTEGER_COUNT),
        ("-3", MalformedReason.NEGATIVE_COUNT),
        ("0x1F", MalformedReason.NON_INTEGER_COUNT),
        ("+7", MalformedReason.NON_INTEGER_COUNT),
        ("12_000", MalformedReason.NON_INTEGER_COUNT),
        ("abc", MalformedReason.NON_INTEGER_COUNT),
    ],
)
def test_broken_numbers_are_not_plaintext(token: str, reason: MalformedReason) -> None:
    parser, records = _parse(f"{_digest(0)}:{token}\n".encode())
    assert records == []
    assert parser.stats.plaintext_candidates == 0
    assert _reasons(parser) == {reason.value: 1}


def test_all_digit_frequency_stays_a_count() -> None:
    parser, records = _parse(f"{_digest(0)}:123456\n".encode())
    assert [(record.key, record.count) for record in records] == [(_digest(0), 123456)]
    assert parser.stats.plaintext_candidates == 0


def test_over_long_lines_are_counted_as_plaintext_candidates() -> None:
    payload = (f"{_digest(0)}:" + "P" * 5000 + "\n").encode()
    parser, records = _parse(payload)
    assert records == []
    assert parser.stats.plaintext_candidates == 1
    assert MalformedReason.LINE_TOO_LONG.value in _reasons(parser)


def test_a_file_of_over_long_lines_is_refused(tmp_path: Path, capsys) -> None:
    dataset = _write(
        tmp_path / "long.txt",
        [f"{_digest(index)}:" + "Winter9!Pass" * 400 for index in range(60)],
    )
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE, captured.out


def test_longer_than_boundary_still_rejects_the_line_only() -> None:
    parser, records = _parse((f"{_digest(0)}:" + "P" * 200 + "\n").encode(), max_line_bytes=64)
    assert records == []
    assert _reasons(parser) == {MalformedReason.LINE_TOO_LONG.value: 1}


# --------------------------------------------------------------------------- #
# 4. Two runs sharing --temp-dir must not collide
# --------------------------------------------------------------------------- #


def test_two_runs_sharing_a_temp_dir_keep_separate_results(tmp_path: Path) -> None:
    first = BoundedAggregator(max_unique_in_memory=2, temp_dir=str(tmp_path))
    second = BoundedAggregator(max_unique_in_memory=2, temp_dir=str(tmp_path))
    try:
        first_pairs = [(_hex_key(index), index + 1) for index in range(6)]
        second_pairs = [(_hex_key(100 + index), index + 1) for index in range(6)]
        first.extend(first_pairs)
        second.extend(second_pairs)
        assert dict(first.as_sorted_list()) == dict(first_pairs)
        assert dict(second.as_sorted_list()) == dict(second_pairs)
    finally:
        first.close()
        second.close()


def test_run_file_names_are_unique_per_run(tmp_path: Path) -> None:
    first = BoundedAggregator(max_unique_in_memory=1, temp_dir=str(tmp_path))
    second = BoundedAggregator(max_unique_in_memory=1, temp_dir=str(tmp_path))
    try:
        first.extend([(_hex_key(index), 1) for index in range(4)])
        second.extend([(_hex_key(100 + index), 1) for index in range(4)])
        names = [name for name in os.listdir(tmp_path) if name.endswith(".tsv")]
        assert len(names) == len(set(names))
        assert len(names) >= 6
    finally:
        first.close()
        second.close()


def test_closing_one_run_keeps_another_runs_files(tmp_path: Path) -> None:
    first = BoundedAggregator(max_unique_in_memory=1, temp_dir=str(tmp_path))
    first_pairs = [(_hex_key(index), index + 1) for index in range(5)]
    first.extend(first_pairs)

    second = BoundedAggregator(max_unique_in_memory=1, temp_dir=str(tmp_path))
    second.extend([(_hex_key(100 + index), 1) for index in range(5)])
    second.close()

    assert dict(first.as_sorted_list()) == dict(first_pairs)
    first.close()


# --------------------------------------------------------------------------- #
# 5. A UTF-8 BOM must not turn the first clean line into plaintext
# --------------------------------------------------------------------------- #


def test_bom_does_not_make_the_first_line_plaintext() -> None:
    payload = b"\xef\xbb\xbf" + ("\n".join(_valid_lines(5)) + "\n").encode()
    parser, records = _parse(payload)
    assert len(records) == 5
    assert parser.stats.plaintext_candidates == 0
    assert parser.stats.malformed_total == 0


def test_bom_is_stripped_for_format_detection() -> None:
    payload = b"\xef\xbb\xbf" + (f"{_digest(0)}\t7\n" + f"{_digest(1)}\t8\n").encode()
    parser, records = _parse(payload)
    assert [record.count for record in records] == [7, 8]
    assert parser.detected_format.value == "whitespace"


def test_bom_file_is_accepted_by_the_cli(tmp_path: Path, capsys) -> None:
    dataset = tmp_path / "bom.txt"
    dataset.write_bytes(b"\xef\xbb\xbf" + ("\n".join(_valid_lines(20)) + "\n").encode())
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_OK, captured.err


# --------------------------------------------------------------------------- #
# 6. Spill files must be private and stale runs reclaimed
# --------------------------------------------------------------------------- #


def test_owned_spill_directory_and_files_are_private() -> None:
    aggregator = BoundedAggregator(max_unique_in_memory=2)
    try:
        aggregator.extend([(_hex_key(index), 1) for index in range(6)])
        runs = [path for path in Path(aggregator.temp_dir).glob("*.tsv")]
        assert runs
        assert stat.S_IMODE(os.stat(aggregator.temp_dir).st_mode) == 0o700
        for path in runs:
            assert stat.S_IMODE(os.stat(path).st_mode) == 0o600, path.name
    finally:
        aggregator.close()


def test_external_spill_directory_is_created_private(tmp_path: Path) -> None:
    target = tmp_path / "spill"
    aggregator = BoundedAggregator(max_unique_in_memory=2, temp_dir=str(target))
    try:
        aggregator.extend([(_hex_key(index), 1) for index in range(6)])
        assert stat.S_IMODE(os.stat(target).st_mode) == 0o700
        for path in target.glob("*.tsv"):
            assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    finally:
        aggregator.close()


def test_stale_spill_files_from_a_dead_run_are_removed(tmp_path: Path) -> None:
    crashed = BoundedAggregator(max_unique_in_memory=1, temp_dir=str(tmp_path))
    crashed.extend([(_hex_key(index), 1) for index in range(4)])
    marker = next(tmp_path.glob("owner-*.json"))
    crashed_files = sorted(tmp_path.glob("run-*.tsv"))
    assert crashed_files
    # Simulate the owning process dying without cleanup.
    marker.write_text(json.dumps({"pid": _dead_pid(), "token": marker.stem}))

    survivor = BoundedAggregator(max_unique_in_memory=1, temp_dir=str(tmp_path))
    try:
        assert not crashed_files[0].exists()
        assert not marker.exists()
    finally:
        survivor.close()


def test_files_of_a_live_run_are_kept(tmp_path: Path) -> None:
    live = BoundedAggregator(max_unique_in_memory=1, temp_dir=str(tmp_path))
    try:
        live.extend([(_hex_key(index), index + 1) for index in range(4)])
        live_runs = sorted(tmp_path.glob("run-*.tsv"))
        assert live_runs

        other = BoundedAggregator(max_unique_in_memory=1, temp_dir=str(tmp_path))
        other.close()

        assert all(path.exists() for path in live_runs)
        assert dict(live.as_sorted_list()) == {_hex_key(index): index + 1 for index in range(4)}
    finally:
        live.close()


def test_legacy_spill_files_from_older_runs_are_reclaimed(tmp_path: Path) -> None:
    stale = tmp_path / "run-000001.tsv"
    stale.write_text(f"{_hex_key(0)}\t1\t1\n")
    old = time.time() - 7200
    os.utime(stale, (old, old))
    fresh = tmp_path / "run-000002.tsv"
    fresh.write_text(f"{_hex_key(1)}\t1\t1\n")

    aggregator = BoundedAggregator(max_unique_in_memory=1, temp_dir=str(tmp_path))
    try:
        assert not stale.exists(), "stale legacy run file was not reclaimed"
        assert fresh.exists(), "a recent legacy run file must not be deleted"
    finally:
        aggregator.close()


# --------------------------------------------------------------------------- #
# 7. File names must be escaped in every report format
# --------------------------------------------------------------------------- #

HOSTILE_NAME = "a`b|<i>c&d.txt"


def _hostile_dataset(tmp_path: Path) -> Path:
    dataset = tmp_path / HOSTILE_NAME
    dataset.write_text("\n".join(_valid_lines(5)) + "\n", encoding="utf-8")
    return dataset


def test_markdown_report_escapes_file_names(tmp_path: Path) -> None:
    dataset = _hostile_dataset(tmp_path)
    report = analyze(AnalysisOptions(paths=[str(dataset)], deterministic=True))
    markdown = render_markdown(report)
    assert "<i>" not in markdown
    assert HOSTILE_NAME not in markdown
    # A longer fence keeps the backtick inside the code span; the pipe is
    # escaped for the table and the angle brackets are entities.
    assert "a`b\\|&lt;i&gt;c&amp;d.txt``" in markdown


def test_json_report_escapes_file_names(tmp_path: Path) -> None:
    dataset = _hostile_dataset(tmp_path)
    report = analyze(AnalysisOptions(paths=[str(dataset)], deterministic=True))
    payload = render_json(report)
    assert "<i>" not in payload
    assert json.loads(payload)["inputs"][0]["path"] == str(dataset)


def test_text_report_escapes_control_characters(tmp_path: Path) -> None:
    dataset = tmp_path / "bad\nname.txt"
    dataset.write_text("\n".join(_valid_lines(5)) + "\n", encoding="utf-8")
    report = analyze(AnalysisOptions(paths=[str(dataset)], deterministic=True))
    text = render_text(report)
    assert "bad\nname.txt" not in text
    assert "bad\\x0aname.txt" in text


def test_markdown_report_cannot_be_broken_out_of_a_table_cell(tmp_path: Path) -> None:
    dataset = _hostile_dataset(tmp_path)
    report = analyze(AnalysisOptions(paths=[str(dataset)], deterministic=True))
    markdown = render_markdown(report)
    row = next(line for line in markdown.splitlines() if "a`b" in line)
    # A renderer splits on unescaped pipes only: six columns, eight parts.
    cells = row.replace("\\|", "\x00").split("|")
    assert len(cells) == 8, row


# --------------------------------------------------------------------------- #
# 8. All-digit passwords must not be read as frequencies
# --------------------------------------------------------------------------- #

#: Placeholder numeric passwords: the shapes a PIN-style cracked list contains.
FAKE_PINS = ("123456", "12345678", "111111", "20012002", "654321", "87654321")


def _pin_lines(count: int, offset: int = 9000) -> list[str]:
    return [
        f"{_digest(offset + index)}:{FAKE_PINS[index % len(FAKE_PINS)]}"
        for index in range(count)
    ]


def test_pin_shaped_counts_are_refused(tmp_path: Path, capsys) -> None:
    dataset = _write(tmp_path / "pins.txt", _pin_lines(100))
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE, captured.out
    assert "refused" in captured.err
    assert dataset.name in captured.err
    for pin in FAKE_PINS:
        assert pin not in captured.err
        assert pin not in captured.out


def test_zero_padded_counts_are_accepted(tmp_path: Path, capsys) -> None:
    # Zero padding is a normal export format and is not evidence by itself; the
    # third review found that refusing it rejected real data. Leading zeros now
    # only count when the padded value is itself a PIN shape or repeats
    # (tests/test_review_round3_regressions.py covers that case).
    dataset = _write(
        tmp_path / "zeros.txt",
        [f"{_digest(index)}:00{index % 10}00" for index in range(60)],
    )
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_OK, captured.err


def test_repeated_pin_values_are_refused(tmp_path: Path, capsys) -> None:
    # Most lines repeat one PIN-like value, the rest are plausible frequencies.
    dataset = _write(
        tmp_path / "repeated.txt",
        [f"{_digest(index)}:123456" for index in range(70)] + _valid_lines(40),
    )
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE, captured.out
    assert dataset.name in captured.err


def test_no_report_is_written_for_a_refused_pin_list(tmp_path: Path, capsys) -> None:
    dataset = _write(tmp_path / "pins.txt", _pin_lines(40))
    report = tmp_path / "report.json"
    code = cli.main(
        ["analyze", str(dataset), "--quiet", "--report-format", "json", "--output", str(report)]
    )
    capsys.readouterr()
    assert code == cli.EXIT_UNSAFE
    assert not report.exists()


def test_generated_heavy_tailed_counts_are_accepted(tmp_path: Path, capsys) -> None:
    from breach_analyzer.generator import DatasetSpec, write_dataset

    dataset = tmp_path / "generated.txt"
    write_dataset(
        str(dataset),
        DatasetSpec(
            seed=7,
            unique=2000,
            observations=200_000,
            duplicate_rate=0.0,
            malformed_rate=0.0,
            plaintext_rate=0.0,
        ),
    )
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_OK, captured.err


def test_shared_small_and_large_counts_are_accepted(tmp_path: Path, capsys) -> None:
    # Many hashes share count 1, 2 or 100000: heavy-tailed and repeated, but the
    # shape of a frequency distribution rather than of a password list.
    lines = (
        [f"{_digest(index)}:1" for index in range(100)]
        + [f"{_digest(1000 + index)}:2" for index in range(100)]
        + [f"{_digest(2000 + index)}:100000" for index in range(100)]
    )
    dataset = _write(tmp_path / "shared.txt", lines)
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_OK, captured.err


def test_small_count_files_are_not_judged(tmp_path: Path, capsys) -> None:
    # Fewer records than the guard needs to see a pattern.
    dataset = _write(tmp_path / "tiny.txt", _pin_lines(3))
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_OK, captured.err


def test_no_fail_on_unsafe_allows_pin_counts(tmp_path: Path, capsys) -> None:
    dataset = _write(tmp_path / "pins.txt", _pin_lines(40))
    code = cli.main(["analyze", str(dataset), "--quiet", "--no-fail-on-unsafe"])
    capsys.readouterr()
    assert code == cli.EXIT_OK


def test_pin_list_is_named_among_clean_files(tmp_path: Path, capsys) -> None:
    clean = _write(tmp_path / "clean.txt", _valid_lines(200))
    pins = _write(tmp_path / "pins.txt", _pin_lines(40))
    code = cli.main(["analyze", str(clean), str(pins), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE
    assert pins.name in captured.err


def test_pin_list_refusal_leaves_no_artifact_and_echoes_nothing(
    tmp_path: Path, capsys
) -> None:
    dataset = _write(tmp_path / "pins.txt", _pin_lines(60))
    spill = tmp_path / "spill"
    reports = tmp_path / "reports"
    code = cli.main(
        [
            "analyze",
            str(dataset),
            "--quiet",
            "--max-memory-keys",
            "1",
            "--temp-dir",
            str(spill),
            "--report-dir",
            str(reports),
        ]
    )
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE
    assert not reports.exists(), "a refused run must not write a report"
    assert not list(spill.glob("run-*.tsv")), "a refused run must not spill records"
    for pin in FAKE_PINS:
        assert pin not in captured.err
        assert pin not in captured.out

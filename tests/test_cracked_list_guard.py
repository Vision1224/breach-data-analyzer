"""Regression tests for the cracked-list gap in the privacy guard.

A cracked-password list has the shape ``<digest>:<plaintext password>``. The
frequency field of such a line is not an integer, so the parser classified it as
``non_integer_count`` and the plaintext ratio never rose: a file that was 40 %
cracked passwords was analysed and reported as a pass, and a file that was 100 %
cracked passwords failed on the malformed threshold (exit ``2``) instead of being
refused by the privacy guard (exit ``3``).

Every payload below is generated inside the test from fabricated digests and
placeholder passwords; no real credential material is used anywhere.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

from breach_analyzer import cli
from breach_analyzer.aggregator import BoundedAggregator
from breach_analyzer.analysis import AnalysisOptions, analyze
from breach_analyzer.parsing import MalformedReason, ParserConfig, StreamingParser
from breach_analyzer.privacy import looks_like_malformed_number, looks_like_plaintext_secret

#: Obvious placeholders shaped like passwords, never real credentials.
FAKE_PASSWORDS = (
    "Summer2024!",
    "hunter2-toy",
    "P@ssw0rd-demo",
    "letmein-please",
    "qwerty-fake",
)


def _digest(index: int) -> str:
    return hashlib.sha1(f"cracked-list:{index}".encode()).hexdigest()


def _frequency_lines(count: int, separator: str = ":") -> list[str]:
    return [f"{_digest(index)}{separator}{index + 1}" for index in range(count)]


def _cracked_lines(count: int, separator: str = ":") -> list[str]:
    return [
        f"{_digest(1000 + index)}{separator}{FAKE_PASSWORDS[index % len(FAKE_PASSWORDS)]}"
        for index in range(count)
    ]


def _write(path: Path, lines: list[str]) -> Path:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _parse(payload: bytes) -> tuple[StreamingParser, list]:
    parser = StreamingParser(ParserConfig())
    return parser, list(parser.parse_bytes(payload))


def _reasons(parser: StreamingParser) -> dict[str, int]:
    return dict(parser.stats.malformed)


# --------------------------------------------------------------------------- #
# Classification
# --------------------------------------------------------------------------- #


def test_cracked_lines_are_counted_as_plaintext_candidates() -> None:
    parser, records = _parse(("\n".join(_cracked_lines(40)) + "\n").encode())
    assert records == []
    assert parser.stats.plaintext_candidates == 40
    assert _reasons(parser) == {MalformedReason.PLAINTEXT_SUSPECTED.value: 40}


@pytest.mark.parametrize(
    "token",
    ["Summer2024!", "hunter2-toy", "P@ssw0rd-demo", "correct horse", "pass word", "$ecret!"],
)
def test_password_shaped_frequency_fields_are_plaintext(token: str) -> None:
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
        ("+7", MalformedReason.NON_INTEGER_COUNT),
        ("abc", MalformedReason.NON_INTEGER_COUNT),
        ("0x10", MalformedReason.NON_INTEGER_COUNT),
        ("12_000", MalformedReason.NON_INTEGER_COUNT),
    ],
)
def test_malformed_numbers_keep_their_reason_code(token: str, reason: MalformedReason) -> None:
    parser, records = _parse(f"{_digest(0)}:{token}\n".encode())
    assert records == []
    assert _reasons(parser) == {reason.value: 1}
    assert parser.stats.plaintext_candidates == 0


def test_secret_in_an_extra_field_is_plaintext() -> None:
    parser, records = _parse(f"{_digest(0)}:Summer2024!:7\n".encode())
    assert records == []
    assert parser.stats.plaintext_candidates == 1
    assert _reasons(parser) == {MalformedReason.PLAINTEXT_SUSPECTED.value: 1}


def test_numeric_extra_field_stays_too_many_fields() -> None:
    parser, records = _parse(f"{_digest(0)}:12:34\n".encode())
    assert records == []
    assert _reasons(parser) == {MalformedReason.TOO_MANY_FIELDS.value: 1}
    assert parser.stats.plaintext_candidates == 0


def test_valid_frequency_list_is_unaffected() -> None:
    parser, records = _parse(("\n".join(_frequency_lines(50)) + "\n").encode())
    assert len(records) == 50
    assert parser.stats.plaintext_candidates == 0
    assert parser.stats.malformed_total == 0


@pytest.mark.parametrize("token", ["12a", "1.5", "-3", "+7", "0x10", "12_000", "1e5", "3e9"])
def test_malformed_number_helper(token: str) -> None:
    assert looks_like_malformed_number(token) is True


@pytest.mark.parametrize("token", ["", "abc", "Summer2024!", "$ecret", "correct horse"])
def test_malformed_number_helper_rejects_non_numbers(token: str) -> None:
    assert looks_like_malformed_number(token) is False


@pytest.mark.parametrize(
    "token",
    [
        "Summer2024!",
        "hunter2-toy",
        "correct horse",
        "$ecret!",
        "N/A",
        "deadbeef",
        "cafe",
        "1qaz2wsx",
    ],
)
def test_secret_helper_accepts_password_shapes(token: str) -> None:
    assert looks_like_plaintext_secret(token) is True


@pytest.mark.parametrize("token", ["", "ab", "abc", "12a", "1.5", "+7", "0x10", "123456"])
def test_secret_helper_rejects_short_hex_broken_numbers_and_digits(token: str) -> None:
    assert looks_like_plaintext_secret(token) is False


# --------------------------------------------------------------------------- #
# Refusal at the CLI boundary
# --------------------------------------------------------------------------- #


def test_mixed_cracked_list_is_refused_with_exit_three(tmp_path: Path, capsys) -> None:
    dataset = _write(tmp_path / "mixed.txt", _frequency_lines(60) + _cracked_lines(40))
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE
    assert "refused" in captured.err
    assert captured.out == ""
    for password in FAKE_PASSWORDS:
        assert password not in captured.err
        assert password not in captured.out


def test_fully_cracked_list_is_refused_with_exit_three(tmp_path: Path, capsys) -> None:
    dataset = _write(tmp_path / "cracked.txt", _cracked_lines(100))
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE, captured.err
    assert "refused" in captured.err
    for password in FAKE_PASSWORDS:
        assert password not in captured.err


@pytest.mark.parametrize(
    ("separator", "expected_format"),
    [(":", "colon"), ("\t", "whitespace"), (" ", "whitespace"), (",", "csv")],
)
def test_cracked_lists_are_refused_for_every_separator(
    tmp_path: Path, capsys, separator: str, expected_format: str
) -> None:
    mixed = _write(
        tmp_path / "mixed.txt",
        _frequency_lines(60, separator) + _cracked_lines(40, separator),
    )
    code = cli.main(["analyze", str(mixed), "--quiet"])
    capsys.readouterr()
    assert code == cli.EXIT_UNSAFE, f"mixed {expected_format} input was not refused"

    full = _write(tmp_path / "full.txt", _cracked_lines(100, separator))
    code = cli.main(["analyze", str(full), "--quiet"])
    capsys.readouterr()
    assert code == cli.EXIT_UNSAFE, f"fully cracked {expected_format} input was not refused"


def test_cracked_list_is_counted_in_permissive_mode() -> None:
    parser = StreamingParser(ParserConfig(strict_hashes=False))
    records = list(parser.parse_bytes(("\n".join(_cracked_lines(10)) + "\n").encode()))
    assert records == []
    assert parser.stats.plaintext_candidates == 10


def test_email_password_combo_list_is_still_refused(tmp_path: Path, capsys) -> None:
    dataset = _write(
        tmp_path / "combo.txt",
        [
            f"user{index}@example.invalid:{FAKE_PASSWORDS[index % len(FAKE_PASSWORDS)]}"
            for index in range(100)
        ],
    )
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE
    assert "refused" in captured.err
    for password in FAKE_PASSWORDS:
        assert password not in captured.err


def test_detected_format_is_unchanged_for_cracked_lists(tmp_path: Path) -> None:
    dataset = _write(tmp_path / "mixed.txt", _frequency_lines(60) + _cracked_lines(40))
    parser = StreamingParser()
    list(parser.parse_path(str(dataset)))
    assert parser.detected_format.value == "colon"


def test_report_counts_the_rejected_cracked_lines(tmp_path: Path) -> None:
    dataset = _write(tmp_path / "mixed.txt", _frequency_lines(60) + _cracked_lines(40))
    report = analyze(
        AnalysisOptions(
            paths=[str(dataset)],
            fail_on_unsafe=False,
            max_malformed_ratio=1.0,
            deterministic=True,
        )
    )
    assert report["parsing"]["plaintext_candidates"] == 40
    assert report["parsing"]["malformed_by_reason"]["plaintext_suspected"] == 40
    assert report["parsing"]["records"] == 60
    assert report["privacy"]["plaintext_candidates_rejected"] == 40
    assert report["privacy"]["plaintext_tokens_aggregated"] is False
    assert any("privacy guard" in warning for warning in report["warnings"])
    rendered = json.dumps(report)
    for password in FAKE_PASSWORDS:
        assert password not in rendered


def test_cracked_passwords_never_reach_any_artifact(tmp_path: Path) -> None:
    """Force spilling and every renderer, then grep each output for the values."""
    dataset = _write(
        tmp_path / "mixed.txt", _frequency_lines(60) + _cracked_lines(40)
    )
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

    spill_files = sorted(spill_dir.iterdir()) if spill_dir.exists() else []
    artifacts = sorted(report_dir.iterdir()) + spill_files
    assert {path.name for path in report_dir.iterdir()} == {
        "report.json",
        "report.txt",
        "report.md",
    }

    for path in artifacts:
        text = path.read_text(encoding="utf-8", errors="replace")
        for password in FAKE_PASSWORDS:
            assert password not in text, f"{password!r} leaked into {path.name}"
            assert password not in path.name

    for path in spill_files:
        for line in path.read_text(encoding="utf-8").splitlines():
            key = line.split("\t")[0]
            assert re.fullmatch(r"[0-9a-f]+", key), f"non-hex key {key!r} in {path.name}"

    report = json.loads((report_dir / "report.json").read_text(encoding="utf-8"))
    assert report["privacy"]["plaintext_candidates_rejected"] == 40


def test_spill_runs_never_contain_cracked_passwords(tmp_path: Path) -> None:
    """Read the run files while they still exist, before cleanup removes them."""
    dataset = _write(tmp_path / "mixed.txt", _frequency_lines(60) + _cracked_lines(40))
    spill_dir = tmp_path / "spill"
    aggregator = BoundedAggregator(max_unique_in_memory=1, temp_dir=str(spill_dir))
    try:
        parser = StreamingParser()
        for record in parser.parse_path(str(dataset)):
            aggregator.add(record.key, record.count)
        assert parser.stats.plaintext_candidates == 40
        runs = sorted(spill_dir.glob("run-*.tsv"))
        assert runs, "expected the small buffer cap to spill run files"
        for path in runs:
            text = path.read_text(encoding="utf-8")
            for password in FAKE_PASSWORDS:
                assert password not in text, f"{password!r} leaked into {path.name}"
            for line in text.splitlines():
                assert re.fullmatch(r"[0-9a-f]+\t\d+\t\d+", line), line
    finally:
        aggregator.close()


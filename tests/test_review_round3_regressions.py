"""Regression tests for the third review of the count-shape guard.

The guard refuses numeric password lists read as counts. The third review found
that it also refused real-looking frequency data and still missed PIN lists:

1. A top-300 export whose counts are large and all distinct, and an export whose
   counts are zero-padded, are both refused (false refusals).
2. PIN shapes were only recognised at six to eight digits.
3. Many tiny PIN files slipped under the per-file record minimum.
4. A 45-49 % share of repeated PIN-like values passed.

Every payload is generated here from fabricated digests; no real data is used.
"""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

import pytest

from breach_analyzer import cli
from breach_analyzer.generator import DatasetSpec, write_dataset
from breach_analyzer.parsing import StreamingParser
from breach_analyzer.privacy import is_well_known_pin

#: Well-known PIN and date shapes, four to ten digits.
PIN_SHAPES = ("1234", "1111", "123456", "654321", "19871987", "20012002", "1234567890")

#: PIN values with no recognisable pattern: only repetition gives them away.
PLAIN_PINS = ("4821", "9182", "7364", "5527")


def _digest(index: int) -> str:
    return hashlib.sha1(f"review-round3:{index}".encode()).hexdigest()


def _write(path: Path, lines: list[str]) -> Path:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _small_counts(count: int, offset: int = 0) -> list[str]:
    """Ordinary heavy-tailed frequencies: one to nine observations per digest."""
    return [f"{_digest(offset + index)}:{(index % 9) + 1}" for index in range(count)]


def _top_export_lines(count: int = 300) -> list[str]:
    """Counts falling smoothly from 37,000,000 to 223,000, all distinct."""
    return [
        f"{_digest(index)}:{37_000_000 - index * 123_000}" for index in range(count)
    ]


# --------------------------------------------------------------------------- #
# 1. False refusals of real-looking data
# --------------------------------------------------------------------------- #
def test_top_export_with_large_distinct_counts_is_accepted(tmp_path: Path, capsys) -> None:
    lines = _top_export_lines()
    values = [int(line.rsplit(":", 1)[1]) for line in lines]
    assert len(set(values)) == len(values), "the fixture must have distinct counts"
    # A real export may hold a few values that also look like a date
    # (30112000 is 30/11/2000); incidental overlap must stay far below the
    # threshold at which the guard refuses.
    assert sum(is_well_known_pin(value) for value in values) / len(values) < 0.05

    dataset = _write(tmp_path / "top300.txt", lines)
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_OK, captured.err


def test_zero_padded_counts_are_accepted(tmp_path: Path, capsys) -> None:
    lines = [f"{_digest(index)}:{value:06d}" for index, value in enumerate(range(5, 305))]
    lines += [
        f"{_digest(1000 + index)}:{value:08d}"
        for index, value in enumerate((3_700_000, 2_400_000, 900_000))
    ]
    dataset = _write(tmp_path / "padded.txt", lines)
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_OK, captured.err


# --------------------------------------------------------------------------- #
# 2. PIN shapes at four to ten digits
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("pin", PIN_SHAPES)
def test_well_known_pin_shapes_are_refused_at_any_length(
    pin: str, tmp_path: Path, capsys
) -> None:
    assert is_well_known_pin(int(pin))
    dataset = _write(
        tmp_path / "pins.txt",
        [f"{_digest(index)}:{pin}" for index in range(60)] + _small_counts(40, 500),
    )
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE, captured.out
    assert dataset.name in captured.err
    assert pin not in captured.err


def test_four_digit_pins_repeated_across_digests_are_refused(
    tmp_path: Path, capsys
) -> None:
    lines = [
        f"{_digest(index)}:{PLAIN_PINS[index % len(PLAIN_PINS)]}" for index in range(80)
    ]
    dataset = _write(tmp_path / "pins.txt", lines + _small_counts(40, 900))
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE, captured.out
    assert dataset.name in captured.err


@pytest.mark.parametrize("padded", ("001111", "000123456", "000020012002"))
def test_zero_padded_pin_shapes_are_refused(padded: str, tmp_path: Path, capsys) -> None:
    dataset = _write(
        tmp_path / "padded-pins.txt",
        [f"{_digest(index)}:{padded}" for index in range(60)] + _small_counts(40, 700),
    )
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE, captured.out
    assert padded not in captured.err


# --------------------------------------------------------------------------- #
# 3. Many tiny files are judged together
# --------------------------------------------------------------------------- #
def test_many_tiny_pin_files_are_refused_together(tmp_path: Path, capsys) -> None:
    clean = _write(tmp_path / "clean.txt", _small_counts(500))
    tiny: list[Path] = []
    for file_index in range(100):
        lines = [
            f"{_digest(10_000 + file_index * 10 + index)}:"
            f"{PLAIN_PINS[index % len(PLAIN_PINS)]}"
            for index in range(4)
        ]
        tiny.append(_write(tmp_path / f"tiny-{file_index:03d}.txt", lines))

    code = cli.main(["analyze", str(clean), *[str(path) for path in tiny], "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE, captured.out
    assert tiny[0].name in captured.err, "contributing files must be named"
    assert clean.name not in captured.err, "the clean file must not be blamed"


# --------------------------------------------------------------------------- #
# 4. A 45-49 % share of repeated PIN-like values
# --------------------------------------------------------------------------- #
def test_pin_share_between_45_and_49_percent_is_refused(tmp_path: Path, capsys) -> None:
    lines = [
        f"{_digest(index)}:{PLAIN_PINS[index % len(PLAIN_PINS)]}" for index in range(47)
    ]
    dataset = _write(tmp_path / "mixed.txt", lines + _small_counts(53, 700))
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE, captured.out


# --------------------------------------------------------------------------- #
# Guard rails: synthetic frequency data and the documented gap
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("distribution", ("zipf", "lognormal", "uniform"))
def test_generator_output_still_runs(distribution: str, tmp_path: Path, capsys) -> None:
    dataset = tmp_path / f"generated-{distribution}.txt"
    write_dataset(
        str(dataset),
        DatasetSpec(
            seed=11,
            unique=2000,
            observations=200_000,
            distribution=distribution,
            duplicate_rate=0.0,
            malformed_rate=0.0,
            plaintext_rate=0.0,
        ),
    )
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_OK, (distribution, captured.err)


def test_flat_generator_export_with_large_counts_runs(tmp_path: Path, capsys) -> None:
    dataset = tmp_path / "flat.txt"
    write_dataset(
        str(dataset),
        DatasetSpec(
            seed=13,
            unique=100,
            observations=10_000_000,
            distribution="uniform",
            duplicate_rate=0.0,
            malformed_rate=0.0,
            plaintext_rate=0.0,
        ),
    )
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_OK, captured.err


def test_one_arbitrary_value_repeated_everywhere_is_a_known_gap(
    tmp_path: Path, capsys
) -> None:
    # A single non-pattern value on every line is indistinguishable from a flat
    # export, so it is accepted. README documents this gap.
    dataset = _write(tmp_path / "flat.txt", [f"{_digest(index)}:4821" for index in range(100)])
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_OK, captured.err


def test_analysing_the_same_export_twice_is_not_refused(tmp_path: Path, capsys) -> None:
    # Duplicate inputs repeat values on the *same* digests, which is not the
    # password pattern (one value on many different digests).
    dataset = _write(tmp_path / "top300.txt", _top_export_lines())
    code = cli.main(["analyze", str(dataset), str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_OK, captured.err


def test_repeated_value_on_one_digest_only_is_not_evidence() -> None:
    key = _digest(1)
    parser = StreamingParser()
    payload = io.BytesIO(f"{key}:4821\n".encode() * 5)
    assert len(list(parser.parse_stream(payload))) == 5
    assert parser.stats.repeated_pin_values(3) == []

    distinct = "\n".join(f"{_digest(index)}:4821" for index in range(5)) + "\n"
    parser = StreamingParser()
    assert len(list(parser.parse_stream(io.BytesIO(distinct.encode())))) == 5
    assert parser.stats.repeated_pin_values(3) == [4821]


def test_permissive_run_records_the_signal_in_a_warning(tmp_path: Path) -> None:
    dataset = _write(
        tmp_path / "pins.txt",
        [f"{_digest(index)}:{(4821, 9182)[index % 2]}" for index in range(60)]
        + _small_counts(40, 300),
    )
    report_path = tmp_path / "report.json"
    code = cli.main(
        [
            "analyze",
            str(dataset),
            "--no-fail-on-unsafe",
            "--quiet",
            "--report-format",
            "json",
            "--output",
            str(report_path),
        ]
    )
    assert code == cli.EXIT_OK
    report = json.loads(report_path.read_text(encoding="utf-8"))
    warnings = " ".join(report["warnings"])
    assert "numeric passwords" in warnings
    # The warning describes the shape only; the values are then analysed as
    # counts, which is what the escape hatch is for.
    assert "4821" not in warnings and "9182" not in warnings


def test_two_tiny_pin_files_are_named_together(tmp_path: Path, capsys) -> None:
    first = _write(
        tmp_path / "first.txt",
        [f"{_digest(index)}:{(4821, 9182)[index % 2]}" for index in range(4)],
    )
    second = _write(
        tmp_path / "second.txt",
        [f"{_digest(100 + index)}:{(4821, 9182)[index % 2]}" for index in range(4)],
    )
    code = cli.main(["analyze", str(first), str(second), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE, captured.out
    assert first.name in captured.err and second.name in captured.err
    assert "4821" not in captured.err and "9182" not in captured.err


def test_zero_padded_pin_is_judged_as_written(tmp_path: Path, capsys) -> None:
    # 0911 is a four-digit PIN/date as written; stripping the padding would leave
    # 911, a three-digit value the check never sees.
    dataset = _write(
        tmp_path / "padded-pin.txt",
        [f"{_digest(index)}:0911" for index in range(60)] + _small_counts(40, 700),
    )
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE, captured.out
    assert dataset.name in captured.err
    assert "0911" not in captured.err


def test_zero_written_as_a_pin_is_refused(tmp_path: Path, capsys) -> None:
    # 0000 is a four-digit PIN, not a zero count: the value is 0, but as written
    # it is a password shape and must count toward the plaintext ratio.
    dataset = _write(
        tmp_path / "zero-pin.txt",
        [f"{_digest(index)}:0000" for index in range(60)] + _small_counts(60, 800),
    )
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE, captured.out
    assert "0000" not in captured.err


@pytest.mark.parametrize("token", ("911", "12345678901", "004821"))
def test_documented_gaps_still_pass(token: str, tmp_path: Path, capsys) -> None:
    # README lists these as known gaps: out-of-window lengths, and a padded PIN
    # whose written form and value match no shape.
    dataset = _write(
        tmp_path / "gap.txt",
        [f"{_digest(index)}:{token}" for index in range(60)] + _small_counts(40, 700),
    )
    code = cli.main(["analyze", str(dataset), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_OK, captured.err


def test_tiny_pin_files_next_to_a_large_clean_file_still_pass(
    tmp_path: Path, capsys
) -> None:
    clean = _write(tmp_path / "big.txt", _small_counts(5000, 20_000))
    tiny = [
        _write(
            tmp_path / f"tiny-{index}.txt",
            [
                f"{_digest(50_000 + index * 10 + offset)}:"
                f"{PLAIN_PINS[offset % len(PLAIN_PINS)]}"
                for offset in range(4)
            ],
        )
        for index in range(3)
    ]
    code = cli.main(["analyze", str(clean), *[str(path) for path in tiny], "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_OK, captured.err

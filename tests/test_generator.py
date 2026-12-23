"""Tests for the reproducible synthetic dataset generator."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from breach_analyzer.errors import ConfigurationError
from breach_analyzer.generator import (
    ALGORITHM_LENGTHS,
    DatasetGenerator,
    DatasetSpec,
    synthetic_digest,
    write_dataset,
)
from breach_analyzer.parsing import RecordFormat


def test_generation_is_byte_identical_for_same_seed(tmp_path: Path) -> None:
    spec = DatasetSpec(seed=99, unique=40, observations=400)
    first = write_dataset(str(tmp_path / "a.txt"), spec)
    second = write_dataset(str(tmp_path / "b.txt"), spec)
    assert first.sha256 == second.sha256
    assert (tmp_path / "a.txt").read_bytes() == (tmp_path / "b.txt").read_bytes()


def test_different_seeds_produce_different_data(tmp_path: Path) -> None:
    one = write_dataset(str(tmp_path / "a.txt"), DatasetSpec(seed=1, unique=20, observations=200))
    two = write_dataset(str(tmp_path / "b.txt"), DatasetSpec(seed=2, unique=20, observations=200))
    assert one.sha256 != two.sha256


def test_synthetic_digest_is_deterministic_and_length_correct() -> None:
    for algorithm, length in ALGORITHM_LENGTHS.items():
        digest = synthetic_digest(7, 3, algorithm)
        assert len(digest) == length
        assert digest == synthetic_digest(7, 3, algorithm)
        assert digest != synthetic_digest(7, 4, algorithm)


def test_unknown_algorithm_is_rejected() -> None:
    with pytest.raises(ConfigurationError):
        synthetic_digest(1, 1, "crc32")


def test_summary_reports_what_was_written(tmp_path: Path) -> None:
    summary = write_dataset(
        str(tmp_path / "data.txt"),
        DatasetSpec(seed=5, unique=60, observations=1200, duplicate_rate=0.1, malformed_rate=0.05),
    )
    payload = (tmp_path / "data.txt").read_bytes()
    assert summary.lines == len(payload.splitlines())
    assert summary.sha256 == hashlib.sha256(payload).hexdigest()
    assert summary.records + summary.malformed == summary.lines
    assert summary.observations > 0
    assert summary.as_dict()["parameters"]["seed"] == 5


def test_counts_sum_to_requested_observations(tmp_path: Path) -> None:
    summary = write_dataset(
        str(tmp_path / "data.txt"),
        DatasetSpec(
            seed=3,
            unique=100,
            observations=5000,
            duplicate_rate=0.0,
            malformed_rate=0.0,
            plaintext_rate=0.0,
        ),
    )
    assert summary.observations == 5000


@pytest.mark.parametrize("fmt", list(RecordFormat)[1:])
def test_all_formats_are_emitted_and_reparsed(tmp_path: Path, fmt: RecordFormat) -> None:
    from breach_analyzer.parsing import StreamingParser

    path = tmp_path / f"data-{fmt.value}.txt"
    write_dataset(
        str(path),
        DatasetSpec(
            seed=11,
            unique=25,
            observations=250,
            record_format=fmt,
            malformed_rate=0.0,
            plaintext_rate=0.0,
            duplicate_rate=0.0,
        ),
    )
    parser = StreamingParser()
    records = list(parser.parse_path(str(path)))
    assert len(records) == 25
    assert parser.stats.malformed_total == 0


def test_csv_header_is_emitted_when_requested(tmp_path: Path) -> None:
    path = tmp_path / "data.csv"
    write_dataset(
        str(path),
        DatasetSpec(
            seed=2,
            unique=5,
            observations=50,
            record_format=RecordFormat.CSV,
            include_header=True,
        ),
    )
    assert path.read_text().startswith("hash,count\n")


def test_generated_plaintext_tokens_trip_the_guard(tmp_path: Path) -> None:
    from breach_analyzer.parsing import StreamingParser

    path = tmp_path / "data.txt"
    write_dataset(
        str(path),
        DatasetSpec(seed=4, unique=50, observations=500, plaintext_rate=0.2, malformed_rate=0.0),
    )
    parser = StreamingParser()
    list(parser.parse_path(str(path)))
    assert parser.stats.plaintext_candidates >= 1


@pytest.mark.parametrize(
    "kwargs",
    [
        {"unique": 0},
        {"unique": 10, "observations": 5},
        {"algorithm": "crc32"},
        {"distribution": "pareto"},
        {"duplicate_rate": 1.5},
        {"duplicate_rate": 0.6, "malformed_rate": 0.6},
    ],
)
def test_invalid_specs_are_rejected(kwargs: dict) -> None:
    with pytest.raises(ConfigurationError):
        DatasetSpec(**kwargs).validate()


def test_generator_is_streaming_and_lazy() -> None:
    generator = DatasetGenerator(DatasetSpec(seed=8, unique=10, observations=100))
    iterator = iter(generator)
    first = next(iterator)
    assert isinstance(first, str)
    assert generator.records_emitted == 1
    assert len(list(iterator)) == 10 - 1 + 0  # remaining base records only

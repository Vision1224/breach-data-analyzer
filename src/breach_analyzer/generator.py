"""Reproducible generator for *synthetic* hash-frequency datasets.

Every byte produced here is derived from a seeded PRNG, so a given
:class:`DatasetSpec` always yields the same file. The generator is the only
sanctioned way to obtain input data for this toolkit: it emits fabricated
digests and fabricated password-shaped tokens that exist nowhere in the real
world.
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional

from .errors import ConfigurationError
from .parsing import RecordFormat

ALGORITHM_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}
DISTRIBUTIONS = ("zipf", "lognormal", "uniform")

#: Fabricated password-shaped tokens used to exercise the privacy guard.
#: They are random strings, not credentials.
PLAINTEXT_SAMPLES = (
    "NotARealPassword!1",
    "synthetic-Token-42",
    "example$Value99",
)


@dataclass
class DatasetSpec:
    """Declarative description of a synthetic dataset."""

    seed: int = 20260101
    unique: int = 500
    observations: int = 20_000
    algorithm: str = "sha1"
    distribution: str = "zipf"
    duplicate_rate: float = 0.05
    malformed_rate: float = 0.02
    plaintext_rate: float = 0.01
    uppercase_rate: float = 0.0
    record_format: RecordFormat = RecordFormat.COLON
    include_header: bool = False

    def validate(self) -> None:
        if self.unique < 1:
            raise ConfigurationError("unique must be >= 1")
        if self.observations < self.unique:
            raise ConfigurationError("observations must be >= unique")
        if self.algorithm not in ALGORITHM_LENGTHS:
            raise ConfigurationError(f"algorithm must be one of {sorted(ALGORITHM_LENGTHS)}")
        if self.distribution not in DISTRIBUTIONS:
            raise ConfigurationError(f"distribution must be one of {list(DISTRIBUTIONS)}")
        for name in ("duplicate_rate", "malformed_rate", "plaintext_rate", "uppercase_rate"):
            value = getattr(self, name)
            if not 0.0 <= value <= 1.0:
                raise ConfigurationError(f"{name} must be within [0, 1]")
        if self.duplicate_rate + self.malformed_rate + self.plaintext_rate > 1.0:
            raise ConfigurationError(
                "duplicate_rate + malformed_rate + plaintext_rate must not exceed 1"
            )


@dataclass
class GenerationSummary:
    """What :func:`write_dataset` produced."""

    path: str
    lines: int
    records: int
    malformed: int
    observations: int
    sha256: str
    unique: int
    parameters: Dict[str, object] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, object]:
        return {
            "path": self.path,
            "lines": self.lines,
            "records": self.records,
            "malformed": self.malformed,
            "observations": self.observations,
            "sha256": self.sha256,
            "unique": self.unique,
            "parameters": dict(self.parameters),
        }


def synthetic_digest(seed: int, index: int, algorithm: str = "sha1") -> str:
    """Deterministic fabricated digest for ``(seed, index)``."""
    length = ALGORITHM_LENGTHS.get(algorithm)
    if length is None:
        raise ConfigurationError(f"unsupported algorithm: {algorithm}")
    digest = hashlib.sha256(f"synthetic:{seed}:{index}:{algorithm}".encode("utf-8")).hexdigest()
    return digest[:length]


def _weights(rng: random.Random, count: int, distribution: str) -> List[float]:
    if distribution == "uniform":
        return [1.0] * count
    if distribution == "lognormal":
        return [rng.lognormvariate(0.0, 1.2) for _ in range(count)]
    return [1.0 / (rank**1.15) for rank in range(1, count + 1)]


def _allocate(weights: List[float], observations: int) -> List[int]:
    """Scale weights so the counts sum to ``observations`` with a floor of 1."""
    count = len(weights)
    total_weight = sum(weights)
    floor_budget = count
    remaining = max(observations - floor_budget, 0)
    counts = [1 + int(remaining * weight / total_weight) for weight in weights]
    drift = observations - sum(counts)
    index = 0
    while drift != 0 and counts:
        step = 1 if drift > 0 else -1
        if counts[index % count] + step >= 1:
            counts[index % count] += step
            drift -= step
        index += 1
        if index > 100_000:  # pragma: no cover - defensive
            break
    return counts


def _format_line(fmt: RecordFormat, key: str, count: int) -> str:
    if fmt is RecordFormat.COLON:
        return f"{key}:{count}"
    if fmt is RecordFormat.WHITESPACE:
        return f"{key}\t{count}"
    if fmt is RecordFormat.CSV:
        return f"{key},{count}"
    return key


class DatasetGenerator:
    """Generate synthetic dataset lines deterministically."""

    def __init__(self, spec: Optional[DatasetSpec] = None) -> None:
        self.spec = spec or DatasetSpec()
        self.spec.validate()
        self._rng = random.Random(self.spec.seed)
        self._keys = [
            synthetic_digest(self.spec.seed, index, self.spec.algorithm)
            for index in range(self.spec.unique)
        ]
        self._counts = _allocate(
            _weights(self._rng, self.spec.unique, self.spec.distribution),
            self.spec.observations,
        )
        self.lines_emitted = 0
        self.records_emitted = 0
        self.malformed_emitted = 0
        self.observations_emitted = 0
        self.unique_emitted: set = set()

    # ------------------------------------------------------------------ lines
    def _emit_record(self, key: str, count: int) -> str:
        rendered = key.upper() if self._rng.random() < self.spec.uppercase_rate else key
        self.records_emitted += 1
        self.observations_emitted += count
        self.unique_emitted.add(key.lower())
        return _format_line(self.spec.record_format, rendered, count)

    def _malformed_line(self) -> "str | bytes":
        fmt = self.spec.record_format
        key = self._keys[self._rng.randrange(len(self._keys))]
        kind = self._rng.randrange(10)
        if kind == 0:
            return ""
        if kind == 1:
            return f"{key}:"
        if kind == 2:
            return _format_line(fmt, key, 0) if fmt is not RecordFormat.PLAIN else f"{key}:0"
        if kind == 3:
            return f"{key}:not-a-number"
        if kind == 4:
            return f"{key}:-17"
        if kind == 5:
            return f"{key}:12:34"
        if kind == 6:
            return "zz-not-hex:12"
        if kind == 7:
            return f"{key[:20]}:12"
        if kind == 8:
            return f"{PLAINTEXT_SAMPLES[self._rng.randrange(len(PLAINTEXT_SAMPLES))]}:4"
        return b"\x00\x01binary\xff:5"

    def __iter__(self) -> Iterator[str]:
        spec = self.spec
        if spec.include_header and spec.record_format is RecordFormat.CSV:
            yield "hash,count"
            self.lines_emitted += 1
        for key, count in zip(self._keys, self._counts):
            yield self._emit_record(key, count)
            self.lines_emitted += 1

        duplicates = int(round(spec.unique * spec.duplicate_rate))
        for _ in range(duplicates):
            key = self._keys[self._rng.randrange(len(self._keys))]
            count = self._rng.randrange(1, 9)
            yield self._emit_record(key, count)
            self.lines_emitted += 1

        plaintext = int(round(spec.unique * spec.plaintext_rate))
        for index in range(plaintext):
            token = PLAINTEXT_SAMPLES[index % len(PLAINTEXT_SAMPLES)]
            yield _format_line(spec.record_format, token, 3)
            self.lines_emitted += 1
            self.malformed_emitted += 1

        malformed = int(round(spec.unique * spec.malformed_rate))
        for _ in range(malformed):
            line = self._malformed_line()
            if isinstance(line, bytes):
                yield line.decode("latin-1")
            else:
                yield line
            self.lines_emitted += 1
            self.malformed_emitted += 1


def write_dataset(path: str, spec: Optional[DatasetSpec] = None) -> GenerationSummary:
    """Write a synthetic dataset to *path* and return a summary."""
    generator = DatasetGenerator(spec)
    digest = hashlib.sha256()
    lines = 0
    with open(path, "wb") as handle:
        for line in generator:
            payload = (line + "\n").encode("utf-8", errors="surrogateescape")
            handle.write(payload)
            digest.update(payload)
            lines += 1
    return GenerationSummary(
        path=path,
        lines=lines,
        records=generator.records_emitted,
        malformed=generator.malformed_emitted,
        observations=generator.observations_emitted,
        sha256=digest.hexdigest(),
        unique=len(generator.unique_emitted),
        parameters={
            "seed": generator.spec.seed,
            "unique": generator.spec.unique,
            "observations": generator.spec.observations,
            "algorithm": generator.spec.algorithm,
            "distribution": generator.spec.distribution,
            "duplicate_rate": generator.spec.duplicate_rate,
            "malformed_rate": generator.spec.malformed_rate,
            "plaintext_rate": generator.spec.plaintext_rate,
            "uppercase_rate": generator.spec.uppercase_rate,
            "record_format": generator.spec.record_format.value,
        },
    )


__all__ = [
    "ALGORITHM_LENGTHS",
    "DatasetGenerator",
    "DatasetSpec",
    "DISTRIBUTIONS",
    "GenerationSummary",
    "PLAINTEXT_SAMPLES",
    "synthetic_digest",
    "write_dataset",
]

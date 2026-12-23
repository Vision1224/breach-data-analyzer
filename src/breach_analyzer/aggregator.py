"""Bounded-memory duplicate aggregation with external merge sort.

A dataset with ``U`` distinct keys normally needs ``O(U)`` memory to aggregate.
:class:`BoundedAggregator` caps the resident dictionary at
``max_unique_in_memory`` entries: once the cap is reached the buffer is sorted
and spilled to a run file, and the final result comes from a k-way merge over
the runs. Resident memory is ``O(max_unique_in_memory)``; the on-disk
footprint is ``O(U)`` and is removed when the aggregator closes.

Runs are sorted ``<key>\\t<count>`` text files. Merging streams a line at a time,
so the merge phase is bounded too.
"""

from __future__ import annotations

import heapq
import os
import shutil
import tempfile
from dataclasses import dataclass
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

from .errors import ConfigurationError

DEFAULT_MAX_UNIQUE_IN_MEMORY = 50_000
DEFAULT_MERGE_FAN_IN = 32
RUN_PREFIX = "run-"
MERGE_PREFIX = "merge-"
RUN_SUFFIX = ".tsv"

CountPair = Tuple[str, int]


@dataclass
class AggregationStats:
    """Observability counters for the aggregation phase."""

    spills: int = 0
    runs_created: int = 0
    merge_rounds: int = 0
    peak_buffer_entries: int = 0
    bytes_spilled: int = 0
    duplicate_groups: int = 0
    duplicate_events: int = 0

    def as_dict(self) -> Dict[str, object]:
        return {
            "spills": self.spills,
            "runs_created": self.runs_created,
            "merge_rounds": self.merge_rounds,
            "peak_buffer_entries": self.peak_buffer_entries,
            "bytes_spilled": self.bytes_spilled,
            "duplicate_groups": self.duplicate_groups,
            "duplicate_events": self.duplicate_events,
        }


class BoundedAggregator:
    """Aggregate ``(key, count)`` pairs in bounded resident memory.

    Parameters
    ----------
    max_unique_in_memory:
        Maximum number of distinct keys held in RAM before a spill.
    temp_dir:
        Directory for run files. When ``None`` a private temporary directory is
        created and removed automatically.
    merge_fan_in:
        Maximum number of runs merged per pass; more runs trigger extra rounds.
    """

    def __init__(
        self,
        max_unique_in_memory: int = DEFAULT_MAX_UNIQUE_IN_MEMORY,
        temp_dir: Optional[str] = None,
        merge_fan_in: int = DEFAULT_MERGE_FAN_IN,
    ) -> None:
        if max_unique_in_memory < 1:
            raise ConfigurationError("max_unique_in_memory must be >= 1")
        if merge_fan_in < 2:
            raise ConfigurationError("merge_fan_in must be >= 2")
        self.max_unique_in_memory = max_unique_in_memory
        self.merge_fan_in = merge_fan_in
        self._owns_temp_dir = temp_dir is None
        self.temp_dir = temp_dir or tempfile.mkdtemp(prefix="bda-runs-")
        os.makedirs(self.temp_dir, exist_ok=True)
        self.stats = AggregationStats()
        self._buffer: Dict[str, int] = {}
        self._duplicate_groups: Set[str] = set()
        self._runs: List[str] = []
        self._finished = False
        self._closed = False

    # ------------------------------------------------------------------ ingest
    def add(self, key: str, count: int) -> None:
        """Accumulate *count* observations for *key*."""
        self._require_open()
        if count < 0:
            raise ConfigurationError("count must be non-negative")
        existing = self._buffer.get(key)
        if existing is None:
            self._buffer[key] = count
            self.stats.peak_buffer_entries = max(
                self.stats.peak_buffer_entries, len(self._buffer)
            )
            if len(self._buffer) >= self.max_unique_in_memory:
                self._spill()
        else:
            self._buffer[key] = existing + count
            self.stats.duplicate_events += 1
            self._duplicate_groups.add(key)

    def extend(self, pairs: Iterable[CountPair]) -> None:
        """Consume an iterable of ``(key, count)`` pairs."""
        for key, count in pairs:
            self.add(key, count)

    # ------------------------------------------------------------------ output
    def finish(self) -> Iterator[CountPair]:
        """Yield ``(key, total)`` pairs ordered by key.

        The aggregator is single-use: calling :meth:`add` afterwards raises.
        """
        self._require_open()
        self._finished = True
        if self._runs:
            if self._buffer:
                self._spill()
            for key, total in self._merge_all():
                yield key, total
        else:
            for key in sorted(self._buffer):
                yield key, self._buffer[key]
        self.stats.duplicate_groups = len(self._duplicate_groups)
        self._buffer.clear()

    def as_sorted_list(self) -> List[CountPair]:
        """Materialise the merged result (only for results that fit in RAM)."""
        return list(self.finish())

    # ------------------------------------------------------------------ spill
    def _spill(self) -> None:
        if not self._buffer:
            return
        self.stats.spills += 1
        path = os.path.join(
            self.temp_dir, f"{RUN_PREFIX}{self.stats.spills:06d}{RUN_SUFFIX}"
        )
        written = self._write_run(path, sorted(self._buffer.items()))
        self.stats.bytes_spilled += written
        self._runs.append(path)
        self._buffer.clear()

    def _write_run(self, path: str, pairs: Iterable[CountPair]) -> int:
        written = 0
        with open(path, "wb") as handle:
            for key, total in pairs:
                line = f"{key}\t{total}\n".encode("ascii")
                handle.write(line)
                written += len(line)
        self.stats.runs_created += 1
        return written

    # ------------------------------------------------------------------ merge
    def _merge_all(self) -> Iterator[CountPair]:
        runs = list(self._runs)
        while len(runs) > self.merge_fan_in:
            merged: List[str] = []
            for index in range(0, len(runs), self.merge_fan_in):
                group = runs[index : index + self.merge_fan_in]
                if len(group) == 1:
                    merged.append(group[0])
                    continue
                path = os.path.join(
                    self.temp_dir,
                    f"{MERGE_PREFIX}{self.stats.merge_rounds:03d}-{len(merged):05d}{RUN_SUFFIX}",
                )
                self._write_run(path, self._merged(group))
                merged.append(path)
            self.stats.merge_rounds += 1
            runs = merged
        self._runs = runs
        for key, total in self._merged(runs):
            yield key, total
        self.stats.duplicate_groups = len(self._duplicate_groups)

    def _merged(self, paths: List[str]) -> Iterator[CountPair]:
        """K-way merge of sorted runs, summing counts for repeated keys."""
        streams = [_read_run(path) for path in paths]
        current_key: Optional[str] = None
        current_total = 0
        for key, count in heapq.merge(*streams, key=lambda pair: pair[0]):
            if key == current_key:
                current_total += count
                self.stats.duplicate_events += 1
                self._duplicate_groups.add(key)
            else:
                if current_key is not None:
                    yield current_key, current_total
                current_key = key
                current_total = count
        if current_key is not None:
            yield current_key, current_total

    # ------------------------------------------------------------------ lifecycle
    def close(self) -> None:
        """Remove spill files and the owned temporary directory."""
        if self._closed:
            return
        self._closed = True
        if self._owns_temp_dir:
            shutil.rmtree(self.temp_dir, ignore_errors=True)
            return
        for name in os.listdir(self.temp_dir):
            if name.startswith(RUN_PREFIX) or name.startswith(MERGE_PREFIX):
                try:
                    os.remove(os.path.join(self.temp_dir, name))
                except OSError:  # pragma: no cover - best-effort cleanup
                    pass

    def _require_open(self) -> None:
        if self._closed:
            raise ConfigurationError("aggregator is closed")
        if self._finished:
            raise ConfigurationError("aggregator already finished")

    def __enter__(self) -> "BoundedAggregator":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:  # pragma: no cover - interpreter shutdown
        try:
            self.close()
        except Exception:
            pass


def _read_run(path: str) -> Iterator[CountPair]:
    with open(path, "rb") as handle:
        for raw in handle:
            key, _, value = raw.partition(b"\t")
            yield key.decode("ascii"), int(value)


__all__ = [
    "AggregationStats",
    "BoundedAggregator",
    "CountPair",
    "DEFAULT_MAX_UNIQUE_IN_MEMORY",
    "DEFAULT_MERGE_FAN_IN",
]

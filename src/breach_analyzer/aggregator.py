"""Bounded-memory duplicate aggregation with external merge sort.

A dataset with ``U`` distinct keys normally needs ``O(U)`` memory to aggregate.
:class:`BoundedAggregator` caps the resident dictionary at
``max_unique_in_memory`` entries: once the cap is reached the buffer is sorted
and spilled to a run file, and the final result comes from a k-way merge over
the runs. Resident memory is ``O(max_unique_in_memory)`` for the buffer plus
``O(number of spill runs)`` for the run-path list. A key that comes back after a
spill is written again, so for ``N`` source records the run count is bounded by
``ceil(N / cap)`` and the on-disk footprint by ``O(N)``, not by ``U``. Run files
are removed when the aggregator closes.

Runs are sorted ``<key>\\t<total>\\t<records>`` text files: the third column is the
number of source records that collapsed into the key, which lets the merge count
duplicate *groups* exactly without a resident set of keys. Merging streams a line
at a time, so the merge phase is bounded too.
"""

from __future__ import annotations

import heapq
import json
import logging
import os
import re
import shutil
import tempfile
import time
import uuid
from dataclasses import dataclass
from typing import IO, Dict, Iterable, Iterator, List, Optional, Tuple

from .errors import ConfigurationError
from .reporting import control_safe

DEFAULT_MAX_UNIQUE_IN_MEMORY = 50_000
DEFAULT_MERGE_FAN_IN = 32
RUN_PREFIX = "run-"
MERGE_PREFIX = "merge-"
RUN_SUFFIX = ".tsv"
OWNER_PREFIX = "owner-"
OWNER_SUFFIX = ".json"

#: Run files written before per-run tokens existed (``run-000001.tsv``). They
#: carry no owner marker, so they are only reclaimed once they are clearly old.
LEGACY_RUN_RE = re.compile(r"^(?:run-\d{6}|merge-\d{3}-\d{5})\.tsv$")
LEGACY_STALE_SECONDS = 3600.0

CountPair = Tuple[str, int]
CountTriple = Tuple[str, int, int]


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
        self.temp_dir = _prepare_temp_dir(temp_dir)
        self._run_token = f"{os.getpid()}-{uuid.uuid4().hex[:8]}"
        self._marker_path = os.path.join(
            self.temp_dir, f"{OWNER_PREFIX}{self._run_token}{OWNER_SUFFIX}"
        )
        self._created: List[str] = []
        self.stats = AggregationStats()
        self._buffer: Dict[str, List[int]] = {}
        self._total_adds = 0
        self._runs: List[str] = []
        self._finished = False
        self._closed = False
        #: Files close() tried and failed to remove (not counting files already gone).
        self.cleanup_failures = 0
        self._reclaim_stale_runs()
        try:
            _write_private_file(
                self._marker_path,
                json.dumps({"pid": os.getpid(), "token": self._run_token}),
            )
        except OSError:  # read-only directory: spills would fail loudly anyway
            pass  # close() still removes a partly written marker

    # ------------------------------------------------------------------ ingest
    def add(self, key: str, count: int) -> None:
        """Accumulate *count* observations for *key*."""
        self._require_open()
        if count < 0:
            raise ConfigurationError("count must be non-negative")
        self._total_adds += 1
        entry = self._buffer.get(key)
        if entry is None:
            self._buffer[key] = [count, 1]
            self.stats.peak_buffer_entries = max(
                self.stats.peak_buffer_entries, len(self._buffer)
            )
            if len(self._buffer) >= self.max_unique_in_memory:
                self._spill()
        else:
            entry[0] += count
            entry[1] += 1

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
        distinct = 0
        if self._runs:
            if self._buffer:
                self._spill()
            for key, total in self._merge_all():
                distinct += 1
                yield key, total
        else:
            for key in sorted(self._buffer):
                total, records = self._buffer[key]
                if records >= 2:
                    self.stats.duplicate_groups += 1
                distinct += 1
                yield key, total
        self.stats.duplicate_events = max(self._total_adds - distinct, 0)
        self._buffer.clear()

    def as_sorted_list(self) -> List[CountPair]:
        """Materialise the merged result (only for results that fit in RAM)."""
        return list(self.finish())

    # ------------------------------------------------------------------ spill
    def _spill(self) -> None:
        if not self._buffer:
            return
        self.stats.spills += 1
        path = self._run_path(RUN_PREFIX, f"{self.stats.spills:06d}")
        triples = (
            (key, value[0], value[1]) for key, value in sorted(self._buffer.items())
        )
        # Track the path before writing: a partial run file from a failed write
        # must still be removed by close().
        self._created.append(path)
        written = self._write_run(path, triples)
        self.stats.bytes_spilled += written
        self._runs.append(path)
        self._buffer.clear()

    def _run_path(self, prefix: str, label: str) -> str:
        """Build a run-file name that is unique to this aggregator instance."""
        return os.path.join(
            self.temp_dir, f"{prefix}{self._run_token}-{label}{RUN_SUFFIX}"
        )

    def _write_run(self, path: str, triples: Iterable[CountTriple]) -> int:
        written = 0
        with _open_private(path) as handle:
            for key, total, records in triples:
                line = f"{key}\t{total}\t{records}\n".encode("ascii")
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
                path = self._run_path(
                    MERGE_PREFIX, f"{self.stats.merge_rounds:03d}-{len(merged):05d}"
                )
                self._created.append(path)
                written = self._write_run(path, self._merged(group))
                self.stats.bytes_spilled += written
                merged.append(path)
                for used in group:
                    # A file that cannot be removed now stays listed, so close()
                    # tries again and reports it.
                    if _remove(used):
                        self._created.remove(used)
            self.stats.merge_rounds += 1
            runs = merged
        self._runs = runs
        for key, total, records in self._merged(runs):
            if records >= 2:
                self.stats.duplicate_groups += 1
            yield key, total

    def _merged(self, paths: List[str]) -> Iterator[CountTriple]:
        """K-way merge of sorted runs, summing counts and record counts per key."""
        streams = [_read_run(path) for path in paths]
        current_key: Optional[str] = None
        current_total = 0
        current_records = 0
        for key, total, records in heapq.merge(*streams, key=lambda triple: triple[0]):
            if key == current_key:
                current_total += total
                current_records += records
            else:
                if current_key is not None:
                    yield current_key, current_total, current_records
                current_key = key
                current_total = total
                current_records = records
        if current_key is not None:
            yield current_key, current_total, current_records

    # ------------------------------------------------------------------ lifecycle
    def close(self) -> None:
        """Remove spill files and the owned temporary directory.

        Cleanup runs from ``finally`` blocks, so it must never raise: a temp
        directory already removed by an external actor (crash-recovery tooling,
        container teardown) is treated as already clean.
        """
        if self._closed:
            return
        self._closed = True
        if self._owns_temp_dir:
            shutil.rmtree(self.temp_dir, ignore_errors=True)
            if os.path.isdir(self.temp_dir):
                try:
                    self.cleanup_failures = sum(
                        name.endswith(RUN_SUFFIX) for name in os.listdir(self.temp_dir)
                    )
                except OSError:
                    self.cleanup_failures = 1
            return
        # Only this run's own files: another run may be spilling into the same
        # directory, and deleting its runs used to make it crash.
        for path in self._created:
            if not _remove(path):
                self.cleanup_failures += 1
        self._created.clear()
        # The marker is what lets a later run reclaim leftovers, so it stays
        # behind whenever something else does.
        if not self.cleanup_failures:
            _remove(self._marker_path)

    # ------------------------------------------------------------------ cleanup
    def _reclaim_stale_runs(self) -> None:
        """Remove spill files left behind by runs whose process is gone.

        A crashed or killed run cannot clean up after itself. Each run writes an
        owner marker naming its process, so a marker whose process is dead proves
        the files are orphans; a live run's files are never touched. Files from
        versions that predate the markers are only reclaimed once they are
        ``LEGACY_STALE_SECONDS`` old, because they carry no proof of ownership.
        """
        try:
            names = sorted(os.listdir(self.temp_dir))
        except OSError:
            return
        now = time.time()
        for name in names:
            path = os.path.join(self.temp_dir, name)
            if name.startswith(OWNER_PREFIX) and name.endswith(OWNER_SUFFIX):
                token = name[len(OWNER_PREFIX) : -len(OWNER_SUFFIX)]
                if token == self._run_token or _owner_is_alive(path):
                    continue
                if self._remove_token_files(token):
                    _remove(path)
                else:
                    self._warn_left_behind()
            elif LEGACY_RUN_RE.match(name) or (
                name.startswith(OWNER_PREFIX) and name.endswith(".partial")
            ):
                try:
                    age = now - os.stat(path).st_mtime
                except OSError:
                    continue
                if age >= LEGACY_STALE_SECONDS and not _remove(path):
                    if name.endswith(RUN_SUFFIX):  # a partial marker holds no digests
                        self._warn_left_behind()

    def _warn_left_behind(self) -> None:
        logging.getLogger(__name__).warning(
            "spill files of an earlier run in %s could not be removed; "
            "they hold full digests and counts, so delete them",
            control_safe(self.temp_dir),
        )

    def _remove_token_files(self, token: str) -> bool:
        """Remove one dead run's files. False if any is still there."""
        try:
            names = sorted(os.listdir(self.temp_dir))
        except OSError:
            return False
        removed = True
        for prefix in (RUN_PREFIX, MERGE_PREFIX):
            for name in names:
                if name.startswith(f"{prefix}{token}-") and name.endswith(RUN_SUFFIX):
                    removed = _remove(os.path.join(self.temp_dir, name)) and removed
        return removed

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


def _prepare_temp_dir(temp_dir: Optional[str]) -> str:
    """Return a spill directory that only the owner can read."""
    if temp_dir is None:
        return tempfile.mkdtemp(prefix="bda-runs-")  # created 0700
    missing: List[str] = []
    probe = os.path.abspath(temp_dir)
    while not os.path.isdir(probe):
        missing.append(probe)
        parent = os.path.dirname(probe)
        if parent == probe:  # pragma: no cover - filesystem root
            break
        probe = parent
    for directory in reversed(missing):
        try:
            os.mkdir(directory)
        except FileExistsError:  # pragma: no cover - created concurrently
            continue
        os.chmod(directory, 0o700)
    return temp_dir


def _open_private(path: str) -> IO[bytes]:
    """Create *path* exclusively with mode 0600 and return a binary handle."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except (AttributeError, OSError):  # pragma: no cover - non-POSIX platforms
        pass
    return os.fdopen(fd, "wb")


def _write_private_file(path: str, text: str) -> None:
    """Write *path* so that it is never visible half-written."""
    partial = f"{path}.partial"
    try:
        with _open_private(partial) as handle:
            handle.write(text.encode("utf-8"))
        os.replace(partial, path)
    except OSError:
        _remove(partial)
        raise


def _owner_is_alive(marker: str) -> bool:
    """Report whether the process that wrote *marker* still exists."""
    try:
        with open(marker, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except FileNotFoundError:
        return False
    except OSError:  # not readable now (another user, I/O error): never touch it
        return True
    except (ValueError, RecursionError):  # corrupt: nobody's marker
        return False
    pid = payload.get("pid") if isinstance(payload, dict) else None
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name != "posix":
        # No signal-0 probe outside POSIX; assume alive so nothing is deleted.
        return True
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, OverflowError):  # no such process id can exist
        return False
    except OSError:  # exists but owned by another user
        return True
    return True


def _remove(path: str) -> bool:
    """Best-effort removal. False means the file is still there."""
    try:
        os.remove(path)
    except FileNotFoundError:  # already gone
        pass
    except OSError:
        return False
    return True


def _read_run(path: str) -> Iterator[CountTriple]:
    with open(path, "rb") as handle:
        for raw in handle:
            key, _, rest = raw.partition(b"\t")
            total_field, _, records_field = rest.partition(b"\t")
            yield key.decode("ascii"), int(total_field), int(records_field)


__all__ = [
    "AggregationStats",
    "BoundedAggregator",
    "CountPair",
    "CountTriple",
    "DEFAULT_MAX_UNIQUE_IN_MEMORY",
    "DEFAULT_MERGE_FAN_IN",
]

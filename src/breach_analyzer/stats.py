"""Bounded statistical summaries over an aggregated frequency stream.

The accumulator is fed one ``(key, count)`` pair at a time and keeps:

* exact totals (unique keys, observations, min, max, mean, standard deviation),
* a bounded *count-frequency* table (distinct count value -> number of keys)
  which yields exact quantiles, Gini, Shannon entropy and HHI,
* a bounded log-scale histogram that is always maintained and is used as a
  fallback when the count-frequency table would exceed its cap,
* a bounded top-K heap.

Memory is therefore ``O(max_distinct_counts + top_k + bins)`` regardless of how
many keys pass through.
"""

from __future__ import annotations

import heapq
import math
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Dict, List, Optional, Tuple

DEFAULT_TOP_K = 10
DEFAULT_MAX_DISTINCT_COUNTS = 100_000
DEFAULT_HISTOGRAM_BINS = 64

EXACT_BIN_LIMIT = 4


class _TopEntry:
    """Heap element whose ordering puts the *worst* candidate at index 0.

    "Worst" means lower count, and on ties the lexicographically larger key, so
    the retained top-K is deterministic: highest counts first, then lowest keys.
    """

    __slots__ = ("count", "key")

    def __init__(self, count: int, key: str) -> None:
        self.count = count
        self.key = key

    def __lt__(self, other: "_TopEntry") -> bool:
        if self.count != other.count:
            return self.count < other.count
        return self.key > other.key


@dataclass
class LogHistogram:
    """Fixed-size histogram of observation counts with logarithmic buckets.

    Values ``1``, ``2`` and ``3`` get exact buckets; larger values are bucketed
    by ``floor(log2(value))``. The bucket count is bounded by ``64`` because the
    parser never accepts a frequency above ``2**63 - 1``.
    """

    buckets: Dict[int, int] = field(default_factory=dict)
    max_buckets: int = DEFAULT_HISTOGRAM_BINS
    _bounds: Dict[int, Tuple[int, int]] = field(default_factory=dict, repr=False)
    _actual: Dict[int, Tuple[int, int]] = field(default_factory=dict, repr=False)

    def _record(self, index: int, value: int) -> None:
        self.buckets[index] += 1
        lower, upper = self._actual.get(index, (value, value))
        self._actual[index] = (min(lower, value), max(upper, value))

    def add(self, value: int) -> None:
        index = self._index(value)
        if index in self.buckets:
            self._record(index, value)
            return
        if len(self.buckets) >= self.max_buckets:
            containing = [
                existing
                for existing, (lower, upper) in self._bounds.items()
                if lower <= value <= upper
            ]
            if containing:
                # A widened bucket already claims this range; do not overlap it.
                self._record(min(containing), value)
                return
            # The cap is reached: merge into the nearest bucket and widen its
            # label so it still covers every value it holds.
            target = min(
                self.buckets, key=lambda existing: (abs(existing - index), existing)
            )
            lower, upper = self._bounds.get(target, self.bounds(target))
            self._bounds[target] = (min(lower, value), max(upper, value))
            self._record(target, value)
            return
        self.buckets[index] = 1
        self._bounds[index] = self.bounds(index)
        self._actual[index] = (value, value)

    @staticmethod
    def _index(value: int) -> int:
        if value < EXACT_BIN_LIMIT:
            return value - 1
        return value.bit_length()

    @staticmethod
    def bounds(index: int) -> Tuple[int, int]:
        if index < EXACT_BIN_LIMIT - 1:
            value = index + 1
            return value, value
        exponent = index - 1
        return 1 << exponent, (1 << (exponent + 1)) - 1

    def _bucket_bounds(self, index: int) -> Tuple[int, int]:
        return self._bounds.get(index, self.bounds(index))

    def _held_bounds(self, index: int) -> Tuple[int, int]:
        return self._actual.get(index, self._bucket_bounds(index))

    def as_list(self) -> List[Dict[str, object]]:
        out: List[Dict[str, object]] = []
        for index in sorted(self.buckets):
            lower, upper = self._bucket_bounds(index)
            out.append(
                {
                    "lower": lower,
                    "upper": upper,
                    "keys": self.buckets[index],
                    "label": f"{lower}" if lower == upper else f"{lower}-{upper}",
                }
            )
        return out

    def quantile(self, total_keys: int, quantile: float) -> Optional[float]:
        """Interpolate a quantile inside its bucket.

        The result is approximate: the bucket width is the error bound. Within
        a bucket the estimate is linear in ``log2`` space for multi-value
        buckets.
        """
        if total_keys <= 0:
            return None
        target = quantile * total_keys
        cumulative = 0
        for index in sorted(self.buckets):
            keys = self.buckets[index]
            if cumulative + keys >= target and keys:
                lower, upper = self._held_bounds(index)
                if lower == upper:
                    return float(lower)
                position = (target - cumulative) / keys
                position = min(max(position, 0.0), 1.0)
                span = math.log2(upper) - math.log2(lower)
                return float(round(2 ** (math.log2(lower) + position * span), 2))
            cumulative += keys
        return float(self.bounds(max(self.buckets))[1]) if self.buckets else None


class StatsAccumulator:
    """Accumulate frequency statistics in bounded memory."""

    def __init__(
        self,
        top_k: int = DEFAULT_TOP_K,
        max_distinct_counts: int = DEFAULT_MAX_DISTINCT_COUNTS,
        histogram_bins: int = DEFAULT_HISTOGRAM_BINS,
    ) -> None:
        if top_k < 0:
            raise ValueError("top_k must be >= 0")
        if max_distinct_counts < 1:
            raise ValueError("max_distinct_counts must be >= 1")
        self.top_k = top_k
        self.max_distinct_counts = max_distinct_counts
        self.unique_keys = 0
        self.total_observations = 0
        self.min_count: Optional[int] = None
        self.max_count = 0
        self._sum = 0
        self._sum_squares = 0
        self._freq: Dict[int, int] = {}
        self._freq_overflow = False
        self.histogram = LogHistogram(max_buckets=histogram_bins)
        self._top: List[_TopEntry] = []

    # ------------------------------------------------------------------ ingest
    def add(self, key: str, count: int) -> None:
        """Register one aggregated key with its total observation count."""
        if count < 1:
            raise ValueError("count must be >= 1")
        self.unique_keys += 1
        self.total_observations += count
        self._sum += count
        self._sum_squares += count * count
        if self.min_count is None or count < self.min_count:
            self.min_count = count
        if count > self.max_count:
            self.max_count = count
        self.histogram.add(count)
        if not self._freq_overflow:
            self._freq[count] = self._freq.get(count, 0) + 1
            if len(self._freq) > self.max_distinct_counts:
                self._freq_overflow = True
                self._freq.clear()
        if self.top_k:
            self._push_top(key, count)

    def _push_top(self, key: str, count: int) -> None:
        """Keep the best ``top_k`` entries: highest count, ties by lowest key."""
        entry = _TopEntry(count, key)
        if len(self._top) < self.top_k:
            heapq.heappush(self._top, entry)
        elif self._top[0] < entry:
            heapq.heapreplace(self._top, entry)

    # ------------------------------------------------------------------ summary
    def top_entries(self) -> List[Tuple[int, str]]:
        """Return ``(count, key)`` pairs ordered by descending count."""
        return [(entry.count, entry.key) for entry in sorted(
            self._top, key=lambda item: (-item.count, item.key)
        )]

    def summary(self) -> Dict[str, object]:
        """Return the serialisable statistics block."""
        n = self.unique_keys
        total = self.total_observations
        mean = (self._sum / n) if n else 0.0
        variance = 0.0
        if n:
            # Integer numerator first: converting the moments to float first
            # erases the variance of large, close counts.
            numerator = n * self._sum_squares - self._sum * self._sum
            variance = max(numerator, 0) / (n * n)
        stddev = math.sqrt(variance)
        summary: Dict[str, object] = {
            "unique_hashes": n,
            "total_observations": total,
            "min_count": self.min_count,
            "max_count": self.max_count if n else None,
            "mean_count": round(mean, 6),
            "stddev_count": round(stddev, 6),
            "coefficient_of_variation": round(stddev / mean, 6) if mean else None,
            "histogram": self.histogram.as_list(),
            "distribution_detail": "coarse" if self._freq_overflow else "exact",
            "distinct_count_values": (
                None if self._freq_overflow else len(self._freq)
            ),
            "top_k": self.top_k,
        }
        summary.update(self._distribution_block())
        return summary

    def _distribution_block(self) -> Dict[str, object]:
        if not self.unique_keys:
            return {
                "median_count": None,
                "p90_count": None,
                "p95_count": None,
                "p99_count": None,
                "gini": None,
                "entropy_bits": None,
                "effective_unique": None,
                "hhi": None,
                "top_k_share": None,
                "quantile_method": "none",
            }
        if self._freq_overflow:
            hist = self.histogram
            n = self.unique_keys
            return {
                "median_count": hist.quantile(n, 0.5),
                "p90_count": hist.quantile(n, 0.9),
                "p95_count": hist.quantile(n, 0.95),
                "p99_count": hist.quantile(n, 0.99),
                "gini": None,
                "entropy_bits": None,
                "effective_unique": None,
                "hhi": None,
                "top_k_share": self._top_share(),
                "quantile_method": "log_histogram",
            }
        return {
            "median_count": self.quantile(0.5),
            "p90_count": self.quantile(0.9),
            "p95_count": self.quantile(0.95),
            "p99_count": self.quantile(0.99),
            "gini": self.gini(),
            "entropy_bits": self.entropy_bits(),
            "effective_unique": self.effective_unique(),
            "hhi": self.hhi(),
            "top_k_share": self._top_share(),
            "quantile_method": "exact_nearest_rank",
        }

    def _top_share(self) -> Optional[float]:
        if not self._top or not self.total_observations:
            return None
        return round(
            sum(entry.count for entry in self._top) / self.total_observations, 6
        )

    def quantile(self, quantile: float) -> Optional[float]:
        """Lower-inclusive nearest-rank quantile of the per-key counts.

        Returns the smallest observed count whose cumulative share of keys is
        at least ``quantile``. Requires the exact count-frequency table.
        """
        if not 0.0 <= quantile <= 1.0:
            raise ValueError("quantile must be within [0, 1]")
        if self._freq_overflow or not self._freq:
            return None
        target = quantile * self.unique_keys
        cumulative = 0
        previous = 0
        for value in sorted(self._freq):
            cumulative += self._freq[value]
            if cumulative >= target:
                return float(value)
            previous = value
        return float(previous)

    def gini(self) -> Optional[float]:
        """Gini coefficient of the per-key count distribution."""
        if self._freq_overflow or not self._freq or not self._sum:
            return None
        n = self.unique_keys
        weighted_positions = 0
        cumulative = 0
        for value in sorted(self._freq):
            frequency = self._freq[value]
            # sum of 1-based ranks covered by this value, doubled for symmetry
            weighted_positions += value * frequency * (2 * cumulative + frequency + 1)
            cumulative += frequency
        gini = Fraction(weighted_positions, n * self._sum) - Fraction(n + 1, n)
        return round(min(max(float(gini), 0.0), 1.0), 6)

    def entropy_bits(self) -> Optional[float]:
        """Shannon entropy of the observation distribution across keys."""
        if self._freq_overflow or not self._freq or not self.total_observations:
            return None
        total = self.total_observations
        entropy = 0.0
        for value, frequency in self._freq.items():
            probability = value / total
            entropy -= frequency * probability * math.log2(probability)
        return round(entropy, 6)

    def effective_unique(self) -> Optional[float]:
        """``2**H``: the number of equally-likely keys with the same entropy."""
        entropy = self.entropy_bits()
        if entropy is None:
            return None
        return round(2**entropy, 2)

    def hhi(self) -> Optional[float]:
        """Herfindahl-Hirschman index on a 0-10 000 scale."""
        if self._freq_overflow or not self._freq or not self.total_observations:
            return None
        total = self.total_observations
        index = 0.0
        for value, frequency in self._freq.items():
            share = value / total
            index += frequency * share * share
        return round(index * 10_000, 4)


__all__ = [
    "DEFAULT_HISTOGRAM_BINS",
    "DEFAULT_MAX_DISTINCT_COUNTS",
    "DEFAULT_TOP_K",
    "LogHistogram",
    "StatsAccumulator",
]

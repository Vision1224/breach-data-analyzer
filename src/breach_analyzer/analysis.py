"""End-to-end analysis pipeline.

``analyze`` is the single entry point used by the CLI and by tests. It wires
together streaming parsing, bounded aggregation, statistical summarisation and
privacy enforcement, and returns a plain ``dict`` matching the published report
schema.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import REPORT_SCHEMA_VERSION, __version__
from .aggregator import DEFAULT_MAX_UNIQUE_IN_MEMORY, DEFAULT_MERGE_FAN_IN, BoundedAggregator
from .errors import ConfigurationError, InputError, UnsafeInputError
from .memory import peak_rss_bytes
from .parsing import (
    DEFAULT_MAX_COUNT,
    DEFAULT_MAX_LINE_BYTES,
    MalformedReason,
    ParserConfig,
    ParseStats,
    RecordFormat,
    StreamingParser,
)
from .privacy import DEFAULT_MASK_VISIBLE
from .reporting import assemble_report
from .stats import (
    DEFAULT_HISTOGRAM_BINS,
    DEFAULT_MAX_DISTINCT_COUNTS,
    DEFAULT_TOP_K,
    StatsAccumulator,
)

DEFAULT_MAX_MALFORMED_RATIO = 0.5
DEFAULT_MAX_PLAINTEXT_RATIO = 0.25

#: Frequency-shape guard: an all-digit password list reads as counts, so the
#: count column itself has to be judged. A frequency distribution is heavy-tailed
#: (mostly small counts), while a numeric password list is mostly six- to
#: eight-digit values, values with leading zeros, or one PIN repeated everywhere.
MIN_RECORDS_FOR_COUNT_SHAPE = 5
PIN_SHAPED_COUNT_SHARE = 0.5
LEADING_ZERO_COUNT_SHARE = 0.05
REPEATED_PIN_SHARE = 0.5


@dataclass
class AnalysisOptions:
    """Every tunable of a single analysis run."""

    paths: List[str]
    record_format: RecordFormat = RecordFormat.AUTO
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES
    max_count: int = DEFAULT_MAX_COUNT
    strict_hashes: bool = True
    csv_has_header: bool = False
    max_unique_in_memory: int = DEFAULT_MAX_UNIQUE_IN_MEMORY
    merge_fan_in: int = DEFAULT_MERGE_FAN_IN
    top_k: int = DEFAULT_TOP_K
    max_distinct_counts: int = DEFAULT_MAX_DISTINCT_COUNTS
    histogram_bins: int = DEFAULT_HISTOGRAM_BINS
    include_full_hashes: bool = False
    mask_visible: int = DEFAULT_MASK_VISIBLE
    max_malformed_ratio: float = DEFAULT_MAX_MALFORMED_RATIO
    max_plaintext_ratio: float = DEFAULT_MAX_PLAINTEXT_RATIO
    fail_on_unsafe: bool = True
    deterministic: bool = False
    issues_limit: int = 50
    temp_dir: Optional[str] = None

    def validate(self) -> None:
        if not self.paths:
            raise ConfigurationError("at least one input path is required")
        if self.max_unique_in_memory < 1:
            raise ConfigurationError("max_unique_in_memory must be >= 1")
        if self.merge_fan_in < 2:
            raise ConfigurationError("merge_fan_in must be >= 2")
        if self.top_k < 0:
            raise ConfigurationError("top_k must be >= 0")
        if self.max_distinct_counts < 1:
            raise ConfigurationError("max_distinct_counts must be >= 1")
        if self.histogram_bins < 8:
            raise ConfigurationError("histogram_bins must be >= 8")
        if not 0.0 <= self.max_malformed_ratio <= 1.0:
            raise ConfigurationError("max_malformed_ratio must be within [0, 1]")
        if not 0.0 <= self.max_plaintext_ratio <= 1.0:
            raise ConfigurationError("max_plaintext_ratio must be within [0, 1]")
        if self.mask_visible < 0:
            raise ConfigurationError("mask_visible must be >= 0")

    def as_parameters(self) -> Dict[str, object]:
        return {
            "record_format": self.record_format.value,
            "max_line_bytes": self.max_line_bytes,
            "max_count": self.max_count,
            "strict_hashes": self.strict_hashes,
            "csv_has_header": self.csv_has_header,
            "max_unique_in_memory": self.max_unique_in_memory,
            "merge_fan_in": self.merge_fan_in,
            "top_k": self.top_k,
            "max_distinct_counts": self.max_distinct_counts,
            "histogram_bins": self.histogram_bins,
            "include_full_hashes": self.include_full_hashes,
            "mask_visible": self.mask_visible,
            "max_malformed_ratio": self.max_malformed_ratio,
            "max_plaintext_ratio": self.max_plaintext_ratio,
            "fail_on_unsafe": self.fail_on_unsafe,
            "deterministic": self.deterministic,
        }


@dataclass
class FileReport:
    """Per-input-file parsing evidence."""

    path: str
    size_bytes: int
    sha256: str
    format_detected: str
    stats: ParseStats
    issues: List[Dict[str, object]] = field(default_factory=list)

    def as_dict(self) -> Dict[str, object]:
        payload = {
            "path": self.path,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "format_detected": self.format_detected,
        }
        payload.update(self.stats.as_dict())
        payload["issues"] = self.issues
        return payload


def analyze(options: AnalysisOptions) -> Dict[str, object]:
    """Run the full pipeline and return a schema-conformant report."""
    options.validate()
    started = time.perf_counter()

    aggregator = BoundedAggregator(
        max_unique_in_memory=options.max_unique_in_memory,
        temp_dir=options.temp_dir,
        merge_fan_in=options.merge_fan_in,
    )
    totals = ParseStats()
    files: List[FileReport] = []
    formats_seen: List[str] = []

    try:
        for path in options.paths:
            if not os.path.exists(path):
                raise InputError(f"input not found: {path}")
            parser = StreamingParser(
                ParserConfig(
                    record_format=options.record_format,
                    max_line_bytes=options.max_line_bytes,
                    max_count=options.max_count,
                    strict_hashes=options.strict_hashes,
                    csv_has_header=options.csv_has_header,
                    collect_issues_limit=options.issues_limit,
                )
            )
            for record in parser.parse_path(path):
                aggregator.add(record.key, record.count)
            _accumulate(totals, parser.stats)
            _enforce_privacy_guard(options, parser.stats, path)
            _enforce_count_shape_guard(options, parser.stats, path)
            formats_seen.append(parser.detected_format.value)
            files.append(
                FileReport(
                    path=path,
                    size_bytes=os.path.getsize(path),
                    sha256=parser.digest.hexdigest(),
                    format_detected=parser.detected_format.value,
                    stats=parser.stats,
                    issues=[issue.as_dict() for issue in parser.issues],
                )
            )

        _enforce_privacy_guard(options, totals, None)
        _enforce_count_shape_guard(options, totals, None)

        stats = StatsAccumulator(
            top_k=options.top_k,
            max_distinct_counts=options.max_distinct_counts,
            histogram_bins=options.histogram_bins,
        )
        unique_keys = 0
        observations = 0
        for key, total in aggregator.finish():
            stats.add(key, total)
            unique_keys += 1
            observations += total
        top_hashes = _top_hashes(stats, observations, options)
        aggregation_stats = aggregator.stats.as_dict()
    finally:
        aggregator.close()

    elapsed = time.perf_counter() - started
    malformed_ratio = _ratio(totals.malformed_total, totals.lines_read)
    status = {
        "malformed_ratio": round(malformed_ratio, 6),
        "malformed_threshold": options.max_malformed_ratio,
        "threshold_exceeded": malformed_ratio > options.max_malformed_ratio,
        "records_parsed": totals.records,
        "result": "pass" if malformed_ratio <= options.max_malformed_ratio else "fail",
    }

    duplicate_records = max(totals.records - unique_keys, 0)
    aggregation = dict(aggregation_stats)
    aggregation.update(
        {
            "unique_hashes": unique_keys,
            "total_observations": observations,
            "duplicate_records": duplicate_records,
            "duplicate_ratio": round(_ratio(duplicate_records, totals.records), 6),
            "observations_per_unique": round(_ratio(observations, unique_keys), 6),
            "memory_bound_entries": options.max_unique_in_memory,
            "merge_fan_in": options.merge_fan_in,
        }
    )

    warnings = _warnings(options, totals, aggregation, formats_seen)
    privacy = _privacy_block(options, totals, files)

    return assemble_report(
        schema_version=REPORT_SCHEMA_VERSION,
        tool_version=__version__,
        deterministic=options.deterministic,
        generated_at=None if options.deterministic else _utc_now(),
        duration_seconds=None if options.deterministic else round(elapsed, 6),
        peak_rss=None if options.deterministic else peak_rss_bytes(),
        parameters=options.as_parameters(),
        inputs=[file.as_dict() for file in files],
        parsing=totals.as_dict(),
        formats_detected=sorted(set(formats_seen)),
        aggregation=aggregation,
        frequency=stats.summary(),
        top_hashes=top_hashes,
        privacy=privacy,
        status=status,
        warnings=warnings,
    )


# ---------------------------------------------------------------------- helpers
def _accumulate(totals: ParseStats, part: ParseStats) -> None:
    totals.lines_read += part.lines_read
    totals.blank_lines += part.blank_lines
    totals.header_lines += part.header_lines
    totals.records += part.records
    totals.observations += part.observations
    totals.malformed.update(part.malformed)
    totals.algorithms.update(part.algorithms)
    totals.bytes_read += part.bytes_read
    totals.max_line_bytes = max(totals.max_line_bytes, part.max_line_bytes)
    totals.plaintext_candidates += part.plaintext_candidates
    totals.uppercase_normalised += part.uppercase_normalised
    totals.counts_leading_zero += part.counts_leading_zero
    totals.counts_pin_shaped += part.counts_pin_shaped
    for value, frequency in part.pin_value_frequencies.items():
        totals.pin_value_frequencies[value] = (
            totals.pin_value_frequencies.get(value, 0) + frequency
        )


def _ratio(part: int, whole: int) -> float:
    return (part / whole) if whole else 0.0


def _analysed_lines(stats: ParseStats) -> int:
    """Lines that carry a record, which is what the plaintext ratio divides by.

    Blank lines are padding, not evidence: counting them let a small cracked file
    be diluted below the threshold by appending empty lines.
    """
    return max(stats.lines_read - stats.blank_lines, 0)


def _enforce_privacy_guard(
    options: AnalysisOptions, stats: ParseStats, path: Optional[str]
) -> None:
    """Refuse input whose plaintext share exceeds the threshold.

    The check runs per input file so that one clean file cannot hide a cracked
    one, and the refusal names the offending file (never its content). A final
    call with ``path=None`` checks the combined ratio, so splitting a cracked
    dump across several files does not evade the guard either.
    """
    if not options.fail_on_unsafe:
        return
    analysed = _analysed_lines(stats)
    ratio = _ratio(stats.plaintext_candidates, analysed)
    if ratio <= options.max_plaintext_ratio:
        return
    subject = "this input" if path is None else path
    scope = "non-blank lines" if path is not None else "non-blank lines across all inputs"
    raise UnsafeInputError(
        f"refusing to analyse {subject}: "
        f"{stats.plaintext_candidates} of {analysed} {scope} "
        f"({ratio:.1%}) look like plaintext secrets rather than hashes, "
        f"above the {options.max_plaintext_ratio:.1%} safety threshold. "
        "This toolkit is for synthetic hash-frequency datasets only."
    )


def _repeated_pin_records(stats: ParseStats) -> int:
    """Records whose frequency is a PIN-shaped value seen three times or more."""
    return sum(
        frequency for frequency in stats.pin_value_frequencies.values() if frequency >= 3
    )


def _enforce_count_shape_guard(
    options: AnalysisOptions, stats: ParseStats, path: Optional[str]
) -> None:
    """Refuse input whose frequency column looks like numeric passwords.

    An all-digit password (``123456``) is a valid decimal integer, so the parser
    cannot reject it line by line: it is indistinguishable from a count until the
    whole file is in view. Real frequencies are heavy-tailed, so a majority of
    six- to eight-digit values, any meaningful share of values with leading
    zeros, or one PIN-like value repeated across most records is the shape of a
    cracked list, not of a frequency distribution. Like the plaintext guard it
    runs per input file, names only the file, and never echoes a value.

    Limit: a synthetic dataset whose every count really is a six- to eight-digit
    number (a flat distribution over a handful of hashes) is refused too; use
    ``--no-fail-on-unsafe`` when that is intentional.
    """
    if not options.fail_on_unsafe:
        return
    records = stats.records
    if records < MIN_RECORDS_FOR_COUNT_SHAPE:
        return
    pin_share = _ratio(stats.counts_pin_shaped, records)
    zero_share = _ratio(stats.counts_leading_zero, records)
    repeat_share = _ratio(_repeated_pin_records(stats), records)
    if (
        pin_share <= PIN_SHAPED_COUNT_SHARE
        and zero_share <= LEADING_ZERO_COUNT_SHARE
        and repeat_share <= REPEATED_PIN_SHARE
    ):
        return
    subject = "this input" if path is None else path
    scope = "records" if path is not None else "records across all inputs"
    raise UnsafeInputError(
        f"refusing to analyse {subject}: of {records} {scope}, "
        f"{pin_share:.1%} have six- to eight-digit frequencies, "
        f"{zero_share:.1%} have leading zeros and {repeat_share:.1%} repeat a "
        "PIN-like value. That is the shape of a cracked list of numeric passwords "
        "read as counts, not of a hash-frequency distribution. "
        "This toolkit is for synthetic hash-frequency datasets only."
    )


def _top_hashes(
    stats: StatsAccumulator, observations: int, options: AnalysisOptions
) -> List[Dict[str, object]]:
    from .privacy import mask

    entries = stats.top_entries()
    out: List[Dict[str, object]] = []
    for rank, (count, key) in enumerate(entries, start=1):
        item: Dict[str, object] = {
            "rank": rank,
            "hash_prefix": mask(key, options.mask_visible),
            "count": count,
            "share": round(count / observations, 6) if observations else 0.0,
        }
        if options.include_full_hashes:
            item["hash"] = key
        out.append(item)
    return out


def _warnings(
    options: AnalysisOptions,
    totals: ParseStats,
    aggregation: Dict[str, object],
    formats_seen: List[str],
) -> List[str]:
    messages: List[str] = []
    if totals.records == 0:
        messages.append("no valid records were parsed; every line was rejected")
    if totals.plaintext_candidates:
        messages.append(
            f"{totals.plaintext_candidates} plaintext-like or unverifiable line(s) were "
            "rejected by the privacy guard and never stored"
        )
    if totals.uppercase_normalised:
        messages.append(
            f"{totals.uppercase_normalised} uppercase digest(s) were lower-cased before aggregation"
        )
    if len(totals.algorithms) > 1:
        messages.append(
            "mixed digest algorithms detected: "
            + ", ".join(sorted(totals.algorithms))
        )
    if len(set(formats_seen)) > 1:
        messages.append(
            "inputs used different record layouts: " + ", ".join(sorted(set(formats_seen)))
        )
    if aggregation.get("spills"):
        messages.append(
            f"aggregation spilled {aggregation['spills']} run(s) to disk; "
            f"resident buffer capped at {options.max_unique_in_memory} keys"
        )
    if not options.strict_hashes:
        messages.append(
            "strict hash validation is disabled; hexadecimal keys of any length are accepted, "
            "non-hexadecimal tokens are still rejected"
        )
    if options.include_full_hashes:
        messages.append("full digests are included in this report (masking disabled)")
    return messages


def _privacy_block(
    options: AnalysisOptions, totals: ParseStats, files: List[FileReport]
) -> Dict[str, object]:
    return {
        "mode": "strict-hashes" if options.strict_hashes else "permissive-hex",
        "plaintext_candidates_rejected": totals.plaintext_candidates,
        "plaintext_tokens_aggregated": False,
        "digests_masked": not options.include_full_hashes,
        "mask_visible_characters": options.mask_visible,
        "external_lookups_performed": 0,
        "network_access": "none (fully offline)",
        "credential_cracking": "not implemented",
        "raw_record_content_in_report": False,
        "inputs_are_synthetic": True,
        "files_scanned": len(files),
    }


def _utc_now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "AnalysisOptions",
    "DEFAULT_MAX_MALFORMED_RATIO",
    "DEFAULT_MAX_PLAINTEXT_RATIO",
    "FileReport",
    "MalformedReason",
    "analyze",
]

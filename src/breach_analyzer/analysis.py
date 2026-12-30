"""End-to-end analysis pipeline.

``analyze`` is the single entry point used by the CLI and by tests. It wires
together streaming parsing, bounded aggregation, statistical summarisation and
privacy enforcement, and returns a plain ``dict`` matching the published report
schema.
"""

from __future__ import annotations

import logging
import os
import sys
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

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
    PinEvidence,
    RecordFormat,
    StreamingParser,
)
from .privacy import DEFAULT_MASK_VISIBLE
from .reporting import assemble_report, control_safe
from .stats import (
    DEFAULT_HISTOGRAM_BINS,
    DEFAULT_MAX_DISTINCT_COUNTS,
    DEFAULT_TOP_K,
    StatsAccumulator,
)

DEFAULT_MAX_MALFORMED_RATIO = 0.5
DEFAULT_MAX_PLAINTEXT_RATIO = 0.25

#: Count-shape guard: an all-digit password list reads as counts, so the count
#: column itself has to be judged. Only evidence a real frequency column does not
#: show is used, never digit length: a well-known PIN or date shape, or several
#: four- to ten-digit values repeated across many digests.
MIN_RECORDS_FOR_COUNT_SHAPE = 5
PIN_PATTERN_SHARE = 0.25
REPEATED_PIN_SHARE = 0.4
PIN_REPEAT_MIN_HITS = 3
PIN_REPEAT_MIN_VALUES = 2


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
        if self.issues_limit < 0:
            raise ConfigurationError("issues_limit must be >= 0")
        if self.temp_dir and os.path.exists(self.temp_dir) and not os.path.isdir(self.temp_dir):
            raise ConfigurationError(f"temp dir is not a directory: {self.temp_dir}")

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


def _cleanup_message(aggregator: BoundedAggregator) -> str:
    return (
        f"{aggregator.cleanup_failures} spill file(s) in {aggregator.temp_dir} could not be "
        "removed; they hold full digests and counts, so delete them"
    )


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
        _enforce_count_shape_guard(options, totals, None, files)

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
        if aggregator.cleanup_failures and sys.exc_info()[0] is not None:
            # No report will be written, so this is the only place to say it.
            logging.getLogger(__name__).warning(
                control_safe(_cleanup_message(aggregator))
            )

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

    warnings = _warnings(options, totals, aggregation, formats_seen, files)
    if aggregator.cleanup_failures:
        warnings.append(_cleanup_message(aggregator))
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
    totals.counts_pin_pattern += part.counts_pin_pattern
    for value, part_evidence in part.pin_value_frequencies.items():
        merged = totals.pin_value_frequencies.get(value)
        if merged is None:
            # Copy: later merges must not mutate the per-file evidence.
            totals.pin_value_frequencies[value] = PinEvidence(
                occurrences=part_evidence.occurrences,
                first_key=part_evidence.first_key,
                other_keys=part_evidence.other_keys,
            )
        else:
            merged.other_keys = (
                merged.other_keys
                or part_evidence.other_keys
                or merged.first_key != part_evidence.first_key
            )
            merged.occurrences += part_evidence.occurrences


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


def _repeated_pin_evidence(stats: ParseStats) -> Tuple[int, int]:
    """Records on a repeated PIN-like value, and how many such values exist.

    A password list uses several passwords, each on many digests. One repeated
    value on every line is indistinguishable from a flat export where every
    digest was observed the same number of times, so a single repeated value is
    not evidence on its own; a well-known PIN shape still is.
    """
    repeated = stats.repeated_pin_values(PIN_REPEAT_MIN_HITS)
    return (
        sum(stats.pin_value_frequencies[value].occurrences for value in repeated),
        len(repeated),
    )


def _count_shape_signals(stats: ParseStats) -> Tuple[List[str], bool, bool]:
    """Describe the PIN-like signals in *stats*, with the two flags behind them."""
    if stats.records < MIN_RECORDS_FOR_COUNT_SHAPE:
        return [], False, False
    signals: List[str] = []
    pattern_share = _ratio(stats.counts_pin_pattern, stats.records)
    pattern_hit = pattern_share > PIN_PATTERN_SHARE
    if pattern_hit:
        signals.append(
            f"{pattern_share:.1%} are well-known PIN or date shapes "
            "(repeated digits, counting runs, dates)"
        )
    repeated, distinct = _repeated_pin_evidence(stats)
    repeat_share = _ratio(repeated, stats.records)
    repeat_hit = distinct >= PIN_REPEAT_MIN_VALUES and repeat_share > REPEATED_PIN_SHARE
    if repeat_hit:
        signals.append(
            f"{repeat_share:.1%} repeat one of {distinct} four- to ten-digit values "
            f"on {PIN_REPEAT_MIN_HITS} or more digests"
        )
    return signals, pattern_hit, repeat_hit


def _count_shape_contributors(
    files: List[FileReport],
    repeated_values: Set[int],
    *,
    patterns: bool,
    repeats: bool,
) -> List[str]:
    """Input files that carry the PIN-like evidence behind a combined refusal.

    A file contributes when it holds a record behind a signal that fired, so a
    clean file in the same run is never blamed for another file's passwords.
    """
    names: List[str] = []
    for item in files:
        pattern_hit = patterns and item.stats.counts_pin_pattern > 0
        repeat_hit = repeats and any(
            value in repeated_values for value in item.stats.pin_value_frequencies
        )
        if pattern_hit or repeat_hit:
            names.append(item.path)
    return names


def _enforce_count_shape_guard(
    options: AnalysisOptions,
    stats: ParseStats,
    path: Optional[str],
    files: Optional[List[FileReport]] = None,
) -> None:
    """Refuse input whose frequency column looks like numeric passwords.

    An all-digit password (``123456``) is a valid decimal integer, so the parser
    cannot reject it line by line: it is indistinguishable from a count until the
    whole input is in view. What separates the two is not digit length but the
    evidence a real frequency column never shows:

    * a well-known PIN or date shape (``1111``, ``123456``, ``20012002``) on more
      than a quarter of the records;
    * several four- to ten-digit values repeated on three or more digests each,
      covering more than 40 % of the records.

    Leading zeros are not evidence by themselves: zero-padded counts are a normal
    export format. They only matter when the padded value is a PIN shape or
    repeats. Like the plaintext guard the check runs per input file, names only
    files (never a value), and is repeated over the combined totals so that a
    cracked dump split into many small files is still refused.
    """
    if not options.fail_on_unsafe:
        return
    signals, pattern_hit, repeat_hit = _count_shape_signals(stats)
    if not signals:
        return

    subject = "this input" if path is None else path
    scope = "records" if path is not None else "records across all inputs"
    message = (
        f"refusing to analyse {subject}: of {stats.records} {scope}, "
        + " and ".join(signals)
        + ". "
        "That is the shape of a cracked list of numeric passwords read as counts, "
        "not of a hash-frequency distribution. "
    )
    if path is None and files:
        repeated_values = set(stats.repeated_pin_values(PIN_REPEAT_MIN_HITS))
        names = _count_shape_contributors(
            files, repeated_values, patterns=pattern_hit, repeats=repeat_hit
        )
        listed = ", ".join(names[:10])
        remainder = len(names) - 10
        more = f" and {remainder} more" if remainder > 0 else ""
        message += f"Contributing input files: {listed}{more}. "
    raise UnsafeInputError(
        message + "This toolkit is for synthetic hash-frequency datasets only."
    )


def _top_hashes(
    stats: StatsAccumulator, observations: int, options: AnalysisOptions
) -> List[Dict[str, object]]:
    from .privacy import mask

    entries = stats.top_entries()
    out: List[Dict[str, object]] = []
    visible = options.mask_visible
    for rank, (count, key) in enumerate(entries, start=1):
        prefix_length = visible
        if not options.include_full_hashes:
            # Every key, named digest or permissive hex token, keeps at least
            # half of its characters hidden.
            prefix_length = min(prefix_length, len(key) // 2)
        item: Dict[str, object] = {
            "rank": rank,
            "hash_prefix": mask(key, prefix_length),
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
    files: List[FileReport],
) -> List[str]:
    messages: List[str] = []
    if totals.records == 0:
        messages.append("no valid records were parsed")
    # Totals from the other files would hide one that was empty or unreadable.
    if len(files) > 1:
        messages.extend(
            f"no valid records in {item.path}; it adds nothing to these figures"
            for item in files
            if item.stats.records == 0
        )
    if totals.plaintext_candidates:
        messages.append(
            f"{totals.plaintext_candidates} plaintext-like or unverifiable line(s) were "
            "rejected by the privacy guard and never stored"
        )
    if not options.fail_on_unsafe:
        signals, _, _ = _count_shape_signals(totals)
        if signals:
            messages.append(
                "count column looks like numeric passwords ("
                + " and ".join(signals)
                + "); the run continued because --no-fail-on-unsafe was given"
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

"""Streaming, bounded-memory parser for hash-frequency datasets.

Design constraints
------------------
* Memory use must not scale with file size or line length.
* Every rejected line must be attributable to a stable reason code.
* No raw content from a rejected line may leak into logs or reports.
* The parser hashes the input while reading so callers get a reproducibility
  digest for free.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import os
import zlib
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from typing import BinaryIO, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from .errors import InputError
from .privacy import (
    classify_hash,
    count_non_hex,
    is_hex,
    is_pin_shaped,
    is_pin_shaped_digits,
    is_well_known_pin,
    is_well_known_pin_digits,
    looks_like_plaintext_secret,
)

DEFAULT_MAX_LINE_BYTES = 4096
DEFAULT_MAX_COUNT = 2**63 - 1

#: Byte-order mark that some editors write at the start of a UTF-8 file. It is
#: not whitespace, so an unstripped BOM makes the first clean line look like a
#: non-hexadecimal token and inflates the plaintext ratio.
UTF8_BOM = "\ufeff"

#: How many distinct PIN-shaped values are tracked per stream. A password list
#: repeats values; a set larger than this is not a list of repeats.
PIN_TRACKER_CAPACITY = 4096

#: Shortest hex key accepted when strict digest validation is disabled. Eight hex
#: characters is the shortest plausible truncated digest; shorter hex tokens are
#: rejected so that hex-shaped words ("beef", "dead") cannot become keys.
MIN_PERMISSIVE_HEX_LEN = 8

#: Format detection needs this many non-blank, decodable lines. Blank or invalid
#: lines are skipped without being retained, so a long junk prefix cannot make
#: sampling memory grow or hide the records that follow it.
FORMAT_SAMPLE_USABLE_LINES = 20


class RecordFormat(str, Enum):
    """Supported record layouts."""

    AUTO = "auto"
    COLON = "colon"            # <hash>:<count>
    WHITESPACE = "whitespace"  # <hash><space|tab><count>
    CSV = "csv"                # <hash>,<count>
    PLAIN = "plain"            # <hash>  (implicit count of 1)

    @classmethod
    def choices(cls) -> Tuple[str, ...]:
        return tuple(member.value for member in cls)


class MalformedReason(str, Enum):
    """Stable reason codes for rejected records."""

    EMPTY_LINE = "empty_line"
    MISSING_COUNT = "missing_count"
    NON_INTEGER_COUNT = "non_integer_count"
    NEGATIVE_COUNT = "negative_count"
    ZERO_COUNT = "zero_count"
    COUNT_TOO_LARGE = "count_too_large"
    TOO_MANY_FIELDS = "too_many_fields"
    INVALID_HASH_LENGTH = "invalid_hash_length"
    INVALID_HASH_CHARSET = "invalid_hash_charset"
    PLAINTEXT_SUSPECTED = "plaintext_suspected"
    LINE_TOO_LONG = "line_too_long"
    INVALID_ENCODING = "invalid_encoding"
    BINARY_CONTENT = "binary_content"
    UNSUPPORTED_FORMAT = "unsupported_format"


@dataclass(frozen=True)
class ParseIssue:
    """A single rejected record. Contains no raw dataset content."""

    line_number: int
    reason: MalformedReason
    detail: str = ""

    def as_dict(self) -> Dict[str, object]:
        return {
            "line_number": self.line_number,
            "reason": self.reason.value,
            "detail": self.detail,
        }


@dataclass
class PinEvidence:
    """How often one PIN-like frequency was seen, and on how many digests.

    ``other_keys`` records that a *different* digest carried the same value, which
    is what makes a repeat a password-like signal rather than a duplicated input
    (analysing the same export twice repeats the values on the same digests).
    """

    occurrences: int = 0
    first_key: str = ""
    other_keys: bool = False


@dataclass
class ParseStats:
    """Aggregate counters for one input stream."""

    lines_read: int = 0
    blank_lines: int = 0
    header_lines: int = 0
    records: int = 0
    observations: int = 0
    malformed: Counter = field(default_factory=Counter)
    algorithms: Counter = field(default_factory=Counter)
    bytes_read: int = 0
    max_line_bytes: int = 0
    plaintext_candidates: int = 0
    uppercase_normalised: int = 0
    # Shape of the accepted frequencies, used to spot all-digit passwords that
    # were read as counts. Internal: these never reach the report.
    counts_leading_zero: int = 0
    counts_pin_shaped: int = 0
    counts_pin_pattern: int = 0
    pin_value_frequencies: Dict[int, PinEvidence] = field(default_factory=dict)

    def repeated_pin_values(self, minimum_hits: int) -> List[int]:
        """PIN-like values seen at least *minimum_hits* times on distinct digests."""
        return [
            value
            for value, evidence in self.pin_value_frequencies.items()
            if evidence.occurrences >= minimum_hits and evidence.other_keys
        ]

    @property
    def malformed_total(self) -> int:
        return sum(self.malformed.values())

    def as_dict(self) -> Dict[str, object]:
        return {
            "lines_read": self.lines_read,
            "blank_lines": self.blank_lines,
            "header_lines": self.header_lines,
            "records": self.records,
            "observations": self.observations,
            "malformed_total": self.malformed_total,
            "malformed_by_reason": dict(sorted(self.malformed.items())),
            "hash_algorithms": dict(sorted(self.algorithms.items())),
            "bytes_read": self.bytes_read,
            "max_line_bytes": self.max_line_bytes,
            "plaintext_candidates": self.plaintext_candidates,
            "uppercase_normalised": self.uppercase_normalised,
        }


@dataclass
class ParserConfig:
    """Tunables for :class:`StreamingParser`."""

    record_format: RecordFormat = RecordFormat.AUTO
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES
    max_count: int = DEFAULT_MAX_COUNT
    strict_hashes: bool = True
    skip_blank_lines: bool = True
    csv_has_header: bool = False
    collect_issues_limit: int = 50

    def validate(self) -> None:
        if self.max_line_bytes < 32:
            raise InputError("max_line_bytes must be >= 32")
        if self.max_count < 1:
            raise InputError("max_count must be >= 1")


@dataclass(frozen=True)
class ParsedRecord:
    """An accepted record: a normalised lowercase key and its weight."""

    key: str
    count: int


class StreamingParser:
    """Incremental parser that never buffers more than one bounded line.

    ``parse_path``/``parse_stream`` yield :class:`ParsedRecord` objects and
    accumulate every rejected line in :attr:`stats` and :attr:`issues`.
    """

    def __init__(self, config: Optional[ParserConfig] = None) -> None:
        self.config = config or ParserConfig()
        self.config.validate()
        self.stats = ParseStats()
        self.issues: List[ParseIssue] = []
        self.digest = hashlib.sha256()
        self.detected_format: RecordFormat = (
            RecordFormat.COLON
            if self.config.record_format is RecordFormat.AUTO
            else self.config.record_format
        )
        # Decoded lines buffered during sampling, paired with their original
        # line numbers. They were already counted and hashed while sampled.
        self._pending: List[Tuple[str, int]] = []
        self._first_data_line = True
        self._issue_line: Optional[int] = None

    # ------------------------------------------------------------------ input
    def parse_path(self, path: str) -> Iterator[ParsedRecord]:
        """Parse a file, transparently decompressing ``*.gz``."""
        if not os.path.exists(path):
            raise InputError(f"input not found: {path}")
        if not os.path.isfile(path):
            raise InputError(f"input is not a regular file: {path}")
        with open(path, "rb") as raw:
            stream: BinaryIO = (
                gzip.GzipFile(fileobj=raw, mode="rb") if path.endswith(".gz") else raw
            )
            try:
                for record in self.parse_stream(stream):
                    yield record
            except (EOFError, OSError, zlib.error) as exc:
                if not path.endswith(".gz"):
                    raise
                raise InputError(
                    f"could not read gzip input {path}: "
                    "the compressed stream is incomplete or corrupt"
                ) from exc
            finally:
                if stream is not raw:
                    stream.close()

    def parse_bytes(self, data: bytes) -> Iterator[ParsedRecord]:
        """Parse an in-memory payload (used by tests)."""
        return self.parse_stream(io.BytesIO(data))

    def parse_stream(self, stream: BinaryIO) -> Iterator[ParsedRecord]:
        """Parse any binary stream, enforcing the line-length bound."""
        self._pending = []
        self._first_data_line = True
        self._issue_line = None
        self.detected_format = self._resolve_format(stream)
        while True:
            if self._pending:
                line, line_number = self._pending.pop(0)
                self._issue_line = line_number
                try:
                    record = self._parse_line(line)
                finally:
                    self._issue_line = None
                if record is not None:
                    yield record
                continue
            raw_line = stream.readline(self.config.max_line_bytes + 1)
            if not raw_line:
                break
            self.stats.bytes_read += len(raw_line)
            self.digest.update(raw_line)
            self.stats.lines_read += 1
            if len(raw_line) > self.config.max_line_bytes:
                # readline() can return exactly max_line_bytes + 1 bytes ending
                # in the newline. Draining then would swallow the next record.
                if not raw_line.endswith(b"\n"):
                    self._drain(stream)
                self._reject_unverifiable_line()
                continue
            self.stats.max_line_bytes = max(self.stats.max_line_bytes, len(raw_line))
            if b"\x00" in raw_line:
                self._reject(MalformedReason.BINARY_CONTENT, "NUL byte in record")
                continue
            try:
                line = raw_line.decode("utf-8")
            except UnicodeDecodeError:
                self._reject(MalformedReason.INVALID_ENCODING, "record is not valid UTF-8")
                continue
            record = self._parse_line(line)
            if record is not None:
                yield record
        self.issues.sort(key=lambda issue: issue.line_number)

    # ------------------------------------------------------------------ internals
    def _drain(self, stream: BinaryIO) -> None:
        """Discard the remainder of an over-long line without buffering it."""
        while True:
            chunk = stream.readline(self.config.max_line_bytes + 1)
            if not chunk:
                return
            self.stats.bytes_read += len(chunk)
            self.digest.update(chunk)
            if chunk.endswith(b"\n"):
                return

    def _resolve_format(self, stream: BinaryIO) -> RecordFormat:
        if self.config.record_format is not RecordFormat.AUTO:
            return self.config.record_format
        if not stream.seekable():
            return self._sample_non_seekable(stream)

        # Seekable input is scanned without retention, then re-read normally.
        position = stream.tell()
        sample: List[str] = []
        while len(sample) < FORMAT_SAMPLE_USABLE_LINES:
            raw = stream.readline(self.config.max_line_bytes + 1)
            if not raw:
                break
            if len(raw) > self.config.max_line_bytes:
                while raw and not raw.endswith(b"\n"):
                    raw = stream.readline(self.config.max_line_bytes + 1)
                continue
            try:
                text = _strip_bom(raw.decode("utf-8")).strip()
            except UnicodeDecodeError:
                continue
            if text and b"\x00" not in raw:
                sample.append(text)
        stream.seek(position)
        return detect_format(sample, self.config.strict_hashes)

    def _sample_non_seekable(self, stream: BinaryIO) -> RecordFormat:
        """Sample a non-seekable stream, replaying only format-dependent lines.

        Blank, over-long, binary and invalid-UTF-8 lines do not depend on the
        record layout, so they are counted and rejected immediately. Only
        non-blank decodable lines are buffered, which keeps the replay buffer
        bounded by ``FORMAT_SAMPLE_USABLE_LINES`` however long the junk prefix is.
        """
        sample: List[str] = []
        while len(sample) < FORMAT_SAMPLE_USABLE_LINES:
            raw = stream.readline(self.config.max_line_bytes + 1)
            if not raw:
                break
            self.stats.bytes_read += len(raw)
            self.digest.update(raw)
            self.stats.lines_read += 1
            if len(raw) > self.config.max_line_bytes:
                if not raw.endswith(b"\n"):
                    self._drain(stream)
                self._reject_unverifiable_line()
                continue
            self.stats.max_line_bytes = max(self.stats.max_line_bytes, len(raw))
            if b"\x00" in raw:
                self._reject(MalformedReason.BINARY_CONTENT, "NUL byte in record")
                continue
            try:
                line = raw.decode("utf-8")
            except UnicodeDecodeError:
                self._reject(MalformedReason.INVALID_ENCODING, "record is not valid UTF-8")
                continue
            text = _strip_bom(line).strip()
            if not text:
                self._parse_line(line)
                continue
            sample.append(text)
            self._pending.append((line, self.stats.lines_read))
        return detect_format(sample, self.config.strict_hashes)

    def _parse_line(self, line: str) -> Optional[ParsedRecord]:
        text = _strip_bom(line).strip()
        if not text:
            self.stats.blank_lines += 1
            if self.config.skip_blank_lines:
                return None
            self._reject(MalformedReason.EMPTY_LINE, "blank record")
            return None

        fmt = self.detected_format
        if fmt is RecordFormat.COLON:
            fields = text.split(":")
        elif fmt is RecordFormat.WHITESPACE:
            fields = text.split()
        elif fmt is RecordFormat.CSV:
            fields = [part.strip() for part in text.split(",")]
        elif fmt is RecordFormat.PLAIN:
            fields = [text]
        else:  # pragma: no cover - defensive
            self._reject(MalformedReason.UNSUPPORTED_FORMAT, f"unknown format {fmt}")
            return None

        is_first = self._first_data_line
        self._first_data_line = False
        if (
            fmt is RecordFormat.CSV
            and is_first
            and self.config.csv_has_header
            and (len(fields) < 2 or not _is_int(fields[-1]))
        ):
            self.stats.header_lines += 1
            return None

        # Check every field for plaintext before the key's hash-length verdict,
        # which would otherwise hide a password in the frequency or an extra
        # column. One line is counted once, whichever field matched.
        key_field = fields[0].strip()
        key_plaintext = self._key_is_plaintext(key_field)
        other_plaintext = len(fields) > 1 and any(
            looks_like_plaintext_secret(field.strip()) for field in fields[1:]
        )
        if key_plaintext or other_plaintext:
            if key_plaintext:
                detail = "non-hexadecimal token rejected by privacy guard"
            elif len(fields) > 2:
                detail = "extra field looks like a plaintext secret"
            else:
                detail = "non-numeric frequency field looks like a plaintext secret"
            self._reject_plaintext(detail)
            return None

        if len(fields) > 2:
            if self._validate_key(key_field) is None:
                return None
            self._reject(
                MalformedReason.TOO_MANY_FIELDS,
                f"expected at most 2 fields, found {len(fields)}",
            )
            return None

        normalised = self._validate_key(key_field)
        if normalised is None:
            return None

        if fmt is RecordFormat.PLAIN:
            count = 1
        else:
            count_field = fields[1].strip() if len(fields) > 1 else ""
            parsed_count = self._parse_count(count_field, normalised)
            if parsed_count is None:
                return None
            count = parsed_count

        self.stats.records += 1
        self.stats.observations += count
        self.stats.algorithms[classify_hash(normalised) or "unknown"] += 1
        return ParsedRecord(key=normalised, count=count)

    def _parse_count(self, field: str, key: str) -> Optional[int]:
        if not field:
            self._reject(MalformedReason.MISSING_COUNT, "no frequency field")
            return None
        if not _is_int(field):
            if looks_like_plaintext_secret(field):
                self._reject_plaintext("non-numeric frequency field looks like a plaintext secret")
            elif field.startswith("-"):
                self._reject(MalformedReason.NEGATIVE_COUNT, "frequency must be >= 0")
            else:
                self._reject(MalformedReason.NON_INTEGER_COUNT, "frequency is not an integer")
            return None
        value = int(field, 10)
        if value == 0:
            if is_pin_shaped_digits(field):
                # "0000" is a four-digit PIN, not a padded zero: a zero count is
                # written "0". Judging the field as written keeps the padding.
                self._reject_plaintext("zero frequency written as a PIN shape")
            else:
                self._reject(MalformedReason.ZERO_COUNT, "frequency must be >= 1")
            return None
        if value > self.config.max_count:
            self._reject(
                MalformedReason.COUNT_TOO_LARGE, f"frequency exceeds {self.config.max_count}"
            )
            return None
        self._record_count_shape(key, field, value)
        return value

    def _record_count_shape(self, key: str, field: str, value: int) -> None:
        """Note whether an accepted frequency looks like a number a person chose.

        A cracked list of numeric passwords writes the password where the count
        belongs. Length alone proves nothing (a real export has large counts), so
        only password-shaped evidence is recorded: a well-known PIN or date
        shape, how often each four- to ten-digit value repeats, and whether the
        field was zero-padded. Only shapes are recorded, never the digits.

        The PIN shape is judged on the field *as written* as well as on its value,
        because padding is part of the password: ``0911`` is a four-digit PIN/date
        while its value, 911, is a three-digit number. Repeats are tracked by
        value, so a zero-padded ordinary count (``000120``) never becomes a PIN.
        """
        if len(field) > 1 and field[0] == "0":
            self.stats.counts_leading_zero += 1
        if is_well_known_pin_digits(field) or is_well_known_pin(value):
            self.stats.counts_pin_pattern += 1
        if not is_pin_shaped(value):
            return
        self.stats.counts_pin_shaped += 1
        seen = self.stats.pin_value_frequencies
        evidence = seen.get(value)
        if evidence is None:
            if len(seen) < PIN_TRACKER_CAPACITY:
                seen[value] = PinEvidence(occurrences=1, first_key=key)
            return
        evidence.occurrences += 1
        if key != evidence.first_key:
            evidence.other_keys = True

    def _key_is_plaintext(self, field: str) -> bool:
        """Whether the key field is plaintext rather than a hex digest attempt.

        An all-hexadecimal token of the wrong length is a malformed digest, not
        a password, so it keeps its ``invalid_hash_length`` reason code.
        """
        if not field:
            return False
        if self.config.strict_hashes:
            return classify_hash(field) is None and count_non_hex(field) > 0
        return not is_hex(field)

    def _validate_key(self, field: str) -> Optional[str]:
        if not field:
            self._reject(MalformedReason.INVALID_HASH_CHARSET, "empty key field")
            return None
        if self.config.strict_hashes:
            if classify_hash(field) is None:
                if count_non_hex(field) > 0:
                    self._reject_plaintext("non-hexadecimal token rejected by privacy guard")
                else:
                    self._reject(
                        MalformedReason.INVALID_HASH_LENGTH,
                        f"hex length {len(field)} is not a supported digest length",
                    )
                return None
            normalised = field.lower()
            if normalised != field:
                self.stats.uppercase_normalised += 1
            return normalised

        if not is_hex(field):
            self._reject_plaintext("non-hexadecimal token rejected by privacy guard")
            return None
        if len(field) < MIN_PERMISSIVE_HEX_LEN:
            self._reject(
                MalformedReason.INVALID_HASH_LENGTH,
                f"hex length {len(field)} is below the minimum of {MIN_PERMISSIVE_HEX_LEN}",
            )
            return None
        normalised = field.lower()
        if normalised != field:
            self.stats.uppercase_normalised += 1
        return normalised

    def _reject_plaintext(self, detail: str) -> None:
        """Count a plaintext candidate and reject the record.

        Every plaintext-shaped field funnels through here so the ratio the guard
        enforces stays a count of lines, not of fields. The rejected value is
        never passed on: only *detail*, a fixed description, is retained.
        """
        self.stats.plaintext_candidates += 1
        self._reject(MalformedReason.PLAINTEXT_SUSPECTED, detail)

    def _reject_unverifiable_line(self) -> None:
        """Reject an over-long record and count it as a plaintext candidate.

        A line past ``max_line_bytes`` is drained without buffering, so its shape
        can never be checked. A cracked list with a long password looks exactly
        like that, so the line counts toward the plaintext ratio; the reason code
        stays ``line_too_long`` because that is what was observed.
        """
        self.stats.plaintext_candidates += 1
        self._reject(
            MalformedReason.LINE_TOO_LONG,
            f"record exceeded {self.config.max_line_bytes} bytes",
        )

    def _reject(self, reason: MalformedReason, detail: str) -> None:
        self.stats.malformed[reason.value] += 1
        if len(self.issues) < self.config.collect_issues_limit:
            line_number = (
                self._issue_line
                if self._issue_line is not None
                else self.stats.lines_read
            )
            self.issues.append(ParseIssue(line_number, reason, detail))


def _strip_bom(text: str) -> str:
    """Drop a single leading byte-order mark, leaving any other content alone."""
    return text[1:] if text.startswith(UTF8_BOM) else text


def _is_int(value: str) -> bool:
    """Strict decimal-integer test: ASCII digits only, no sign or separators."""
    return bool(value) and value.isascii() and value.isdigit()


def detect_format(
    sample: Sequence[str], strict_hashes: bool = True
) -> RecordFormat:
    """Infer the record layout from a bounded sample of non-empty lines.

    Each candidate format is credited for every sample line it can parse; ties
    are broken by ``_FORMAT_ORDER`` so the result is deterministic. Permissive
    mode must accept truncated hex keys here as well, otherwise a valid
    whitespace, CSV or plain record whose key length is not a standard digest
    length is misdetected as colon format and rejected.
    """
    if not sample:
        return RecordFormat.COLON
    key_ok = _strict_key_ok if strict_hashes else _permissive_key_ok
    scores = {
        RecordFormat.COLON: sum(1 for line in sample if _scores_colon(line, key_ok)),
        RecordFormat.WHITESPACE: sum(
            1 for line in sample if _scores_whitespace(line, key_ok)
        ),
        RecordFormat.CSV: sum(1 for line in sample if _scores_csv(line, key_ok)),
        RecordFormat.PLAIN: sum(1 for line in sample if key_ok(line.strip())),
    }
    best = max(_FORMAT_ORDER, key=lambda fmt: (scores[fmt], -_FORMAT_ORDER.index(fmt)))
    if scores[best] == 0:
        return RecordFormat.COLON
    return best


_FORMAT_ORDER = (
    RecordFormat.COLON,
    RecordFormat.WHITESPACE,
    RecordFormat.CSV,
    RecordFormat.PLAIN,
)


def _strict_key_ok(token: str) -> bool:
    return classify_hash(token) is not None


def _permissive_key_ok(token: str) -> bool:
    return is_hex(token) and len(token) >= MIN_PERMISSIVE_HEX_LEN


def _scores_colon(line: str, key_ok: Callable[[str], bool]) -> bool:
    return _scores_pair(line.split(":"), key_ok)


def _scores_whitespace(line: str, key_ok: Callable[[str], bool]) -> bool:
    return _scores_pair(line.split(), key_ok)


def _scores_csv(line: str, key_ok: Callable[[str], bool]) -> bool:
    return _scores_pair([part.strip() for part in line.split(",")], key_ok)


def _scores_pair(parts: Sequence[str], key_ok: Callable[[str], bool]) -> bool:
    """Credit a two-field line whose frequency is a number *or* a secret.

    Crediting secret-shaped frequencies keeps format detection working for a
    cracked list (``<digest><sep><password>``): without it every candidate format
    scores zero, ``colon`` is assumed, and the guard never sees the password.
    """
    if len(parts) != 2:
        return False
    key, count = parts[0].strip(), parts[1].strip()
    if not key_ok(key):
        return False
    return _is_int(count) or looks_like_plaintext_secret(count)


__all__ = [
    "DEFAULT_MAX_COUNT",
    "DEFAULT_MAX_LINE_BYTES",
    "MalformedReason",
    "ParseIssue",
    "ParseStats",
    "ParsedRecord",
    "ParserConfig",
    "RecordFormat",
    "StreamingParser",
    "detect_format",
]

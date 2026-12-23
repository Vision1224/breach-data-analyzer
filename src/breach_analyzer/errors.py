"""Exception hierarchy for the toolkit.

All exceptions carry a stable ``code`` attribute so callers (and the CLI exit
code mapping) can react without string matching.
"""

from __future__ import annotations

from typing import List, Optional


class BreachAnalyzerError(Exception):
    """Base class for every error raised by this package."""

    code = "error"


class ConfigurationError(BreachAnalyzerError):
    """Invalid or contradictory configuration supplied by the caller."""

    code = "configuration_error"


class InputError(BreachAnalyzerError):
    """An input dataset is missing, unreadable or structurally unusable."""

    code = "input_error"


class UnsafeInputError(BreachAnalyzerError):
    """Input looks like plaintext secrets rather than hashes.

    Raised by the privacy guard so that a dataset of real credentials is never
    silently ingested, aggregated or echoed into a report.
    """

    code = "unsafe_input"


class ReportValidationError(BreachAnalyzerError):
    """A report document does not satisfy the published JSON schema."""

    code = "report_invalid"

    def __init__(self, message: str, violations: Optional[List[str]] = None) -> None:
        super().__init__(message)
        self.violations = list(violations or [])

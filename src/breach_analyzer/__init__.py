"""Privacy-preserving, offline analysis toolkit for hash-frequency datasets.

The package analyses *synthetic* hash-frequency datasets only. It never
resolves hashes to plaintext, never identifies accounts and never performs
network I/O.

Public entry points
-------------------
:func:`breach_analyzer.analysis.analyze`
    Run the full pipeline over one or more dataset files.
:func:`breach_analyzer.generator.write_dataset`
    Produce a reproducible synthetic dataset.
:func:`breach_analyzer.reporting.render_json` / ``render_text``
    Serialise an analysis report.
"""

from __future__ import annotations

from .errors import (
    BreachAnalyzerError,
    ConfigurationError,
    InputError,
    ReportValidationError,
    UnsafeInputError,
)

__version__ = "1.0.0"
REPORT_SCHEMA_VERSION = "1.0"

__all__ = [
    "BreachAnalyzerError",
    "ConfigurationError",
    "InputError",
    "REPORT_SCHEMA_VERSION",
    "ReportValidationError",
    "UnsafeInputError",
    "__version__",
]

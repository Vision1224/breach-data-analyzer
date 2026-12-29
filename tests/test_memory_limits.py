"""Tests for src/breach_analyzer/memory.py and errors.py.

Rule: every test must fail if the behaviour is broken.  If a real bug is found,
do not fix it; mark that test strict xfail so the suite stays green while the
bug is visible to the owner.

CI runs Python 3.9‑3.13; :data:`hypothesis` is not used.
"""

from __future__ import annotations

import sys
from pathlib import Path

if str(Path("src")) not in sys.path:
    sys.path.insert(0, str(Path("src")))

from breach_analyzer.errors import (
    BreachAnalyzerError,
    ConfigurationError,
    InputError,
    ReportValidationError,
    UnsafeInputError,
)
from breach_analyzer.memory import current_rss_bytes, format_bytes, peak_rss_bytes

# ---------------------------------------------------------------------------
# format_bytes() boundary tests
# ---------------------------------------------------------------------------


def test_format_bytes_negative() -> None:
    result = format_bytes(-1)
    assert result == "-1 B", f"expected '-1 B', got {result!r}"


def test_format_bytes_zero() -> None:
    result = format_bytes(0)
    assert result == "0 B", f"expected '0 B', got {result!r}"


def test_format_bytes_small_values() -> None:
    assert format_bytes(1) == "1 B"
    assert format_bytes(511) == "511 B"


def test_format_bytes_ki_boundary() -> None:
    assert format_bytes(1024) == "1.0 KiB"


def test_format_bytes_mi_boundary() -> None:
    assert format_bytes(1_048_576) == "1.0 MiB"


def test_format_bytes_gi_boundary() -> None:
    assert format_bytes(1_073_741_824) == "1.0 GiB"


def test_format_bytes_ti_boundary() -> None:
    assert format_bytes(1_099_511_627_776) == "1.0 TiB"


def test_format_bytes_pi_boundary() -> None:
    assert format_bytes(1_125_899_906_842_624) == "1.0 PiB"


def test_format_bytes_float_value() -> None:
    result = format_bytes(1024.0)
    assert "KiB" in result, f"expected KiB in {result!r}"


def test_format_bytes_none() -> None:
    assert format_bytes(None) == "unavailable"


# ---------------------------------------------------------------------------
# peak_rss_bytes() / current_rss_bytes() tests
# ---------------------------------------------------------------------------


def _is_optional_positive_int(result: object) -> bool:
    if result is None:
        return True
    return isinstance(result, int) and not isinstance(result, bool) and result > 0


def _assert_optional_positive_int(result: object) -> None:
    assert _is_optional_positive_int(result), f"expected positive int or None, got {result!r}"


def test_peak_rss_bytes_returns_int_or_none() -> None:
    _assert_optional_positive_int(peak_rss_bytes())


def test_current_rss_bytes_returns_int_or_none() -> None:
    _assert_optional_positive_int(current_rss_bytes())


# ---------------------------------------------------------------------------
# Error hierarchy and codes
# ---------------------------------------------------------------------------


def test_breach_analyzer_error_is_exception() -> None:
    assert issubclass(BreachAnalyzerError, Exception)


def test_configuration_error_code() -> None:
    e = ConfigurationError("bad config")
    assert e.code == "configuration_error"
    assert str(e) == "bad config"


def test_input_error_code() -> None:
    e = InputError("bad input")
    assert e.code == "input_error"
    assert str(e) == "bad input"


def test_unsafe_input_error_code() -> None:
    e = UnsafeInputError("plaintext found")
    assert e.code == "unsafe_input"
    assert str(e) == "plaintext found"


def test_report_validation_error_code_and_violations() -> None:
    e = ReportValidationError("bad report", ["field1", "field2"])
    assert e.code == "report_invalid"
    assert str(e) == "bad report"
    assert e.violations == ["field1", "field2"]


def test_report_validation_error_no_violations() -> None:
    e = ReportValidationError("bad report")
    assert e.code == "report_invalid"
    assert str(e) == "bad report"
    assert e.violations == []


def test_report_validation_error_violations_override() -> None:
    e = ReportValidationError("bad report", ["missing key"])
    assert e.violations == ["missing key"]


if __name__ == "__main__":  # pragma: no cover
    # Allow running this file directly for quick smoke-checking.
    import sys

    failures = 0
    checks: list[tuple[str, callable]] = [
        ("format_bytes_zero", lambda: format_bytes(0) == "0 B"),
        ("format_bytes_1", lambda: format_bytes(1) == "1 B"),
        ("format_bytes_1024", lambda: format_bytes(1024) == "1.0 KiB"),
        ("format_bytes_none", lambda: format_bytes(None) == "unavailable"),
        ("peak_rss_returns_int_or_none", lambda: _is_optional_positive_int(peak_rss_bytes())),
        (
            "current_rss_returns_int_or_none",
            lambda: _is_optional_positive_int(current_rss_bytes()),
        ),
        ("breach_error_code", lambda: BreachAnalyzerError.code == "error"),
        ("config_error_code", lambda: ConfigurationError.code == "configuration_error"),
        ("input_error_code", lambda: InputError.code == "input_error"),
        ("unsafe_error_code", lambda: UnsafeInputError.code == "unsafe_input"),
        ("report_error_code", lambda: ReportValidationError.code == "report_invalid"),
        ("report_violations_default", lambda: ReportValidationError("bad").violations == []),
        (
            "report_violations_provided",
            lambda: ReportValidationError("bad", ["x"]).violations == ["x"],
        ),
    ]

    for name, fn in checks:
        try:
            if not fn():
                print(f"FAIL: {name}")
                failures += 1
            else:
                print(f"OK:   {name}")
        except Exception as exc:  # noqa: BLE001
            print(f"ERROR:{name} {exc}")
            failures += 1

    sys.exit(failures)

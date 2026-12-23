"""Tests for the memory measurement helpers."""

from __future__ import annotations

import sys

import pytest

from breach_analyzer import memory


def test_format_bytes_scales_units() -> None:
    assert memory.format_bytes(None) == "unavailable"
    assert memory.format_bytes(0) == "0 B"
    assert memory.format_bytes(1023) == "1023 B"
    assert memory.format_bytes(1024) == "1.0 KiB"
    assert memory.format_bytes(1536) == "1.5 KiB"
    assert memory.format_bytes(1024**2) == "1.0 MiB"
    assert memory.format_bytes(int(2.5 * 1024**3)) == "2.5 GiB"
    assert memory.format_bytes(1024**5) == "1.0 PiB"


def test_peak_rss_is_a_positive_byte_count() -> None:
    value = memory.peak_rss_bytes()
    if value is None:
        pytest.skip("platform does not expose ru_maxrss")
    assert value > 0
    assert value > 1024  # a running interpreter is larger than a kilobyte


def test_current_rss_is_a_positive_byte_count() -> None:
    value = memory.current_rss_bytes()
    if value is None:
        pytest.skip("platform does not expose current RSS")
    assert value > 0


def test_peak_rss_uses_platform_scale(monkeypatch) -> None:
    resource = pytest.importorskip("resource")
    monkeypatch.setattr(resource, "getrusage", lambda _who: type("U", (), {"ru_maxrss": 2048})())
    monkeypatch.setattr(sys, "platform", "linux")
    assert memory.peak_rss_bytes() == 2048 * 1024
    monkeypatch.setattr(sys, "platform", "darwin")
    assert memory.peak_rss_bytes() == 2048

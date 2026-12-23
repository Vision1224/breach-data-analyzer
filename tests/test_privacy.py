"""Tests for hash classification, masking and the offline guarantee."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from breach_analyzer.privacy import (
    HASH_ALGORITHMS,
    classify_hash,
    count_non_hex,
    is_hex,
    looks_like_plaintext,
    mask,
)


@pytest.mark.parametrize(
    ("length", "algorithm"),
    [(32, "md5"), (40, "sha1"), (56, "sha224"), (64, "sha256"), (96, "sha384"), (128, "sha512")],
)
def test_classify_hash_recognises_supported_digests(length: int, algorithm: str) -> None:
    token = "a" * length
    assert classify_hash(token) == algorithm
    assert is_hex(token)


@pytest.mark.parametrize("token", ["", "abc", "z" * 40, "a" * 39, "a" * 41, "a" * 20])
def test_classify_hash_rejects_non_digests(token: str) -> None:
    assert classify_hash(token) is None


def test_hash_algorithms_mapping_is_length_based() -> None:
    assert sorted(HASH_ALGORITHMS) == [32, 40, 56, 64, 96, 128]


@pytest.mark.parametrize(
    "token",
    ["NotARealPassword!1", "synthetic-Token-42", "example$Value99", "abc_123"],
)
def test_looks_like_plaintext_detects_non_hex(token: str) -> None:
    assert looks_like_plaintext(token) is True


@pytest.mark.parametrize("token", ["deadbeef", "a" * 40, "0123456789abcdef", ""])
def test_looks_like_plaintext_ignores_hex_and_empty(token: str) -> None:
    assert looks_like_plaintext(token) is False


def test_looks_like_plaintext_ignores_whitespace_and_short_tokens() -> None:
    assert looks_like_plaintext("two words here") is False
    assert looks_like_plaintext("ab!") is False
    assert looks_like_plaintext("x" * 200 + "!") is False


def test_mask_hides_all_but_prefix() -> None:
    token = "0123456789abcdef" * 2
    masked = mask(token, 6)
    assert masked.startswith("012345")
    assert masked.endswith("\u2026")
    assert "789abc" not in masked


def test_mask_clamps_visible_length() -> None:
    assert mask("abcdef", 0) == "\u2026"
    assert mask("abcdef", 99) == "abcdef\u2026"
    with pytest.raises(ValueError):
        mask("abcdef", -1)


def test_count_non_hex() -> None:
    assert count_non_hex("deadbeef") == 0
    assert count_non_hex("deadbeef!") == 1
    assert count_non_hex("ZZ") == 2


NETWORK_MODULES = (
    "socket",
    "urllib",
    "http",
    "ftplib",
    "requests",
    "httpx",
    "telnetlib",
    "smtplib",
)


def test_package_has_no_network_capability(project_root: Path) -> None:
    """The toolkit must be verifiably offline: no networking module imported."""
    pattern = re.compile(r"^\s*(?:import|from)\s+(" + "|".join(NETWORK_MODULES) + r")\b", re.M)
    offenders = []
    for source in (project_root / "src" / "breach_analyzer").rglob("*.py"):
        if pattern.search(source.read_text(encoding="utf-8")):
            offenders.append(source.name)
    assert offenders == [], f"network-capable imports found: {offenders}"


def test_no_digest_resolution_helpers(project_root: Path) -> None:
    """No wordlist, cracking or lookup helper may exist in the package."""
    forbidden = ("wordlist", "rockyou", "hashcat", "haveibeenpwned", "hibp")
    hits = []
    for source in (project_root / "src" / "breach_analyzer").rglob("*.py"):
        text = source.read_text(encoding="utf-8").lower()
        for word in forbidden:
            if word in text:
                hits.append(f"{source.name}:{word}")
    assert hits == [], f"forbidden capability markers: {hits}"

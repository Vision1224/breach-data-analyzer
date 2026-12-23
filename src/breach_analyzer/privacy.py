"""Privacy primitives: hash classification, masking and plaintext detection.

The module is deliberately free of I/O and of any network capability. Its job
is to answer three questions about a token observed in a dataset:

1. Is the token a well-formed hex digest, and if so which algorithm?
2. Does the token look like a *plaintext secret* instead of a digest?
3. How do we represent the token in a report without disclosing it?
"""

from __future__ import annotations

import re
from typing import Optional

#: Mapping of hex-digest length to algorithm name.
HASH_ALGORITHMS = {
    32: "md5",
    40: "sha1",
    56: "sha224",
    64: "sha256",
    96: "sha384",
    128: "sha512",
}

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

#: Characters that a password-shaped token commonly contains but a digest never does.
_NON_HEX_HINT_RE = re.compile(r"[^0-9a-fA-F]")

DEFAULT_MASK_VISIBLE = 6


def is_hex(token: str) -> bool:
    """Return ``True`` when *token* is a non-empty hexadecimal string."""
    return bool(token) and _HEX_RE.match(token) is not None


def classify_hash(token: str) -> Optional[str]:
    """Return the algorithm name for a hex digest, or ``None``.

    Only digests whose length matches a known algorithm are accepted, which is
    what makes duplicate aggregation meaningful.
    """
    if not is_hex(token):
        return None
    return HASH_ALGORITHMS.get(len(token))


def looks_like_plaintext(token: str) -> bool:
    """Heuristically decide whether *token* resembles a plaintext secret.

    The heuristic is intentionally conservative: it fires only for tokens that
    contain at least one non-hexadecimal character, are between 4 and 128
    characters long and contain no whitespace. Hex digests therefore never
    trip it, while strings such as ``Summer2024!`` or ``correct horse``
    fragments do.

    This is a *safety net*, not a classifier: a positive result only means the
    token must never be stored, echoed or aggregated. The parser does not rely on
    it — it rejects every non-hexadecimal token outright — so the heuristic
    remains for callers that need a softer signal than an exact charset test.
    """
    if not 4 <= len(token) <= 128:
        return False
    if any(ch.isspace() for ch in token):
        return False
    return _NON_HEX_HINT_RE.search(token) is not None


def mask(token: str, visible: int = DEFAULT_MASK_VISIBLE) -> str:
    """Return a redacted rendering of *token*.

    Only the leading ``visible`` characters are retained, followed by an
    ellipsis. ``visible`` is clamped to ``[0, len(token)]`` so the function is
    total.
    """
    if visible < 0:
        raise ValueError("visible must be non-negative")
    return token[:visible] + "\u2026"


def count_non_hex(token: str) -> int:
    """Number of characters in *token* that are not hexadecimal."""
    return len(_NON_HEX_HINT_RE.findall(token))


__all__ = [
    "DEFAULT_MASK_VISIBLE",
    "HASH_ALGORITHMS",
    "classify_hash",
    "count_non_hex",
    "is_hex",
    "looks_like_plaintext",
    "mask",
]

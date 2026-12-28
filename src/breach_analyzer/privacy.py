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

#: Shortest all-hexadecimal token that is treated as a password. Shorter hex
#: fragments ("abc", "dead") are plausible digest truncations or typos, not
#: passwords, and keep their existing reason codes.
MIN_SECRET_LEN = 4

#: Grammar of a token that is an attempt at writing a frequency, however broken:
#: ``12a``, ``1.5``, ``3e9``, ``1e+5``, ``0x1F``, ``0b101``, ``12_000``, ``+7``.
#: A digit-led token that does *not* match is a password (``1qaz2wsx``,
#: ``2fast4u``), which is what a cracked list puts in the frequency field.
_MALFORMED_NUMBER_RE = re.compile(
    r"""^[+-]?(?:
          0[xX][0-9a-fA-F]+
        | 0[bB][01]+
        | 0[oO][0-7]+
        | [0-9][0-9_,]*(?:\.[0-9]*)?(?:[eE][+-]?[0-9]+)?
    )[a-zA-Z]?$""",
    re.VERBOSE,
)

#: Length range of a PIN-like value: a four-digit PIN up to a ten-digit phone
#: number or date. Length alone never condemns a value; see
#: :func:`is_well_known_pin` and the count-shape guard.
PIN_MIN_DIGITS = 4
PIN_MAX_DIGITS = 10

#: Date shapes people use as passwords: MMDD or DDMM, and the eight-digit forms
#: with a year. The four-digit forms matter because ``0911`` is only a PIN when it
#: is read as written; as an integer it is the three-digit 911.
_DATE_SHAPE_RE = re.compile(
    r"""^(?:
          (?:0[1-9]|[12][0-9]|3[01])(?:0[1-9]|1[0-2])(?:19|20)[0-9]{2}
        | (?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])(?:19|20)[0-9]{2}
        | (?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])
        | (?:0[1-9]|[12][0-9]|3[01])(?:0[1-9]|1[0-2])
    )$""",
    re.VERBOSE,
)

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


def looks_like_malformed_number(token: str) -> bool:
    """Return ``True`` for a token that is an attempt at writing a frequency.

    ``12a``, ``1.5``, ``3e9``, ``0x1F`` and ``+7`` are broken numbers, not
    passwords, so they keep the ``non_integer_count`` or ``negative_count``
    reason code instead of being reported as plaintext. The grammar is
    deliberately narrow: a digit-led token that does not fit it
    (``1qaz2wsx``, ``2fast4u``) is a password.
    """
    if not token:
        return False
    return _MALFORMED_NUMBER_RE.match(token) is not None


def looks_like_plaintext_secret(token: str) -> bool:
    """Decide whether a field is a secret rather than a digest or a number.

    A cracked-password list writes ``<digest>:<password>``, putting the password
    exactly where the frequency belongs. A field is secret-shaped when it is not
    an all-digit value (an integer frequency, or an all-digit password: the
    owner's call, currently accepted as a count), not a broken number (see
    :func:`looks_like_malformed_number`) and not a short hexadecimal fragment.
    Hexadecimal tokens of four or more characters are passwords (``cafe``,
    ``deadbeef``), because a digest-shaped value never belongs in that column.

    The test is deliberately generous: a false positive only refuses input that
    could never have been a valid frequency list, while a false negative would
    let plaintext through the guard.
    """
    if not token:
        return False
    if token.isascii() and token.isdigit():
        return False
    if looks_like_malformed_number(token):
        return False
    if is_hex(token) and len(token) < MIN_SECRET_LEN:
        return False
    return True


def is_pin_shaped(value: int) -> bool:
    """Return ``True`` when *value* has four to ten decimal digits."""
    return PIN_MIN_DIGITS <= len(str(value)) <= PIN_MAX_DIGITS


def is_pin_shaped_digits(digits: str) -> bool:
    """Return ``True`` when a field *as written* is four to ten digits long.

    Padding counts here: ``0911`` is a four-digit PIN and ``0000`` is a four-digit
    PIN too, even though their integer values are 911 and 0.
    """
    return digits.isdigit() and PIN_MIN_DIGITS <= len(digits) <= PIN_MAX_DIGITS


def is_well_known_pin(value: int) -> bool:
    """Return ``True`` for a PIN or date shape that a person would choose."""
    return is_well_known_pin_digits(str(value))


def is_well_known_pin_digits(digits: str) -> bool:
    """Return ``True`` when *digits*, as written, is a chosen PIN or date shape.

    The shapes are repeated digits (``1111``, ``111111``), counting runs up or
    down including the ``1234567890`` wrap (``123456``, ``654321``), a repeated
    block (``19871987``, ``123123``) and a date (``0911``, ``20012002``). These
    are signs of a chosen password; a plain integer count has none of them, which
    is why digit length alone is not used as evidence.
    """
    if not is_pin_shaped_digits(digits):
        return False
    if len(set(digits)) == 1:
        return True
    steps = [(int(later) - int(earlier)) % 10 for earlier, later in zip(digits, digits[1:])]
    if all(step == 1 for step in steps) or all(step == 9 for step in steps):
        return True
    for size in range(2, len(digits) // 2 + 1):
        if len(digits) % size == 0 and digits == digits[:size] * (len(digits) // size):
            return True
    return _DATE_SHAPE_RE.match(digits) is not None


def mask(token: str, visible: int = DEFAULT_MASK_VISIBLE) -> str:
    """Return a redacted rendering of *token*.

    Only the leading ``visible`` characters are retained, followed by an
    ellipsis. For a digest, ``visible`` is capped at half its length so no
    setting can render the complete digest by accident. Non-digest tokens keep
    the historical clamp only, which makes the function total.
    """
    if visible < 0:
        raise ValueError("visible must be non-negative")
    if classify_hash(token) is not None:
        visible = min(visible, len(token) // 2)
    return token[:visible] + "\u2026"


def count_non_hex(token: str) -> int:
    """Number of characters in *token* that are not hexadecimal."""
    return len(_NON_HEX_HINT_RE.findall(token))


__all__ = [
    "DEFAULT_MASK_VISIBLE",
    "HASH_ALGORITHMS",
    "PIN_MAX_DIGITS",
    "PIN_MIN_DIGITS",
    "classify_hash",
    "count_non_hex",
    "is_hex",
    "is_pin_shaped",
    "is_pin_shaped_digits",
    "is_well_known_pin",
    "is_well_known_pin_digits",
    "looks_like_malformed_number",
    "looks_like_plaintext",
    "looks_like_plaintext_secret",
    "mask",
]

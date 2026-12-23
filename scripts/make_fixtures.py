#!/usr/bin/env python3
"""Regenerate every committed fixture byte-for-byte.

Run ``python scripts/make_fixtures.py`` (or ``make fixtures``). The output is a
pure function of this script, so ``git diff --exit-code`` after regeneration is
a reproducible-build check. Set ``FIXTURE_DIR`` to write elsewhere, which is how
``tests/test_fixtures.py`` verifies reproducibility without touching the tree.

All content is fabricated: digests are derived from a fixed seed and the
"plaintext" fixtures contain obvious placeholders such as ``NotARealPassword!1``.
No real credential material is used anywhere.
"""

from __future__ import annotations

import gzip
import hashlib
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(os.environ.get("FIXTURE_DIR", ROOT / "fixtures"))

SEED = 424242


def digest(index: int, algorithm: str = "sha1") -> str:
    lengths = {"md5": 32, "sha1": 40, "sha256": 64}
    raw = hashlib.sha256(f"fixture:{SEED}:{index}:{algorithm}".encode()).hexdigest()
    return raw[: lengths[algorithm]]


def _display(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def write(name: str, payload: bytes) -> None:
    path = FIXTURES / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    print(f"wrote {_display(path)} ({len(payload)} bytes)")


def small() -> None:
    lines = [f"{digest(i)}:{i + 1}" for i in range(40)]
    write("small.txt", ("\n".join(lines) + "\n").encode())


def duplicates() -> None:
    """Same digests repeated within the file and across two files."""
    shared = [digest(100 + i) for i in range(6)]
    lines = []
    for index, key in enumerate(shared):
        lines.append(f"{key}:{index + 1}")
        lines.append(f"{key}:{index + 2}")
    for index in range(4):
        lines.append(f"{digest(200 + index)}:{index + 1}")
    write("duplicates.txt", ("\n".join(lines) + "\n").encode())

    write("overlap_a.txt", ("\n".join(f"{key}:3" for key in shared[:4]) + "\n").encode())
    write(
        "overlap_b.txt",
        ("\n".join(f"{key}:5" for key in shared[2:6]) + "\n").encode(),
    )


def malformed() -> None:
    good = digest(300)
    lines = [
        f"{good}:7",                       # valid
        "",                                # empty_line
        f"{good}:",                        # missing_count
        f"{good}:abc",                     # non_integer_count
        f"{good}:-3",                      # negative_count
        f"{good}:0",                       # zero_count
        f"{good}:12:34",                   # too_many_fields
        "NotARealPassword!1:5",            # plaintext_suspected
        "0123456789abcdef0123:5",          # invalid_hash_length (20 hex chars)
        f"{good}:9999999999999999999999",  # count_too_large (above 2**63-1)
        f"{good}:8",                       # valid
        "x" * 5000,                        # line_too_long
        f"{good}:9",                       # valid
    ]
    payload = ("\n".join(lines) + "\n").encode()
    payload += b"\x00\x01\x02binary\xff\n"      # binary_content
    payload += b"\xff\xfe\xfd\n"                # invalid_encoding
    write("malformed.txt", payload)


def formats() -> None:
    write(
        "formats/whitespace.txt",
        ("\n".join(f"{digest(i)}\t{i + 1}" for i in range(10)) + "\n").encode(),
    )
    csv_lines = ["hash,count"] + [f"{digest(i)},{i + 1}" for i in range(10)]
    write("formats/hash_counts.csv", ("\n".join(csv_lines) + "\n").encode())
    write(
        "formats/plain_hashes.txt",
        ("\n".join(digest(400 + i) for i in range(10)) + "\n").encode(),
    )
    mixed = []
    for index in range(4):
        mixed.append(f"{digest(index, 'md5')}:{index + 1}")
        mixed.append(f"{digest(index, 'sha1')}:{index + 2}")
        mixed.append(f"{digest(index, 'sha256')}:{index + 3}")
    write("mixed_algorithms.txt", ("\n".join(mixed) + "\n").encode())
    write(
        "uppercase.txt",
        ("\n".join(f"{digest(i).upper()}:{i + 1}" for i in range(8)) + "\n").encode(),
    )


def plaintext_guard() -> None:
    """Mostly non-hex tokens: the privacy guard must refuse this file."""
    tokens = [
        "NotARealPassword!1",
        "synthetic-Token-42",
        "example$Value99",
        "placeHolder-Secret",
        "demo-Passphrase-1",
        digest(500),
    ]
    write("plaintext_guard.txt", ("\n".join(f"{token}:2" for token in tokens) + "\n").encode())


def compressed() -> None:
    payload = (FIXTURES / "small.txt").read_bytes()
    path = FIXTURES / "small.txt.gz"
    with open(path, "wb") as raw:
        with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as handle:
            handle.write(payload)
    print(f"wrote {_display(path)} ({os.path.getsize(path)} bytes)")


def main() -> int:
    FIXTURES.mkdir(parents=True, exist_ok=True)
    small()
    duplicates()
    malformed()
    formats()
    plaintext_guard()
    compressed()
    return 0


if __name__ == "__main__":
    sys.exit(main())

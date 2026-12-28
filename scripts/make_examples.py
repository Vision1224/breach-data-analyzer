#!/usr/bin/env python3
"""Regenerate the reference reports committed under ``docs/examples/``.

All example reports are produced with ``--deterministic`` so they contain no
timestamps, durations or memory measurements and are therefore byte-stable.
``git diff --exit-code docs/examples`` after running this script is a
reproducibility check.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURES = ROOT / "fixtures"
EXAMPLES = ROOT / "docs" / "examples"


def rel(path: Path) -> str:
    """Repository-relative path so example artifacts are machine independent."""
    return os.path.relpath(path, ROOT)


def run(*args: str) -> None:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC) + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-m", "breach_analyzer", *args],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if result.returncode != 0:
        print(result.stdout)
        print(result.stderr, file=sys.stderr)
        raise SystemExit(f"command failed ({result.returncode}): {args}")


def main() -> int:
    EXAMPLES.mkdir(parents=True, exist_ok=True)
    run(
        "analyze",
        rel(FIXTURES / "small.txt"),
        "--deterministic",
        "--report-format",
        "json",
        "--output",
        rel(EXAMPLES / "report-small.json"),
        "--quiet",
    )
    run(
        "analyze",
        rel(FIXTURES / "duplicates.txt"),
        rel(FIXTURES / "overlap_a.txt"),
        rel(FIXTURES / "overlap_b.txt"),
        "--deterministic",
        "--report-format",
        "text",
        "--output",
        rel(EXAMPLES / "report-duplicates.txt"),
        "--quiet",
    )
    run(
        "analyze",
        rel(FIXTURES / "malformed.txt"),
        "--deterministic",
        "--max-malformed-ratio",
        "0.99",
        "--report-format",
        "markdown",
        "--output",
        rel(EXAMPLES / "report-malformed.md"),
        "--quiet",
    )
    for path in sorted(EXAMPLES.iterdir()):
        print(f"wrote {path.relative_to(ROOT)} ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

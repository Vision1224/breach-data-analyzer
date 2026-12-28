"""Shared pytest fixtures.

The tests run against the in-repository ``src`` layout so that a clean checkout
works without installation; the installed console script is exercised
separately in ``test_cli.py``.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import List

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURES = ROOT / "fixtures"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


@pytest.fixture(scope="session")
def project_root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture()
def run_cli():
    """Invoke ``python -m breach_analyzer`` in a subprocess."""

    def _run(*args: str, stdin: str = "") -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(SRC) + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.run(
            [sys.executable, "-m", "breach_analyzer", *args],
            cwd=str(ROOT),
            env=env,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=180,
        )

    return _run


@pytest.fixture()
def synthetic_dataset(tmp_path: Path):
    """Write a small synthetic dataset and return its path."""
    from breach_analyzer.generator import DatasetSpec, write_dataset

    def _make(name: str = "dataset.txt", **overrides) -> Path:
        spec = DatasetSpec(**overrides)
        path = tmp_path / name
        write_dataset(str(path), spec)
        return path

    return _make


def read_lines(path: Path) -> List[str]:
    return path.read_text(encoding="utf-8", errors="replace").splitlines()

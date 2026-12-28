"""End-to-end checks that fake secrets stay out of CLI output channels."""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from breach_analyzer import cli, privacy

ROOT = Path(__file__).resolve().parents[1]
CASES = json.loads((Path(__file__).parent / "redaction_kit" / "cases.json").read_text())
FORMATS = ("text", "json", "markdown")


def _leaks(payload: str, secrets: list[str]) -> bool:
    return any(secret in payload for secret in secrets)


def _channels(case: dict[str, object], source: str, tmp_path: Path, report_format: str):
    input_path = tmp_path / ("input.txt.gz" if case.get("gzip") else "input.txt")
    if case.get("gzip"):
        with gzip.open(input_path, "wt", encoding="utf-8") as handle:
            handle.write(source)
    else:
        input_path.write_text(source, encoding="utf-8")
    out_file = tmp_path / "selected-report.out"
    report_dir = tmp_path / "all-reports"
    command = [
        sys.executable,
        "-m",
        "breach_analyzer",
        "analyze",
        str(input_path),
        "--report-format",
        report_format,
        "--output",
        str(out_file),
        "--report-dir",
        str(report_dir),
        *case.get("args", []),
    ]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(command, capture_output=True, text=True, timeout=15, env=env)
    files = [out_file, *(report_dir / name for name in ("report.txt", "report.json", "report.md"))]
    return result, files


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
@pytest.mark.parametrize("report_format", FORMATS)
def test_fake_secrets_are_checked_in_every_cli_channel(case, report_format):
    secret = case["secret"]
    if case.get("digest_algorithm"):
        digest = hashlib.new(case["digest_algorithm"], case["digest_seed"].encode()).hexdigest()
        assert digest in case["text"]
    with tempfile.TemporaryDirectory(dir=ROOT) as directory:
        result, files = _channels(case, case["text"], Path(directory), report_format)
        combined = result.stdout + result.stderr
        for path in files:
            if path.is_file():
                combined += path.read_text(encoding="utf-8")

        expected_code = {"refusal": 3, "threshold": 2}.get(case["outcome"], 0)
        assert result.returncode == expected_code, result.stderr
        assert result.stdout == "", "--output should leave stdout empty"
        assert "scope: synthetic hash-frequency datasets only" in result.stderr
        assert not _leaks(combined, [secret])
        if case["outcome"] == "refusal":
            assert "refused:" in result.stderr
            assert not any(path.exists() for path in files)
        else:
            assert len(files) == 4 and all(path.is_file() and path.stat().st_size for path in files)
            if case["outcome"] == "threshold":
                assert "malformed ratio" in result.stderr
            assert "records" in files[1].read_text(encoding="utf-8").lower()
            if len(secret) in (32, 40, 64):
                report = json.loads(files[2].read_text(encoding="utf-8"))
                prefixes = [item["hash_prefix"] for item in report["frequency"]["top_hashes"]]
                visible = case.get("expected_visible", 6)
                assert secret[:visible] + "\u2026" in prefixes


def test_identity_mask_negative_control_finds_full_digest(monkeypatch):
    digest = hashlib.sha1(b"kit-fake-negative-control").hexdigest()
    called = []

    def identity(token, visible=6):
        called.append(token)
        return token

    monkeypatch.setattr(privacy, "mask", identity)
    output = io.StringIO()
    with tempfile.TemporaryDirectory(dir=ROOT) as directory:
        source = Path(directory) / "input.txt"
        source.write_text(f"{digest}:7\n", encoding="utf-8")
        with contextlib.redirect_stdout(output):
            code = cli.main(["analyze", str(source), "--quiet", "--report-format", "json"])
    assert code == 0
    assert called
    assert _leaks(output.getvalue(), [digest])


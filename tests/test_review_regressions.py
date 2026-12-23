"""Regression tests for the independent review findings on OH-05.

Finding A — non-hex tokens could become aggregation keys (OH04-class defect).
``--no-strict-hashes`` combined with ``--allow-plaintext-aggregation`` let
plaintext-shaped values be stored as dictionary keys, so they reached spill
files on disk and were rendered (masked, but still partially disclosed) into
reports. The plaintext heuristic was also porous: tokens shorter than four
characters and tokens containing whitespace bypassed it entirely, so they were
accepted as keys even without the opt-in flag. Both paths contradicted the
documented guarantee that non-hex tokens are never stored.

Finding B — CI did not meet EES #3 (immutable, bounded, least privilege).
The workflow referenced mutable action tags, declared no job timeouts and
exposed an extra manual dispatch trigger.

Every test below fails against the frozen revision 29006cd and passes after the
correction; the CI tests read the workflow file as text so they need no YAML
dependency.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from breach_analyzer import cli
from breach_analyzer.analysis import AnalysisOptions, analyze
from breach_analyzer.parsing import MalformedReason, ParserConfig, StreamingParser

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"

SHA256_A = "a" * 64
SHA256_B = "b" * 64


def _parse(payload: bytes, **config) -> tuple[StreamingParser, list]:
    parser = StreamingParser(ParserConfig(**config))
    return parser, list(parser.parse_bytes(payload))


def _reasons(parser: StreamingParser) -> dict[str, int]:
    return dict(parser.stats.malformed)


# --------------------------------------------------------------------------- #
# Finding A: plaintext must never become a stored key
# --------------------------------------------------------------------------- #


def test_short_non_hex_token_is_rejected_in_permissive_mode() -> None:
    """A three-character token bypassed the plaintext heuristic and was stored."""
    parser, records = _parse(b"bob:5\n", strict_hashes=False)
    assert records == []
    assert parser.stats.plaintext_candidates == 1
    assert _reasons(parser) == {MalformedReason.PLAINTEXT_SUSPECTED.value: 1}


def test_whitespace_token_is_rejected_in_permissive_mode() -> None:
    """The heuristic skipped whitespace-containing tokens, so they were stored."""
    parser, records = _parse(b"correct horse:3\n", strict_hashes=False)
    assert records == []
    assert parser.stats.plaintext_candidates == 1


@pytest.mark.parametrize("token", ["bob", "ab", "correct horse", "Summer2024!", "p@ss"])
def test_no_non_hex_token_is_ever_accepted(token: str) -> None:
    non_hex = re.search(r"[^0-9a-fA-F]", token) is not None
    for strict in (True, False):
        parser, records = _parse(f"{token}:2\n".encode(), strict_hashes=strict)
        assert records == [], f"{token!r} was stored with strict_hashes={strict}"
        expected = (
            MalformedReason.PLAINTEXT_SUSPECTED.value
            if non_hex
            else MalformedReason.INVALID_HASH_LENGTH.value
        )
        assert list(_reasons(parser)) == [expected]


def test_permissive_mode_still_accepts_hex_keys_of_any_length() -> None:
    """The legitimate use of permissive mode is preserved."""
    parser, records = _parse(b"ABCDEF12:4\n" + b"a" * 64 + b":1\n", strict_hashes=False)
    assert [record.key for record in records] == ["abcdef12", SHA256_A]
    assert parser.stats.plaintext_candidates == 0
    assert parser.stats.uppercase_normalised == 1


def test_cli_no_longer_exposes_plaintext_aggregation(tmp_path: Path, capsys) -> None:
    dataset = tmp_path / "d.txt"
    dataset.write_text(f"{SHA256_A}:1\n")
    with pytest.raises(SystemExit) as excinfo:
        cli.main(
            [
                "analyze",
                str(dataset),
                "--no-strict-hashes",
                "--allow-plaintext-aggregation",
            ]
        )
    assert excinfo.value.code == cli.EXIT_ERROR
    assert "unrecognized arguments" in capsys.readouterr().err


def test_report_never_claims_plaintext_was_aggregated(tmp_path: Path) -> None:
    dataset = tmp_path / "d.txt"
    dataset.write_text(f"{SHA256_A}:1\nbob:2\n")
    report = analyze(
        AnalysisOptions(
            paths=[str(dataset)],
            strict_hashes=False,
            max_malformed_ratio=1.0,
            max_plaintext_ratio=1.0,
            deterministic=True,
        )
    )
    assert report["privacy"]["plaintext_tokens_aggregated"] is False
    assert report["privacy"]["mode"] == "permissive-hex"
    assert report["privacy"]["plaintext_candidates_rejected"] == 1


def test_plaintext_never_reaches_spill_files_or_rendered_reports(tmp_path: Path) -> None:
    """End-to-end: force spilling with plaintext present, then grep every artifact."""
    secrets = ["bob", "correct horse", "Summer2024!"]
    lines = [f"{SHA256_A}:1", f"{SHA256_B}:2", *[f"{token}:3" for token in secrets]]
    dataset = tmp_path / "mixed.txt"
    dataset.write_text("\n".join(lines) + "\n")

    spill_dir = tmp_path / "spill"
    report_dir = tmp_path / "reports"
    code = cli.main(
        [
            "analyze",
            str(dataset),
            "--no-strict-hashes",
            "--max-memory-keys",
            "1",
            "--temp-dir",
            str(spill_dir),
            "--report-dir",
            str(report_dir),
            "--max-malformed-ratio",
            "1.0",
            "--max-plaintext-ratio",
            "1.0",
            "--quiet",
        ]
    )
    assert code == cli.EXIT_OK

    spill_files = list(spill_dir.iterdir()) if spill_dir.exists() else []
    artifacts = [p for p in report_dir.iterdir()] + spill_files
    assert artifacts, "expected reports and spill files to exist"

    for path in artifacts:
        text = path.read_text(encoding="utf-8", errors="replace")
        for secret in secrets:
            assert secret not in text, f"{secret!r} leaked into {path.name}"

    for path in spill_files:
        for line in path.read_text().splitlines():
            key = line.split("\t")[0]
            assert re.fullmatch(r"[0-9a-f]+", key), f"non-hex key {key!r} in {path.name}"

    report = json.loads((report_dir / "report.json").read_text())
    assert report["aggregation"]["unique_hashes"] == 2


# --------------------------------------------------------------------------- #
# Finding B: CI must pin actions, bound runtime and stay least-privilege
# --------------------------------------------------------------------------- #


def _workflow_text() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def test_ci_pins_every_action_to_an_immutable_sha() -> None:
    uses = re.findall(r"uses:\s*(\S+)", _workflow_text())
    assert uses, "workflow declares no actions"
    for ref in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), (
            f"{ref} is not pinned to a 40-character commit SHA"
        )


def test_ci_is_read_only_and_bounded() -> None:
    text = _workflow_text()
    assert re.search(r"^permissions:\s*\n\s+contents:\s*read\s*$", text, re.MULTILINE), (
        "workflow must declare top-level permissions: contents: read"
    )
    assert ": write" not in text, "workflow must not request write permissions"
    assert "pull_request_target" not in text
    assert "persist-credentials: false" in text, "checkout must not persist credentials"

    jobs_block = text.split("\njobs:", 1)[1]
    jobs = len(re.findall(r"^  [a-z][\w-]*:\s*$", jobs_block, re.MULTILINE))
    timeouts = len(re.findall(r"^\s+timeout-minutes:\s*\d+\s*$", text, re.MULTILINE))
    assert jobs >= 3
    assert timeouts >= jobs, f"{timeouts} timeouts for {jobs} jobs"

    assert re.search(r"^concurrency:\s*\n\s+group:", text, re.MULTILINE)
    assert "cancel-in-progress: true" in text


def test_ci_pins_the_runner_image() -> None:
    """``ubuntu-latest`` moved to 26.04, where the 3.9 toolchain is unavailable."""
    text = _workflow_text()
    assert "ubuntu-latest" not in text
    jobs_block = text.split("\njobs:", 1)[1]
    images = re.findall(r"^\s+runs-on:\s*(\S+)\s*$", jobs_block, re.MULTILINE)
    jobs = len(re.findall(r"^  [a-z][\w-]*:\s*$", jobs_block, re.MULTILINE))
    assert len(images) == jobs == 3
    assert set(images) == {"ubuntu-24.04"}


def test_ci_triggers_only_on_pull_request_and_main() -> None:
    text = _workflow_text()
    triggers = re.findall(r"^  (\w+):\s*$", text.split("permissions:")[0], re.MULTILINE)
    assert set(triggers) == {"push", "pull_request"}, f"unexpected triggers: {triggers}"
    assert 'branches: ["main"]' in text
    assert "workflow_dispatch" not in text

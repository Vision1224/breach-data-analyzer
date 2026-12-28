#!/usr/bin/env python3
"""Reproducible end-to-end demonstration.

The script performs, in order:

1. generate two synthetic datasets (colon and CSV) from fixed seeds,
2. analyse both files with a small resident buffer so aggregation must spill,
3. analyse the same files with a large buffer that never spills,
4. compare the two reports and print the bounded-memory evidence,
5. validate every emitted report against the published schema.

Artifacts land in ``demo/output/`` (git-ignored). Nothing here touches the
network or real credential material.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "demo" / "output"
SRC = ROOT / "src"
SEED = 20260101

DATASET_SPECS = (
    # name, format, unique, observations, duplicate rate, malformed rate, plaintext rate
    ("dataset-colon.txt", "colon", 25_000, 500_000, 0.08, 0.02, 0.005),
    ("dataset-csv.csv", "csv", 25_000, 500_000, 0.08, 0.02, 0.005),
)


def run(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "breach_analyzer", *args],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=900,
    )


def banner(text: str) -> None:
    print()
    print("=" * 78)
    print(f" {text}")
    print("=" * 78)


def main() -> int:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    banner("STEP 1 · generate synthetic datasets (fixed seeds)")

    datasets: List[Path] = []
    for name, fmt, unique, observations, duplicates, malformed, plaintext in DATASET_SPECS:
        target = OUTPUT / name
        arguments = [
            "generate",
            "--out",
            str(target),
            "--seed",
            str(SEED),
            "--unique",
            str(unique),
            "--observations",
            str(observations),
            "--duplicate-rate",
            str(duplicates),
            "--malformed-rate",
            str(malformed),
            "--plaintext-rate",
            str(plaintext),
            "--distribution",
            "lognormal",
            "--input-format",
            fmt,
            "--quiet",
        ]
        if fmt == "csv":
            arguments.append("--csv-header")
        result = run(*arguments)
        if result.returncode != 0:
            print(result.stderr, file=sys.stderr)
            return result.returncode
        summary = json.loads(result.stdout)
        datasets.append(target)
        print(
            f"  {target.name:<22} {summary['lines']:>8,} lines  "
            f"{summary['records']:>8,} records  {summary['unique']:>7,} digests  "
            f"sha256 {summary['sha256'][:16]}…"
        )

    banner("STEP 2 · analyse with a 500-key buffer (aggregation must spill)")
    small = OUTPUT / "report-bounded"
    result = run(
        "analyze",
        *[str(path) for path in datasets],
        "--max-memory-keys",
        "500",
        "--csv-header",
        "--top-k",
        "10",
        "--report-dir",
        str(small),
        "--report-format",
        "text",
        "--quiet",
    )
    print(result.stdout)
    if result.returncode not in (0, 2):
        print(result.stderr, file=sys.stderr)
        return result.returncode

    banner("STEP 3 · analyse with a 100 000-key buffer (no spills)")
    large = OUTPUT / "report-memory"
    result = run(
        "analyze",
        *[str(path) for path in datasets],
        "--max-memory-keys",
        "100000",
        "--csv-header",
        "--top-k",
        "10",
        "--report-dir",
        str(large),
        "--report-format",
        "json",
        "--output",
        str(OUTPUT / "report-memory.json"),
        "--quiet",
    )
    if result.returncode not in (0, 2):
        print(result.stderr, file=sys.stderr)
        return result.returncode

    bounded = json.loads((small / "report.json").read_text())
    unbounded = json.loads((large / "report.json").read_text())

    banner("STEP 4 · bounded-memory evidence")
    header = (
        f"  {'configuration':<26}{'peak buffer':>13}{'spills':>9}"
        f"{'merge rounds':>14}{'peak RSS':>12}"
    )
    print(header)
    print("  " + "-" * (len(header) - 2))
    configurations = (
        ("--max-memory-keys 500", bounded),
        ("--max-memory-keys 100000", unbounded),
    )
    for label, report in configurations:
        aggregation = report["aggregation"]
        rss = report["run"]["peak_rss_bytes"]
        print(
            f"  {label:<26}{aggregation['peak_buffer_entries']:>13,}"
            f"{aggregation['spills']:>9,}{aggregation['merge_rounds']:>14,}"
            f"{rss / (1024 * 1024):>10.1f} MiB"
        )

    same_frequency = bounded["frequency"] == unbounded["frequency"]
    same_totals = (
        bounded["aggregation"]["unique_hashes"] == unbounded["aggregation"]["unique_hashes"]
        and bounded["aggregation"]["total_observations"]
        == unbounded["aggregation"]["total_observations"]
    )
    print()
    cap_respected = bounded["aggregation"]["peak_buffer_entries"] <= 500
    spilled = bounded["aggregation"]["spills"] > 0
    print(f"  buffer cap respected ................ {'yes' if cap_respected else 'NO'}")
    print(f"  spill files created ................. {'yes' if spilled else 'NO'}")
    print(f"  identical totals after merge ........ {'yes' if same_totals else 'NO'}")
    print(f"  identical frequency statistics ...... {'yes' if same_frequency else 'NO'}")

    banner("STEP 5 · schema validation of every artifact")
    failures = 0
    for directory in (small, large):
        for path in sorted(directory.glob("report.*")):
            if path.suffix != ".json":
                continue
            check = run("validate-report", str(path))
            status = "OK" if check.returncode == 0 else "FAIL"
            failures += 0 if check.returncode == 0 else 1
            print(f"  [{status}] {path.relative_to(ROOT)}")
    for path in (OUTPUT / "report-memory.json",):
        check = run("validate-report", str(path))
        failures += 0 if check.returncode == 0 else 1
        print(f"  [{'OK' if check.returncode == 0 else 'FAIL'}] {path.relative_to(ROOT)}")

    ok = same_totals and same_frequency and failures == 0 and spilled
    banner("DEMO RESULT")
    print(f"  {'PASS' if ok else 'FAIL'} — artifacts in {OUTPUT.relative_to(ROOT)}/")
    print("  privacy: synthetic data only, no network access, digests masked in reports")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

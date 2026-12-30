"""Command-line interface for the offline hash-frequency analyser.

Subcommands
-----------
``analyze``          run the pipeline over one or more dataset files
``generate``         write a reproducible synthetic dataset
``validate-report``  check a JSON report against the published schema
``version``          print version and environment information

Exit codes
----------
``0`` success, ``1`` configuration or input error, ``2`` malformed-record
threshold exceeded, ``3`` input refused by the privacy guard, ``4`` report
validation failure.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import NoReturn, Optional, Sequence

from . import REPORT_SCHEMA_VERSION, __version__
from .analysis import (
    DEFAULT_MAX_MALFORMED_RATIO,
    DEFAULT_MAX_PLAINTEXT_RATIO,
    AnalysisOptions,
    analyze,
)
from .errors import BreachAnalyzerError, ReportValidationError, UnsafeInputError
from .generator import ALGORITHM_LENGTHS, DISTRIBUTIONS, DatasetSpec, write_dataset
from .parsing import DEFAULT_MAX_COUNT, DEFAULT_MAX_LINE_BYTES, RecordFormat
from .privacy import DEFAULT_MASK_VISIBLE
from .reporting import control_safe, render
from .schema import load_schema, validate_report

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_THRESHOLD = 2
EXIT_UNSAFE = 3
EXIT_INVALID_REPORT = 4

SCOPE_BANNER = (
    "scope: synthetic hash-frequency datasets only; fully offline; "
    "no digest resolution, no account identification, no breach-database lookups"
)

class _Parser(argparse.ArgumentParser):
    """ArgumentParser that maps usage errors onto the toolkit's exit codes."""

    def error(self, message: str) -> "NoReturn":  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: error: {control_safe(message)}\n")


REPORT_FILENAMES = {
    "json": "report.json",
    "text": "report.txt",
    "markdown": "report.md",
}


def build_parser() -> argparse.ArgumentParser:
    """Construct the argument parser."""
    parser = _Parser(
        prog="breach-analyzer",
        description=(
            "Privacy-preserving offline analysis of synthetic hash-frequency "
            "datasets: streaming parsing, duplicate aggregation, frequency "
            "statistics and bounded memory."
        ),
        epilog=SCOPE_BANNER,
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    analyze_cmd = sub.add_parser(
        "analyze",
        help="analyse one or more dataset files",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    analyze_cmd.add_argument("paths", nargs="+", help="dataset files (optionally *.gz)")
    analyze_cmd.add_argument(
        "--input-format",
        choices=RecordFormat.choices(),
        default=RecordFormat.AUTO.value,
        help="record layout; 'auto' detects per file",
    )
    analyze_cmd.add_argument(
        "--report-format",
        choices=("json", "text", "markdown"),
        default="text",
        help="renderer used for stdout or --output",
    )
    analyze_cmd.add_argument(
        "--output",
        default=None,
        help="write the rendered report to this file instead of stdout",
    )
    analyze_cmd.add_argument(
        "--report-dir",
        default=None,
        help="write report.json, report.txt and report.md into this directory",
    )
    analyze_cmd.add_argument(
        "--max-memory-keys",
        type=int,
        default=50_000,
        help="resident aggregation buffer cap before spilling to disk",
    )
    analyze_cmd.add_argument(
        "--merge-fan-in", type=int, default=32, help="runs merged per pass"
    )
    analyze_cmd.add_argument(
        "--top-k", type=int, default=10, help="most frequent digests to report"
    )
    analyze_cmd.add_argument(
        "--max-line-bytes", type=int, default=DEFAULT_MAX_LINE_BYTES, help="hard line-length bound"
    )
    analyze_cmd.add_argument(
        "--max-count", type=int, default=DEFAULT_MAX_COUNT, help="largest accepted frequency"
    )
    analyze_cmd.add_argument(
        "--max-distinct-counts",
        type=int,
        default=100_000,
        help="cap on the exact count-frequency table",
    )
    analyze_cmd.add_argument(
        "--histogram-bins", type=int, default=64, help="log histogram bucket cap"
    )
    analyze_cmd.add_argument(
        "--strict-hashes",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="reject tokens that are not well-formed hex digests",
    )
    analyze_cmd.add_argument(
        "--csv-header", action="store_true", help="skip a header row in CSV inputs"
    )
    analyze_cmd.add_argument(
        "--include-full-hashes",
        action="store_true",
        help="include unmasked digests in the report (off by default)",
    )
    analyze_cmd.add_argument(
        "--mask-visible",
        type=int,
        default=DEFAULT_MASK_VISIBLE,
        help="characters of each digest kept visible in reports",
    )
    analyze_cmd.add_argument(
        "--max-malformed-ratio",
        type=float,
        default=DEFAULT_MAX_MALFORMED_RATIO,
        help="malformed share above which the run reports FAIL",
    )
    analyze_cmd.add_argument(
        "--max-plaintext-ratio",
        type=float,
        default=DEFAULT_MAX_PLAINTEXT_RATIO,
        help="plaintext share above which the input is refused",
    )
    analyze_cmd.add_argument(
        "--no-fail-on-unsafe",
        dest="fail_on_unsafe",
        action="store_false",
        help="downgrade the privacy refusal to a warning",
    )
    analyze_cmd.add_argument(
        "--deterministic",
        action="store_true",
        help="suppress timestamps, durations and RSS for byte-stable output",
    )
    analyze_cmd.add_argument("--temp-dir", default=None, help="directory for spill runs")
    analyze_cmd.add_argument(
        "--issues-limit", type=int, default=50, help="malformed records retained per input"
    )
    analyze_cmd.add_argument(
        "--quiet", action="store_true", help="suppress the stderr scope banner"
    )

    generate_cmd = sub.add_parser(
        "generate",
        help="write a reproducible synthetic dataset",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    generate_cmd.add_argument("--out", required=True, help="destination file")
    generate_cmd.add_argument("--seed", type=int, default=20260101)
    generate_cmd.add_argument("--unique", type=int, default=500, help="distinct digests")
    generate_cmd.add_argument(
        "--observations", type=int, default=20_000, help="total frequency mass"
    )
    generate_cmd.add_argument("--algorithm", choices=sorted(ALGORITHM_LENGTHS), default="sha1")
    generate_cmd.add_argument("--distribution", choices=DISTRIBUTIONS, default="zipf")
    generate_cmd.add_argument("--duplicate-rate", type=float, default=0.05)
    generate_cmd.add_argument("--malformed-rate", type=float, default=0.02)
    generate_cmd.add_argument("--plaintext-rate", type=float, default=0.01)
    generate_cmd.add_argument("--uppercase-rate", type=float, default=0.0)
    generate_cmd.add_argument(
        "--input-format", choices=RecordFormat.choices()[1:], default=RecordFormat.COLON.value
    )
    generate_cmd.add_argument("--csv-header", action="store_true")
    generate_cmd.add_argument("--quiet", action="store_true")

    validate_cmd = sub.add_parser(
        "validate-report",
        help="validate a JSON report against the published schema",
    )
    validate_cmd.add_argument("path", help="report JSON file, or '-' for stdin")

    sub.add_parser("version", help="print version information")
    return parser


# ------------------------------------------------------------------- commands
def _analyze(args: argparse.Namespace) -> int:
    options = AnalysisOptions(
        paths=list(args.paths),
        record_format=RecordFormat(args.input_format),
        max_line_bytes=args.max_line_bytes,
        max_count=args.max_count,
        strict_hashes=args.strict_hashes,
        csv_has_header=args.csv_header,
        max_unique_in_memory=args.max_memory_keys,
        merge_fan_in=args.merge_fan_in,
        top_k=args.top_k,
        max_distinct_counts=args.max_distinct_counts,
        histogram_bins=args.histogram_bins,
        include_full_hashes=args.include_full_hashes,
        mask_visible=args.mask_visible,
        max_malformed_ratio=args.max_malformed_ratio,
        max_plaintext_ratio=args.max_plaintext_ratio,
        fail_on_unsafe=args.fail_on_unsafe,
        deterministic=args.deterministic,
        issues_limit=args.issues_limit,
        temp_dir=args.temp_dir,
    )
    report = analyze(options)

    if args.report_dir:
        os.makedirs(args.report_dir, exist_ok=True)
        for fmt, filename in REPORT_FILENAMES.items():
            target = os.path.join(args.report_dir, filename)
            with open(target, "w", encoding="utf-8") as handle:
                handle.write(render(report, fmt))

    rendered = render(report, args.report_format)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(rendered)
        if not args.quiet:
            print(
                f"wrote {args.report_format} report to {control_safe(args.output)}",
                file=sys.stderr,
            )
    else:
        sys.stdout.write(rendered)

    status = report["status"]
    if status["threshold_exceeded"]:
        print(
            f"malformed ratio {status['malformed_ratio']:.2%} exceeds "
            f"threshold {status['malformed_threshold']:.2%}",
            file=sys.stderr,
        )
        return EXIT_THRESHOLD
    return EXIT_OK


def _generate(args: argparse.Namespace) -> int:
    spec = DatasetSpec(
        seed=args.seed,
        unique=args.unique,
        observations=args.observations,
        algorithm=args.algorithm,
        distribution=args.distribution,
        duplicate_rate=args.duplicate_rate,
        malformed_rate=args.malformed_rate,
        plaintext_rate=args.plaintext_rate,
        uppercase_rate=args.uppercase_rate,
        record_format=RecordFormat(args.input_format),
        include_header=args.csv_header,
    )
    directory = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(directory, exist_ok=True)
    summary = write_dataset(args.out, spec)
    print(json.dumps(summary.as_dict(), indent=2, sort_keys=True))
    if not args.quiet:
        print(
            f"wrote {summary.lines:,} synthetic lines to {control_safe(args.out)}",
            file=sys.stderr,
        )
    return EXIT_OK


def _validate_report(args: argparse.Namespace) -> int:
    label = "<stdin>" if args.path == "-" else control_safe(args.path)
    try:
        if args.path == "-":
            payload = json.load(sys.stdin)
        else:
            with open(args.path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        print(
            f"invalid report: {label} is not valid JSON ({control_safe(str(exc))})",
            file=sys.stderr,
        )
        return EXIT_INVALID_REPORT
    except RecursionError:
        print(f"invalid report: {label} is nested too deeply to read", file=sys.stderr)
        return EXIT_INVALID_REPORT
    validate_report(payload)
    schema = load_schema()
    print(f"OK {label} conforms to {schema['$id']} (schema {payload['schema_version']})")
    return EXIT_OK


def _version() -> int:
    print(f"breach-analyzer {__version__}")
    print(f"report schema {REPORT_SCHEMA_VERSION}")
    print(f"python {sys.version.split()[0]} ({sys.implementation.name})")
    print(f"platform {sys.platform}")
    print(SCOPE_BANNER)
    return EXIT_OK


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Entry point; returns the process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command in {"analyze", "generate"} and not getattr(args, "quiet", False):
        print(SCOPE_BANNER, file=sys.stderr)

    try:
        if args.command == "analyze":
            return _analyze(args)
        if args.command == "generate":
            return _generate(args)
        if args.command == "validate-report":
            return _validate_report(args)
        if args.command == "version":
            return _version()
    except UnsafeInputError as exc:
        print(f"refused: {control_safe(str(exc))}", file=sys.stderr)
        return EXIT_UNSAFE
    except ReportValidationError as exc:
        print(f"invalid report: {control_safe(str(exc))}", file=sys.stderr)
        for violation in exc.violations:
            print(f"  - {control_safe(violation)}", file=sys.stderr)
        return EXIT_INVALID_REPORT
    except BreachAnalyzerError as exc:
        print(f"error: {control_safe(str(exc))}", file=sys.stderr)
        return EXIT_ERROR
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {control_safe(str(exc))}", file=sys.stderr)
        return EXIT_ERROR
    parser.print_help(sys.stderr)  # pragma: no cover - argparse guarantees a command
    return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

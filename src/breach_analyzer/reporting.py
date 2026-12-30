"""Report assembly and rendering (JSON, plain text, Markdown).

The report shape is versioned by ``schema_version`` and described by
``breach_analyzer/schemas/report.schema.json``. Renderers are pure functions of
the report dictionary so that JSON, text and Markdown output can never drift
apart.
"""

from __future__ import annotations

import json
import platform
import re
from typing import Any, Dict, List, Optional, Sequence

from .memory import format_bytes

TOOL_NAME = "breach-data-analyzer"
RULE_WIDTH = 78
LABEL_WIDTH = 28

#: Characters that would be interpreted as HTML by a Markdown renderer.
_MD_ENTITIES = (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"))

#: Characters that let a JSON document break out of an HTML ``<script>`` block.
_JSON_ESCAPES = (
    ("<", "\\u003c"),
    (">", "\\u003e"),
    ("&", "\\u0026"),
    ("\u2028", "\\u2028"),
    ("\u2029", "\\u2029"),
)


def assemble_report(
    *,
    schema_version: str,
    tool_version: str,
    deterministic: bool,
    generated_at: Optional[str],
    duration_seconds: Optional[float],
    peak_rss: Optional[int],
    parameters: Dict[str, object],
    inputs: Sequence[Dict[str, object]],
    parsing: Dict[str, object],
    formats_detected: Sequence[str],
    aggregation: Dict[str, object],
    frequency: Dict[str, object],
    top_hashes: Sequence[Dict[str, object]],
    privacy: Dict[str, object],
    status: Dict[str, object],
    warnings: Sequence[str],
) -> Dict[str, Any]:
    """Build the report dictionary in canonical order."""
    parsing_block = dict(parsing)
    parsing_block["formats_detected"] = list(formats_detected)
    frequency_block = dict(frequency)
    frequency_block["top_hashes"] = list(top_hashes)
    return {
        "schema_version": schema_version,
        "tool": {
            "name": TOOL_NAME,
            "version": tool_version,
            "runtime": None
            if deterministic
            else {
                "python": platform.python_version(),
                "implementation": platform.python_implementation(),
                "platform": platform.system(),
            },
        },
        "run": {
            "generated_at": generated_at,
            "deterministic": deterministic,
            "duration_seconds": duration_seconds,
            "peak_rss_bytes": peak_rss,
            "parameters": dict(parameters),
        },
        "inputs": list(inputs),
        "parsing": parsing_block,
        "aggregation": dict(aggregation),
        "frequency": frequency_block,
        "privacy": dict(privacy),
        "status": dict(status),
        "warnings": list(warnings),
    }


# --------------------------------------------------------------------- renderers
def render_json(report: Dict[str, Any], indent: int = 2) -> str:
    """Serialise the report as canonical JSON (sorted keys, trailing newline).

    ``<``, ``>`` and ``&`` are written as JSON escapes so a file name can never
    close a ``<script>`` block when the report is embedded in HTML. The escapes
    decode back to the original text, so the document still round-trips.
    """
    payload = json.dumps(report, indent=indent, sort_keys=True, ensure_ascii=False)
    for raw, escaped in _JSON_ESCAPES:
        payload = payload.replace(raw, escaped)
    return payload + "\n"


def _num(value: Any) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        if value.is_integer():
            return f"{int(value):,}"
        return f"{value:,.4f}".rstrip("0").rstrip(".")
    if isinstance(value, int):
        return f"{value:,}"
    return str(value)


def _row(lines: List[str], label: str, value: Any, indent: int = 2) -> None:
    prefix = " " * indent + label + " "
    dots = "." * max(RULE_WIDTH - len(prefix) - len(str(value)) - 1, 2)
    lines.append(f"{prefix}{dots} {_num(value)}")


def _header(title: str, subtitle: str) -> List[str]:
    return [
        "=" * RULE_WIDTH,
        f" {title}",
        f" {subtitle}",
        "=" * RULE_WIDTH,
    ]


def render_text(report: Dict[str, Any]) -> str:
    """Render the human-readable report."""
    tool = report["tool"]
    run = report["run"]
    parsing = report["parsing"]
    aggregation = report["aggregation"]
    frequency = report["frequency"]
    privacy = report["privacy"]
    status = report["status"]
    lines: List[str] = []

    generated = run["generated_at"] or "suppressed (deterministic mode)"
    runtime = tool.get("runtime")
    runtime_text = (
        f"{runtime['implementation']} {runtime['python']} on {runtime['platform']}"
        if runtime
        else "suppressed (deterministic mode)"
    )
    total_bytes = sum(int(item.get("size_bytes", 0)) for item in report["inputs"])
    lines += _header(
        f"{TOOL_NAME.upper()}  ·  OFFLINE HASH-FREQUENCY REPORT",
        f"tool {tool['version']}  ·  schema {report['schema_version']}",
    )
    _row(lines, "generated", generated, indent=0)
    _row(lines, "runtime", runtime_text, indent=0)
    duration = run["duration_seconds"]
    _row(lines, "duration", f"{duration:.3f} s" if duration is not None else "n/a", indent=0)
    _row(lines, "inputs", f"{len(report['inputs'])} file(s), {format_bytes(total_bytes)}", indent=0)
    lines.append("")

    lines.append("INPUTS")
    lines.append("-" * RULE_WIDTH)
    lines.append(f"  {'path':<34}{'size':>10}  {'format':<11}{'records':>9}{'bad':>7}")
    for item in report["inputs"]:
        lines.append(
            f"  {_clip(_control_safe(item['path']), 34):<34}"
            f"{format_bytes(int(item.get('size_bytes', 0))):>10}  "
            f"{str(item.get('format_detected', '?')):<11}"
            f"{_num(item.get('records', 0)):>9}"
            f"{_num(item.get('malformed_total', 0)):>7}"
        )
    lines.append("")

    lines.append("PARSING")
    lines.append("-" * RULE_WIDTH)
    _row(lines, "lines read", parsing.get("lines_read"))
    _row(lines, "accepted records", parsing.get("records"))
    _row(lines, "observations", parsing.get("observations"))
    _row(lines, "blank lines", parsing.get("blank_lines"))
    malformed_total = parsing.get("malformed_total", 0) or 0
    lines_read = parsing.get("lines_read", 0) or 0
    share = (malformed_total / lines_read) if lines_read else 0.0
    _row(lines, "malformed", f"{_num(malformed_total)} ({share:.2%})")
    for reason, count in sorted((parsing.get("malformed_by_reason") or {}).items()):
        lines.append(f"    {reason:<{LABEL_WIDTH}}{_num(count):>10}")
    _row(lines, "record layouts", ", ".join(parsing.get("formats_detected") or []) or "n/a")
    algorithms = parsing.get("hash_algorithms") or {}
    _row(
        lines,
        "digest algorithms",
        ", ".join(f"{name} {_num(count)}" for name, count in sorted(algorithms.items())) or "n/a",
    )
    lines.append("")

    lines.append("AGGREGATION  (bounded memory, external merge)")
    lines.append("-" * RULE_WIDTH)
    _row(lines, "unique hashes", aggregation.get("unique_hashes"))
    _row(lines, "total observations", aggregation.get("total_observations"))
    _row(
        lines,
        "duplicate records",
        f"{_num(aggregation.get('duplicate_records'))} "
        f"({float(aggregation.get('duplicate_ratio') or 0.0):.2%} of records)",
    )
    _row(lines, "observations per digest", aggregation.get("observations_per_unique"))
    _row(lines, "duplicate merge events", aggregation.get("duplicate_events"))
    _row(lines, "spill runs", aggregation.get("spills"))
    _row(lines, "merge rounds", aggregation.get("merge_rounds"))
    _row(
        lines,
        "resident buffer cap",
        f"{_num(aggregation.get('memory_bound_entries'))} keys "
        f"(peak {_num(aggregation.get('peak_buffer_entries'))})",
    )
    _row(lines, "bytes spilled", format_bytes(aggregation.get("bytes_spilled")))
    _row(lines, "peak RSS", format_bytes(run.get("peak_rss_bytes")))
    lines.append("")

    lines.append("FREQUENCY DISTRIBUTION")
    lines.append("-" * RULE_WIDTH)
    _row(
        lines,
        "min / median / mean",
        f"{_num(frequency.get('min_count'))} / "
        f"{_num(frequency.get('median_count'))} / "
        f"{_num(frequency.get('mean_count'))}",
    )
    _row(
        lines,
        "p90 / p95 / p99",
        f"{_num(frequency.get('p90_count'))} / "
        f"{_num(frequency.get('p95_count'))} / "
        f"{_num(frequency.get('p99_count'))}",
    )
    _row(lines, "max", frequency.get("max_count"))
    _row(
        lines,
        "stddev / CV",
        f"{_num(frequency.get('stddev_count'))} / "
        f"{_num(frequency.get('coefficient_of_variation'))}",
    )
    _row(lines, "gini", frequency.get("gini"))
    _row(lines, "shannon entropy", f"{_num(frequency.get('entropy_bits'))} bits")
    _row(lines, "effective unique keys", frequency.get("effective_unique"))
    _row(lines, "HHI (0-10000)", frequency.get("hhi"))
    _row(
        lines,
        f"top-{frequency.get('top_k')} share",
        f"{float(frequency.get('top_k_share') or 0.0):.2%}",
    )
    _row(lines, "quantile method", frequency.get("quantile_method"))
    histogram = frequency.get("histogram") or []
    if histogram:
        lines.append("  histogram")
        for bucket in histogram:
            peak = max(1, max(item["keys"] for item in histogram))
            width = min(int(round(40 * bucket["keys"] / peak)), 40)
            bar = "#" * width
            lines.append(f"    {bucket['label']:>22} {_num(bucket['keys']):>8}  {bar}")
    top_hashes = frequency.get("top_hashes") or []
    if top_hashes:
        lines.append("  most frequent digests (masked)")
        for item in top_hashes:
            lines.append(
                f"    {item['rank']:>3}. {item['hash_prefix']:<12}"
                f"{_num(item['count']):>12}  {float(item['share']):.2%}"
            )
    lines.append("")

    lines.append("PRIVACY")
    lines.append("-" * RULE_WIDTH)
    _row(lines, "validation mode", privacy.get("mode"))
    _row(lines, "plaintext candidates rejected", privacy.get("plaintext_candidates_rejected"))
    _row(lines, "digests masked", privacy.get("digests_masked"))
    _row(lines, "masked prefix length", privacy.get("mask_visible_characters"))
    _row(lines, "external lookups", privacy.get("external_lookups_performed"))
    _row(lines, "network access", privacy.get("network_access"))
    _row(lines, "credential cracking", privacy.get("credential_cracking"))
    _row(lines, "raw record content stored", privacy.get("raw_record_content_in_report"))
    lines.append("")

    lines.append("STATUS")
    lines.append("-" * RULE_WIDTH)
    verdict = "PASS" if status.get("result") == "pass" else "FAIL"
    lines.append(
        f"  {verdict}  malformed ratio {float(status.get('malformed_ratio') or 0.0):.2%} "
        f"vs threshold {float(status.get('malformed_threshold') or 0.0):.2%}"
    )
    lines.append(f"  {_num(status.get('records_parsed'))} records parsed")
    for warning in report.get("warnings") or []:
        lines.append(f"  ! {_control_safe(warning)}")
    lines.append("=" * RULE_WIDTH)
    return "\n".join(lines) + "\n"


def render_markdown(report: Dict[str, Any]) -> str:
    """Render the report as GitHub-flavoured Markdown."""
    tool = report["tool"]
    run = report["run"]
    parsing = report["parsing"]
    aggregation = report["aggregation"]
    frequency = report["frequency"]
    privacy = report["privacy"]
    status = report["status"]
    out: List[str] = []
    out.append("# Offline hash-frequency analysis report")
    out.append("")
    out.append(
        f"- **Tool**: `{TOOL_NAME}` {tool['version']} (schema {report['schema_version']})"
    )
    out.append(f"- **Generated**: {run['generated_at'] or 'suppressed (deterministic mode)'}")
    out.append(
        f"- **Duration**: {run['duration_seconds']:.3f} s"
        if run["duration_seconds"] is not None
        else "- **Duration**: suppressed (deterministic mode)"
    )
    out.append(f"- **Peak RSS**: {format_bytes(run.get('peak_rss_bytes'))}")
    out.append("")

    out.append("## Inputs")
    out.append("")
    out.append("| Path | Size | Format | Records | Malformed | SHA-256 |")
    out.append("| --- | ---: | --- | ---: | ---: | --- |")
    for item in report["inputs"]:
        out.append(
            f"| {_md_code(item['path'])} | {format_bytes(int(item.get('size_bytes', 0)))} | "
            f"{item.get('format_detected', '?')} | {_num(item.get('records'))} | "
            f"{_num(item.get('malformed_total'))} | `{str(item.get('sha256', ''))[:16]}…` |"
        )
    out.append("")

    out.append("## Parsing")
    out.append("")
    out.append("| Metric | Value |")
    out.append("| --- | ---: |")
    for label, value in (
        ("Lines read", parsing.get("lines_read")),
        ("Accepted records", parsing.get("records")),
        ("Observations", parsing.get("observations")),
        ("Blank lines", parsing.get("blank_lines")),
        ("Malformed records", parsing.get("malformed_total")),
    ):
        out.append(f"| {label} | {_num(value)} |")
    out.append("")
    reasons = parsing.get("malformed_by_reason") or {}
    if reasons:
        out.append("### Malformed records by reason")
        out.append("")
        out.append("| Reason | Count |")
        out.append("| --- | ---: |")
        for reason, count in sorted(reasons.items()):
            out.append(f"| `{reason}` | {_num(count)} |")
        out.append("")

    out.append("## Aggregation")
    out.append("")
    out.append("| Metric | Value |")
    out.append("| --- | ---: |")
    for label, value in (
        ("Unique hashes", aggregation.get("unique_hashes")),
        ("Total observations", aggregation.get("total_observations")),
        ("Duplicate records", aggregation.get("duplicate_records")),
        ("Duplicate merge events", aggregation.get("duplicate_events")),
        ("Spill runs", aggregation.get("spills")),
        ("Merge rounds", aggregation.get("merge_rounds")),
        ("Resident buffer cap (keys)", aggregation.get("memory_bound_entries")),
        ("Bytes spilled", format_bytes(aggregation.get("bytes_spilled"))),
    ):
        out.append(f"| {label} | {_num(value)} |")
    out.append("")

    out.append("## Frequency distribution")
    out.append("")
    out.append("| Metric | Value |")
    out.append("| --- | ---: |")
    for label, value in (
        ("Min count", frequency.get("min_count")),
        ("Median count", frequency.get("median_count")),
        ("Mean count", frequency.get("mean_count")),
        ("P90 count", frequency.get("p90_count")),
        ("P95 count", frequency.get("p95_count")),
        ("P99 count", frequency.get("p99_count")),
        ("Max count", frequency.get("max_count")),
        ("Std deviation", frequency.get("stddev_count")),
        ("Coefficient of variation", frequency.get("coefficient_of_variation")),
        ("Gini coefficient", frequency.get("gini")),
        ("Shannon entropy (bits)", frequency.get("entropy_bits")),
        ("Effective unique keys", frequency.get("effective_unique")),
        ("HHI", frequency.get("hhi")),
        ("Quantile method", frequency.get("quantile_method")),
    ):
        out.append(f"| {label} | {_num(value)} |")
    out.append("")

    top_hashes = frequency.get("top_hashes") or []
    if top_hashes:
        out.append(f"### Top {len(top_hashes)} digests (masked)")
        out.append("")
        out.append("| Rank | Prefix | Count | Share |")
        out.append("| ---: | --- | ---: | ---: |")
        for item in top_hashes:
            out.append(
                f"| {item['rank']} | `{item['hash_prefix']}` | {_num(item['count'])} | "
                f"{float(item['share']):.2%} |"
            )
        out.append("")

    out.append("## Privacy")
    out.append("")
    out.append("| Control | State |")
    out.append("| --- | --- |")
    for label, value in (
        ("Validation mode", privacy.get("mode")),
        ("Plaintext candidates rejected", _num(privacy.get("plaintext_candidates_rejected"))),
        ("Digests masked", _num(privacy.get("digests_masked"))),
        ("External lookups", _num(privacy.get("external_lookups_performed"))),
        ("Network access", privacy.get("network_access")),
        ("Credential cracking", privacy.get("credential_cracking")),
        ("Raw record content stored", _num(privacy.get("raw_record_content_in_report"))),
    ):
        out.append(f"| {label} | {value} |")
    out.append("")

    out.append("## Status")
    out.append("")
    verdict = "PASS" if status.get("result") == "pass" else "FAIL"
    out.append(
        f"**{verdict}** — malformed ratio {float(status.get('malformed_ratio') or 0.0):.2%} "
        f"(threshold {float(status.get('malformed_threshold') or 0.0):.2%}), "
        f"{_num(status.get('records_parsed'))} records parsed."
    )
    warnings = report.get("warnings") or []
    if warnings:
        out.append("")
        out.append("### Warnings")
        out.append("")
        for warning in warnings:
            # Only file names inside a warning are untrusted; show each as inert code.
            # Match the whole warning: a name may itself contain another input's path.
            tail = "; it adds nothing to these figures"
            for item in report.get("inputs") or []:
                path = str(item.get("path"))
                if warning == f"no valid records in {path}{tail}":
                    warning = f"no valid records in {_md_code(path)}{tail}"
                    break
            out.append(f"- {_control_safe(warning)}")
    out.append("")
    return "\n".join(out)


RENDERERS = {
    "json": render_json,
    "text": render_text,
    "markdown": render_markdown,
}


def render(report: Dict[str, Any], fmt: str) -> str:
    """Render *report* using the named format."""
    try:
        renderer = RENDERERS[fmt]
    except KeyError:
        raise ValueError(f"unknown report format: {fmt}") from None
    return renderer(report)


def _control_safe(text: str) -> str:
    """Render control characters as escapes so a name cannot forge output lines."""
    return "".join(
        char if char.isprintable() else f"\\x{ord(char):02x}" for char in text
    )


def _md_code(text: str) -> str:
    """Render *text* as a Markdown code span that cannot escape its table cell.

    The fence is longer than any backtick run in the value, pipes are escaped for
    the table, and HTML-significant characters are written as entities so no
    renderer can interpret a file name as markup.
    """
    value = _control_safe(text).replace("|", "\\|")
    for raw, escaped in _MD_ENTITIES:
        value = value.replace(raw, escaped)
    runs = [len(run) for run in re.findall(r"`+", value)]
    fence = "`" * (max(runs) + 1 if runs else 1)
    pad = " " if value.startswith("`") or value.endswith("`") else ""
    return f"{fence}{pad}{value}{pad}{fence}"


def _clip(text: str, width: int) -> str:
    return text if len(text) <= width else "\u2026" + text[-(width - 1):]


__all__ = [
    "RENDERERS",
    "TOOL_NAME",
    "assemble_report",
    "render",
    "render_json",
    "render_markdown",
    "render_text",
]

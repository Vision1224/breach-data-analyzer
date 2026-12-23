"""Minimal JSON Schema validator for report documents.

Only the subset of JSON Schema used by ``schemas/report.schema.json`` is
implemented, which keeps the toolkit free of third-party dependencies while
still making the report contract machine-checkable:

``type``, ``required``, ``properties``, ``additionalProperties``, ``items``,
``enum``, ``minimum``, ``maximum``, ``minItems``, ``maxItems``.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

from .errors import ReportValidationError

SCHEMA_FILENAME = "report.schema.json"
SCHEMA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schemas")

_TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "boolean": bool,
    "null": type(None),
}


def schema_path() -> str:
    """Absolute path of the bundled schema file."""
    return os.path.join(SCHEMA_DIR, SCHEMA_FILENAME)


def load_schema() -> Dict[str, Any]:
    """Load the bundled report schema."""
    with open(schema_path(), "r", encoding="utf-8") as handle:
        return json.load(handle)


def validate_report(
    report: Any, schema: Optional[Dict[str, Any]] = None
) -> None:
    """Validate *report*; raise :class:`ReportValidationError` on failure."""
    document = schema if schema is not None else load_schema()
    violations: List[str] = []
    _validate(report, document, "$", violations)
    if violations:
        raise ReportValidationError(
            f"report failed schema validation with {len(violations)} violation(s)",
            violations,
        )


def _validate(value: Any, schema: Dict[str, Any], path: str, violations: List[str]) -> None:
    expected = schema.get("type")
    if expected is not None:
        allowed = expected if isinstance(expected, list) else [expected]
        if not any(_matches(value, name) for name in allowed):
            violations.append(
                f"{path}: expected type {'/'.join(allowed)}, got {type(value).__name__}"
            )
            return

    if "enum" in schema and value not in schema["enum"]:
        violations.append(f"{path}: {value!r} is not one of {schema['enum']}")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            violations.append(f"{path}: {value} is below minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            violations.append(f"{path}: {value} is above maximum {schema['maximum']}")

    if isinstance(value, dict):
        for name in schema.get("required", []):
            if name not in value:
                violations.append(f"{path}: missing required property '{name}'")
        properties = schema.get("properties", {})
        for name, item in value.items():
            child = properties.get(name)
            if child is not None:
                _validate(item, child, f"{path}.{name}", violations)
            elif schema.get("additionalProperties") is False:
                violations.append(f"{path}: unexpected property '{name}'")

    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            violations.append(f"{path}: fewer than {schema['minItems']} item(s)")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            violations.append(f"{path}: more than {schema['maxItems']} item(s)")
        item_schema = schema.get("items")
        if item_schema:
            for index, item in enumerate(value):
                _validate(item, item_schema, f"{path}[{index}]", violations)


def _matches(value: Any, name: str) -> bool:
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if name == "boolean":
        return isinstance(value, bool)
    expected = _TYPES.get(name)
    if expected is None:  # pragma: no cover - schema is bundled and reviewed
        raise ReportValidationError(f"unsupported schema type: {name}")
    return isinstance(value, expected)


__all__ = ["SCHEMA_FILENAME", "load_schema", "schema_path", "validate_report"]

"""Contract tests for docs/usage.md against the real command-line parser."""

from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Dict, List, Tuple

import pytest

from breach_analyzer.cli import build_parser

DOCS_PATH = Path(__file__).resolve().parents[1] / "docs" / "usage.md"
FLAG_RE = re.compile(r"--[a-z][a-z0-9-]*")
HEADING_RE = re.compile(r"^## (.+)$")
COMMAND_HEADING_RE = re.compile(r"^`([a-z][a-z0-9-]*)`$")


def _sections() -> Dict[str, str]:
    sections: Dict[str, List[str]] = {"<global>": []}
    current = "<global>"
    for line in DOCS_PATH.read_text(encoding="utf-8").splitlines():
        heading = HEADING_RE.match(line)
        if heading:
            current = heading.group(1).strip()
            sections[current] = []
        else:
            sections[current].append(line)
    return {name: "\n".join(lines) for name, lines in sections.items()}


def _command_sections() -> Dict[str, str]:
    commands: Dict[str, str] = {}
    for title, body in _sections().items():
        match = COMMAND_HEADING_RE.match(title)
        if match:
            commands[match.group(1)] = body
    return commands


def _subparsers() -> Dict[str, argparse.ArgumentParser]:
    parser = build_parser()
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action.choices
    raise AssertionError("parser has no subcommands")


def _flags(parser: argparse.ArgumentParser) -> set:
    return {
        option
        for action in parser._actions
        for option in action.option_strings
        if option not in {"-h", "--help"}
    }


def _documented_option_rows() -> List[Tuple[str, Tuple[str, ...], str, str]]:
    rows: List[Tuple[str, Tuple[str, ...], str, str]] = []
    for command, body in _command_sections().items():
        for line in body.splitlines():
            if not line.startswith("| `--"):
                continue
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if len(cells) < 3:
                continue
            flags = tuple(FLAG_RE.findall(cells[0]))
            if not flags:
                continue
            default = cells[1].strip().strip("`").strip()
            rows.append((command, flags, default, cells[2]))
    return rows


def _action_for(command: str, flag: str) -> argparse.Action:
    for action in _subparsers()[command]._actions:
        if flag in action.option_strings:
            return action
    raise AssertionError(f"{flag} is not a parser option for {command}")


def _default_matches(action: argparse.Action, documented: str) -> bool:
    if documented == "required":
        return action.required
    if documented == "off":
        if isinstance(action, argparse._StoreFalseAction):
            return action.default is True
        return action.default is False
    if documented == "on":
        if isinstance(action, argparse._StoreFalseAction):
            return action.default is False
        return action.default is True
    if documented in {"stdout", "system temp", "–", "-"}:
        return action.default is None
    return str(action.default) == documented


def _choice_rows() -> List[Tuple[str, str, Tuple[str, ...], str]]:
    rows: List[Tuple[str, str, Tuple[str, ...], str]] = []
    for command, flags, _default, description in _documented_option_rows():
        action = _action_for(command, flags[0])
        if action.choices is not None:
            rows.append((command, flags[0], tuple(action.choices), description))
    return rows


def test_documented_commands_match_parser_commands() -> None:
    documented = set(_command_sections())
    assert documented
    assert documented == set(_subparsers())


def test_global_flags_match_parser_flags() -> None:
    documented = set(FLAG_RE.findall(_sections()["<global>"]))
    assert documented == _flags(build_parser())


@pytest.mark.parametrize("command", sorted(_command_sections()))
def test_documented_flags_match_parser_flags(command: str) -> None:
    documented = set(FLAG_RE.findall(_command_sections()[command]))
    assert documented == _flags(_subparsers()[command])


def test_every_parser_flag_has_a_documented_default_row() -> None:
    rows = _documented_option_rows()
    assert rows
    documented = {flag for _command, flags, _default, _description in rows for flag in flags}
    parser_flags = set()
    for parser in _subparsers().values():
        parser_flags.update(_flags(parser))
    assert documented == parser_flags


def test_every_flag_mentioned_anywhere_in_docs_exists_in_parser() -> None:
    documented = set(FLAG_RE.findall(DOCS_PATH.read_text(encoding="utf-8")))
    parser_flags = _flags(build_parser())
    for parser in _subparsers().values():
        parser_flags.update(_flags(parser))
    assert documented
    assert documented <= parser_flags


@pytest.mark.parametrize(
    ("command", "flags", "default", "description"), _documented_option_rows()
)
def test_documented_default_matches_parser(
    command: str, flags: Tuple[str, ...], default: str, description: str
) -> None:
    action = _action_for(command, flags[0])
    assert _default_matches(action, default), (
        f"docs say {flags[0]} defaults to {default!r}, "
        f"parser has {action.default!r}"
    )


def test_documented_choice_rows_are_not_empty() -> None:
    assert _choice_rows()


@pytest.mark.parametrize(
    ("command", "flag", "choices", "description"), _choice_rows()
)
def test_documented_choices_match_parser(
    command: str, flag: str, choices: Tuple[str, ...], description: str
) -> None:
    tokens = {
        token
        for token in re.findall(r"`([^`]+)`", description)
        if not token.startswith("--")
    }
    assert tokens == set(choices), f"{flag} choices differ from docs: {tokens!r}"

"""File names and report keys cannot add lines or send terminal sequences to messages."""

from __future__ import annotations

import pytest

from breach_analyzer import analysis
from breach_analyzer.aggregator import BoundedAggregator
from breach_analyzer.cli import main

FORGED = "x\n\nOK forged\x1b[2J\r"


def _clean(text):
    assert "\x1b" not in text and "\r" not in text
    assert not any(line.startswith("OK forged") for line in text.splitlines())


@pytest.mark.parametrize(
    "argv",
    [
        ["analyze", "plain\n" + FORGED],
        ["validate-report", "missing" + FORGED],
    ],
)
def test_missing_file_errors(argv, tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(argv) != 0
    _clean(capsys.readouterr().err)


def test_refusal_and_success_lines(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    try:
        (tmp_path / FORGED).write_text("hunter2\n", encoding="utf-8")
    except OSError:
        pytest.skip("this file system refuses the name")
    assert main(["analyze", FORGED]) != 0
    _clean(capsys.readouterr().err)

    (tmp_path / FORGED).write_text("5f4dcc3b5aa765d61d8327deb882cf99:1\n", encoding="utf-8")
    report = "report" + FORGED
    assert main(["analyze", FORGED, "--report-format", "json", "--output", report]) == 0
    captured = capsys.readouterr()
    _clean(captured.err)
    assert main(["validate-report", report]) == 0
    _clean(capsys.readouterr().out)


def test_usage_errors(capsys):
    with pytest.raises(SystemExit):
        main(["analyze", "x", "--z\nOK\x1b[2J"])
    _clean(capsys.readouterr().err)


def test_leftover_spill_warning(tmp_path, caplog):
    aggregator = BoundedAggregator.__new__(BoundedAggregator)
    aggregator.temp_dir = str(tmp_path / FORGED)
    aggregator._warn_left_behind()
    _clean(caplog.records[-1].getMessage())


def test_cleanup_warning_when_analysis_fails(tmp_path, caplog, monkeypatch):
    source = tmp_path / "data.txt"
    source.write_text("5f4dcc3b5aa765d61d8327deb882cf99:1\n", encoding="utf-8")

    def fail(self):
        self.cleanup_failures = 1
        raise OSError("boom")

    monkeypatch.setattr(BoundedAggregator, "finish", fail)
    monkeypatch.setattr(analysis, "_cleanup_message", lambda aggregator: "left in " + FORGED)
    with pytest.raises(OSError):
        analysis.analyze(analysis.AnalysisOptions(paths=[str(source)]))
    _clean(caplog.records[-1].getMessage())


def test_deeply_nested_report_is_one_error_line(tmp_path, capsys):
    report = tmp_path / "deep.json"
    report.write_text("[" * 100000, encoding="utf-8")
    assert main(["validate-report", str(report)]) == 4
    err = capsys.readouterr().err
    assert err.startswith("invalid report: ") and err.count("\n") == 1

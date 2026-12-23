import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cra_agent import cli
from cra_agent.cli import FAILURE_EXIT_CODE, app
from tests.fakes import CODE, SECRET, FakeScanners
from tests.test_cli import BASE_ENV, FakeIngestClient

runner = CliRunner()
ENV = {**BASE_ENV, "CRA_SAST_TARGET": None, "CRA_SEMGREP_CONFIG": None, "CRA_BASELINE_REF": None}


@pytest.fixture
def scanners(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeScanners:
    fake = FakeScanners()
    monkeypatch.setattr(cli, "_tool_runner", fake)
    monkeypatch.setattr(cli, "_ingest_client_factory", FakeIngestClient)
    monkeypatch.chdir(tmp_path)
    FakeIngestClient.instances = []
    return fake


def _sast(args: list[str], **env: str) -> object:
    return runner.invoke(app, ["sast", *args], env={**ENV, **env})


def test_sast_keeps_sanitized_reports_and_never_the_code(
    scanners: FakeScanners, tmp_path: Path
) -> None:
    result = _sast([])

    assert result.exit_code == 0, result.output
    for tool in ("gitleaks", "semgrep"):
        text = (tmp_path / "cra-reports" / f"{tool}.sarif").read_text()
        assert SECRET not in text and CODE not in text and str(tmp_path) not in text
        assert "requires login" not in text
        log = json.loads(text)
        uri = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        assert not uri["artifactLocation"]["uri"].startswith(("/", "file:"))
    assert "semgrep 1.187.0 (sast): 1 results" in result.output


def test_sast_runs_offline_without_inline_ignores(scanners: FakeScanners) -> None:
    assert _sast([]).exit_code == 0
    semgrep = scanners.call("semgrep")
    assert ["--metrics", "off"] == semgrep[
        semgrep.index("--metrics") : semgrep.index("--metrics") + 2
    ]
    assert "--disable-nosem" in semgrep and "--disable-version-check" in semgrep
    assert semgrep[semgrep.index("--config") + 1].endswith("resources/semgrep")
    assert ["--exclude", "tests"] == semgrep[
        semgrep.index("tests") - 1 : semgrep.index("tests") + 1
    ]
    gitleaks = scanners.call("gitleaks")
    assert gitleaks[1] == "dir" and "--redact" in gitleaks and "--ignore-gitleaks-allow" in gitleaks


def test_registry_rules_are_refused(scanners: FakeScanners) -> None:
    result = _sast(["--semgrep-config", "p/python"])
    assert result.exit_code == FAILURE_EXIT_CODE
    assert "Semgrep registry" in result.output


def test_a_baseline_scans_only_what_changed(scanners: FakeScanners) -> None:
    assert _sast(["--baseline-ref", "origin/main"]).exit_code == 0
    assert scanners.call("semgrep")[-3:-1] == ["--baseline-commit", "c" * 40]
    gitleaks = scanners.call("gitleaks")
    assert (
        gitleaks[1] == "git" and gitleaks[gitleaks.index("--log-opts") + 1] == f"{'c' * 40}..HEAD"
    )


def test_a_suppression_needs_a_justification_and_stays_in_the_report(
    scanners: FakeScanners, tmp_path: Path
) -> None:
    config = tmp_path / ".cra-agent" / "suppressions.yml"
    config.parent.mkdir()
    config.write_text("suppressions:\n  - rule: cra.python.*\n    path: app/**\n")
    refused = _sast([])
    assert refused.exit_code == FAILURE_EXIT_CODE and "justification" in refused.output

    config.write_text(
        "suppressions:\n  - rule: cra.python.*\n    path: app/**\n"
        "    justification: Arguments are constants.\n"
    )
    assert _sast([]).exit_code == 0
    log = json.loads((tmp_path / "cra-reports" / "semgrep.sarif").read_text())
    assert log["runs"][0]["results"][0]["ruleId"] == "cra.python.subprocess-shell"
    assert log["runs"][0]["results"][0]["message"] == {"text": "What semgrep found"}
    assert log["runs"][0]["results"][0]["suppressions"] == [
        {"kind": "external", "status": "accepted", "justification": "Arguments are constants."}
    ]
    secrets = json.loads((tmp_path / "cra-reports" / "gitleaks.sarif").read_text())
    assert "suppressions" not in secrets["runs"][0]["results"][0]


def test_sast_uploads_only_sanitized_reports_and_keeps_nothing(
    scanners: FakeScanners, tmp_path: Path
) -> None:
    result = _sast([], CRA_API_URL="https://cra.example.test", CRA_API_TOKEN="cra_ing_x")

    assert result.exit_code == 0, result.output
    (client,) = FakeIngestClient.instances
    assert [(kind, meta.scan_kind, meta.tool.name) for kind, _, meta in client.uploads] == [
        ("sarif", "secrets", "gitleaks"),
        ("sarif", "sast", "semgrep"),
    ]
    assert all(SECRET.encode() not in sent and CODE.encode() not in sent for sent in client.sent)
    assert not (tmp_path / "cra-reports").exists()


def test_a_failing_scanner_fails_the_command(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli, "_tool_runner", FakeScanners(semgrep_exit_code=2))
    monkeypatch.chdir(tmp_path)
    result = _sast([])
    assert result.exit_code == FAILURE_EXIT_CODE and "semgrep failed (exit 2)" in result.output

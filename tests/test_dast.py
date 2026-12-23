import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cra_agent import cli, dast
from cra_agent.cli import FAILURE_EXIT_CODE, app
from tests.fakes import ENV_SECRET, STAGING, FakeNuclei, nuclei_line
from tests.test_cli import BASE_ENV, FakeIngestClient

runner = CliRunner()
ENV = {**BASE_ENV, "CRA_DAST_TARGET": None, "CRA_DAST_RATE_LIMIT": None}


@pytest.fixture(autouse=True)
def answers(monkeypatch: pytest.MonkeyPatch) -> None:
    """The staging of the tests does not exist."""
    monkeypatch.setattr(dast, "check_reachable", lambda target: None)


check_reachable = dast.check_reachable


@pytest.fixture
def nuclei(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeNuclei:
    fake = FakeNuclei()
    monkeypatch.setattr(cli, "_tool_runner", fake)
    monkeypatch.setattr(cli, "_ingest_client_factory", FakeIngestClient)
    monkeypatch.chdir(tmp_path)
    FakeIngestClient.instances = []
    return fake


def _dast(args: list[str], **env: str) -> object:
    return runner.invoke(app, ["dast", "--target", f"{STAGING}/", *args], env={**ENV, **env})


def _report(tmp_path: Path) -> dict[str, object]:
    log: dict[str, object] = json.loads((tmp_path / "cra-reports" / "nuclei.sarif").read_text())
    return log


def test_the_report_keeps_template_severity_and_path_only(
    nuclei: FakeNuclei, tmp_path: Path
) -> None:
    result = _dast([])

    assert result.exit_code == 0, result.output
    text = (tmp_path / "cra-reports" / "nuclei.sarif").read_text()
    for leak in ("staging.acme.test", "token=abc", "10.1.2.3", ENV_SECRET, "curl"):
        assert leak not in text
    run = json.loads(text)["runs"][0]
    found = [
        (r["ruleId"], r["level"], r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
        for r in run["results"]
    ]
    assert found == [
        ("laravel-env", "error", "/.env"),
        ("http-missing-security-headers:content-security-policy", "note", "/"),
        ("http-missing-security-headers:x-frame-options", "note", "/"),
    ]
    assert run["tool"]["driver"]["version"] == "3.11.1"
    assert "nuclei 3.11.1 (dast): 3 results" in result.output


def test_the_scan_stays_on_the_target_and_out_of_harms_way(nuclei: FakeNuclei) -> None:
    """docs/dast.md: no out-of-band servers, no redirects elsewhere, no update checks, no state
    changing templates, a rate limit."""
    assert _dast(["--rate-limit", "20"]).exit_code == 0

    argv = nuclei.scan_argv
    for flag in ("-no-interactsh", "-disable-redirects", "-disable-update-check", "-omit-raw"):
        assert flag in argv
    excluded = argv[argv.index("-exclude-tags") + 1].split(",")
    assert {"intrusive", "dos", "fuzz", "brute-force"} <= set(excluded)
    assert argv[argv.index("-type") + 1] == "http,ssl"
    assert argv[argv.index("-rate-limit") + 1] == "20"
    assert argv[argv.index("-target") + 1] == f"{STAGING}/"


@pytest.mark.parametrize(
    ("target", "reason"),
    [("ftp://staging.acme.test", "http or https"), ("https://user:pw@acme.test", "credentials")],
)
def test_only_a_plain_http_url_is_scanned(nuclei: FakeNuclei, target: str, reason: str) -> None:
    result = runner.invoke(app, ["dast", "--target", target], env=ENV)

    assert result.exit_code == FAILURE_EXIT_CODE and reason in result.output
    assert nuclei.calls == []


def test_nothing_found_is_an_empty_report(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(cli, "_tool_runner", FakeNuclei(lines=[]))
    monkeypatch.chdir(tmp_path)

    assert _dast([]).exit_code == 0
    run = _report(tmp_path)["runs"]
    assert isinstance(run, list) and run[0]["results"] == []


def test_a_suppressed_path_keeps_its_reason(nuclei: FakeNuclei, tmp_path: Path) -> None:
    config = tmp_path / ".cra-agent" / "suppressions.yml"
    config.parent.mkdir()
    config.write_text(
        "suppressions:\n  - rule: http-missing-security-headers:*\n    path: /\n"
        "    justification: The proxy in front of staging sets them in production.\n"
    )

    assert _dast([]).exit_code == 0
    results = _report(tmp_path)["runs"][0]["results"]  # type: ignore[index]
    assert [bool(r.get("suppressions")) for r in results] == [False, True, True]


def test_dast_uploads_only_the_built_report_and_keeps_nothing(
    nuclei: FakeNuclei, tmp_path: Path
) -> None:
    result = _dast([], CRA_API_URL="https://cra.example.test", CRA_API_TOKEN="cra_ing_x")

    assert result.exit_code == 0, result.output
    (client,) = FakeIngestClient.instances
    assert [(kind, meta.scan_kind, meta.tool.name) for kind, _, meta in client.uploads] == [
        ("sarif", "dast", "nuclei")
    ]
    assert b"staging.acme.test" not in client.sent[0]
    assert not (tmp_path / "cra-reports").exists()


def test_a_failing_scanner_fails_the_command(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli, "_tool_runner", FakeNuclei(exit_code=2))
    monkeypatch.chdir(tmp_path)

    result = _dast([])

    assert result.exit_code == FAILURE_EXIT_CODE and "nuclei failed (exit 2)" in result.output

    # nuclei itself calls a target that does not answer a success with no findings.
    monkeypatch.setattr(dast, "check_reachable", check_reachable)
    monkeypatch.setattr(cli, "_tool_runner", FakeNuclei())
    result = runner.invoke(app, ["dast", "--target", "http://127.0.0.1:9/"], env=ENV)
    assert result.exit_code == FAILURE_EXIT_CODE and "does not answer" in result.output


def test_matches_of_one_template_on_one_path_share_a_fingerprint() -> None:
    from cra_agent.dast import to_sarif

    log = to_sarif([nuclei_line("git-config", "/.git/config", "medium")] * 2, "3.11.1")

    first, second = log["runs"][0]["results"]
    assert first["partialFingerprints"] == second["partialFingerprints"]

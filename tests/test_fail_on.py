from pathlib import Path

import pytest
from typer.testing import CliRunner

from cra_agent import cli
from cra_agent.cli import FAILURE_EXIT_CODE, app
from cra_agent.upload import GateBlocking, GateResult, IngestError
from tests.fakes import FakeSyft
from tests.test_cli import BASE_ENV, FakeIngestClient

runner = CliRunner()
PLATFORM = {"CRA_API_URL": "https://cra.example.test", "CRA_API_TOKEN": "cra_ing_x"}
ENV = {**BASE_ENV, "CRA_FAIL_ON": None, "CRA_GATE_TIMEOUT": None}

XZ = GateBlocking(
    vulnerability_id="CVE-2024-3094",
    component="pkg:deb/debian/xz-utils@5.6.0",
    exploited=True,
    severity="critical",
)
HIGH = GateBlocking(
    vulnerability_id="CVE-2026-1", component="pkg:npm/a@1", exploited=False, severity="high"
)
CRITICAL = GateBlocking(
    vulnerability_id="CVE-2026-2", component="pkg:npm/b@1", exploited=False, severity="critical"
)


class GateClient(FakeIngestClient):
    gates: list[GateResult | IngestError] = []  # noqa: RUF012 — test bookkeeping

    def gate(self, artifact_id: str) -> GateResult:
        answer = GateClient.gates.pop(0) if len(GateClient.gates) > 1 else GateClient.gates[0]
        if isinstance(answer, IngestError):
            raise answer
        return answer


@pytest.fixture(autouse=True)
def setup(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[float]:
    slept: list[float] = []
    clock = [0.0]

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        clock[0] += seconds

    monkeypatch.setattr(cli, "_tool_runner", FakeSyft())
    monkeypatch.setattr(cli, "_ingest_client_factory", GateClient)
    monkeypatch.setattr(cli, "_sleep", sleep)
    monkeypatch.setattr(cli, "_clock", lambda: clock[0])
    monkeypatch.chdir(tmp_path)
    return slept


def _sbom(*args: str, **env: str) -> object:
    return runner.invoke(app, ["sbom", *args], env={**ENV, **PLATFORM, **env})


def test_without_the_flag_the_gate_is_never_read() -> None:
    GateClient.gates = [IngestError("must not be called")]
    assert _sbom().exit_code == 0


def test_the_flag_needs_a_platform() -> None:
    result = runner.invoke(app, ["sbom", "--fail-on", "kev"], env=ENV)
    assert result.exit_code == FAILURE_EXIT_CODE and "needs the platform" in result.output


def test_it_waits_while_pending_then_passes(setup: list[float]) -> None:
    GateClient.gates = [GateResult(status="pending"), GateResult(status="passed")]
    result = _sbom("--fail-on", "high")
    assert result.exit_code == 0, result.output
    assert setup == [cli.GATE_POLL_SECONDS] and "nothing in this SBOM blocks" in result.output


@pytest.mark.parametrize(
    ("threshold", "blocking", "fails"),
    [
        ("kev", [HIGH, CRITICAL], False),
        ("kev", [XZ], True),
        ("critical", [HIGH], False),
        ("critical", [CRITICAL], True),
        ("high", [HIGH], True),
    ],
)
def test_the_threshold_decides(threshold: str, blocking: list[GateBlocking], fails: bool) -> None:
    GateClient.gates = [GateResult(status="blocked", blocking=blocking)]
    result = _sbom("--fail-on", threshold)
    assert (result.exit_code == FAILURE_EXIT_CODE) is fails, result.output
    if fails:
        assert blocking[0].vulnerability_id in result.output


def test_a_gate_that_stays_pending_fails_after_the_timeout() -> None:
    GateClient.gates = [GateResult(status="pending")]
    result = _sbom("--fail-on", "kev", "--gate-timeout", "30")
    assert result.exit_code == FAILURE_EXIT_CODE and "still pending after 30 s" in result.output


def test_a_plan_without_the_gate_says_so() -> None:
    GateClient.gates = [
        IngestError("Reading the release gate failed: HTTP 403 The Essentials plan")
    ]
    result = _sbom("--fail-on", "kev")
    assert result.exit_code == FAILURE_EXIT_CODE and "HTTP 403" in result.output

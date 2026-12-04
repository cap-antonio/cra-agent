import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cra_agent import __version__, cli
from cra_agent.cli import FAILURE_EXIT_CODE, NOT_IMPLEMENTED_EXIT_CODE, app
from cra_agent.upload import IngestError, IngestMetadata, IngestResult
from tests.fakes import FakeSyft

runner = CliRunner()

# A deterministic GitLab tag build; every CRA_* variable unset unless a test sets it.
BASE_ENV: dict[str, str | None] = {
    "GITHUB_ACTIONS": None,
    "GITLAB_CI": "true",
    "CI_COMMIT_SHA": "b" * 40,
    "CI_COMMIT_TAG": "v2.0.0",
    "CI_PROJECT_NAME": "cam-fw",
    "CRA_API_URL": None,
    "CRA_API_TOKEN": None,
    "CRA_INSECURE_HTTP": None,
    "CRA_OUTPUT_DIR": None,
    "CRA_PRODUCT_NAME": None,
    "CRA_RELEASE_VERSION": None,
    "CRA_SBOM_TARGET": None,
    "CRA_SBOM_EXCLUDE": None,
    "CRA_SBOM_ALLOW_EMPTY": None,
}


class FakeIngestClient:
    instances: list["FakeIngestClient"] = []  # noqa: RUF012 — test bookkeeping

    def __init__(self, base_url: str, token: str, *, fail: bool = False) -> None:
        self.base_url = base_url
        self.token = token
        self.fail = fail
        self.uploads: list[tuple[str, Path, IngestMetadata]] = []
        self.sent: list[bytes] = []
        self.closed = False
        FakeIngestClient.instances.append(self)

    def upload(self, kind: str, path: Path, metadata: IngestMetadata) -> IngestResult:
        if self.fail:
            raise IngestError("Upload of bom.json failed: HTTP 401")
        self.uploads.append((kind, path, metadata))
        self.sent.append(path.read_bytes())
        return IngestResult(
            artifact_id="art-1", release_id="rel-1", sha256="0" * 64, duplicate=False
        )

    def close(self) -> None:
        self.closed = True


@pytest.fixture
def syft(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeSyft:
    fake = FakeSyft()
    monkeypatch.setattr(cli, "_tool_runner", fake)
    monkeypatch.setattr(cli, "_ingest_client_factory", FakeIngestClient)
    monkeypatch.chdir(tmp_path)
    FakeIngestClient.instances = []
    return fake


def _sbom(args: list[str], **env: str) -> object:
    return runner.invoke(app, ["sbom", *args], env={**BASE_ENV, **env})


def test_version() -> None:
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert result.output.strip() == __version__


def test_context_prints_detected_metadata() -> None:
    result = runner.invoke(app, ["context"], env=BASE_ENV)

    assert result.exit_code == 0
    assert json.loads(result.output)["ci_provider"] == "gitlab"


@pytest.mark.parametrize("command", ["sast", "dast"])
def test_unimplemented_commands_fail_loudly(command: str) -> None:
    result = runner.invoke(app, [command])

    assert result.exit_code == NOT_IMPLEMENTED_EXIT_CODE


def test_sbom_without_platform_writes_local_report_only(syft: FakeSyft, tmp_path: Path) -> None:
    result = runner.invoke(app, ["sbom"], env=BASE_ENV)

    assert result.exit_code == 0, result.output
    assert (tmp_path / "cra-reports" / "bom.json").is_file()
    assert "Upload skipped" in result.output
    assert "not for version control" in result.output
    assert FakeIngestClient.instances == []
    argv = syft.scan_argv
    assert argv[argv.index("--source-name") + 1] == "cam-fw"
    assert argv[argv.index("--source-version") + 1] == "v2.0.0"


def test_sbom_uses_short_commit_as_version_for_untagged_builds(syft: FakeSyft) -> None:
    env = {**BASE_ENV, "CI_COMMIT_TAG": None, "CI_COMMIT_REF_NAME": "develop"}

    result = runner.invoke(app, ["sbom"], env=env)

    assert result.exit_code == 0, result.output
    assert syft.scan_argv[syft.scan_argv.index("--source-version") + 1] == "b" * 12


def test_sbom_uploads_with_metadata_when_platform_is_set(syft: FakeSyft) -> None:
    result = _sbom([], CRA_API_URL="https://cra.example", CRA_API_TOKEN="tok")

    assert result.exit_code == 0, result.output
    client = FakeIngestClient.instances[0]
    assert (client.base_url, client.token, client.closed) == ("https://cra.example", "tok", True)
    kind, path, metadata = client.uploads[0]
    assert kind == "sbom"
    assert path.name == "bom.json"
    assert metadata.release_version == "v2.0.0"
    assert metadata.tool.name == "syft"
    assert "artifact art-1" in result.output


def test_sbom_refuses_token_over_plain_http_to_remote_host(syft: FakeSyft) -> None:
    result = _sbom([], CRA_API_URL="http://cra.example", CRA_API_TOKEN="tok")

    assert result.exit_code == FAILURE_EXIT_CODE
    assert "plain HTTP" in result.output
    assert syft.calls == []


@pytest.mark.parametrize("url", ["http://127.0.0.1:8080", "http://host.docker.internal:8080"])
def test_sbom_allows_plain_http_to_local_platform(syft: FakeSyft, url: str) -> None:
    result = _sbom([], CRA_API_URL=url, CRA_API_TOKEN="tok")

    assert result.exit_code == 0, result.output


def test_sbom_plain_http_to_remote_host_needs_explicit_flag(syft: FakeSyft) -> None:
    result = _sbom(["--insecure-http"], CRA_API_URL="http://cra.example", CRA_API_TOKEN="tok")

    assert result.exit_code == 0, result.output


def test_sbom_requires_token_when_platform_is_set(syft: FakeSyft) -> None:
    result = _sbom([], CRA_API_URL="https://cra.example")

    assert result.exit_code == FAILURE_EXIT_CODE
    assert "CRA_API_TOKEN" in result.output


def test_sbom_reports_upload_failure(syft: FakeSyft, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        cli,
        "_ingest_client_factory",
        lambda url, token: FakeIngestClient(url, token, fail=True),
    )

    result = _sbom([], CRA_API_URL="https://cra.example", CRA_API_TOKEN="tok")

    assert result.exit_code == FAILURE_EXIT_CODE
    assert "HTTP 401" in result.output
    assert FakeIngestClient.instances[0].closed


def test_sbom_reports_syft_failure(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(cli, "_tool_runner", FakeSyft(scan_exit_code=1, stderr="no source"))
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(app, ["sbom"], env=BASE_ENV)

    assert result.exit_code == FAILURE_EXIT_CODE
    assert "no source" in result.output


def test_sbom_extra_excludes_are_added_to_defaults(syft: FakeSyft) -> None:
    result = runner.invoke(app, ["sbom", "--exclude", "**/fixtures/**"], env=BASE_ENV)

    assert result.exit_code == 0, result.output
    assert "**/fixtures/**" in syft.scan_argv
    assert "**/node_modules/**" in syft.scan_argv


# --- Where reports go: never into the repository unless asked ------------------------------


def _ignores_everything(directory: Path) -> bool:
    return "*" in (directory / ".gitignore").read_text().splitlines()


def test_the_default_report_folder_ignores_itself_in_git(syft: FakeSyft, tmp_path: Path) -> None:
    result = runner.invoke(app, ["sbom"], env=BASE_ENV)

    assert result.exit_code == 0, result.output
    assert _ignores_everything(tmp_path / "cra-reports")


def test_a_report_folder_left_by_an_older_agent_gets_ignored_too(
    syft: FakeSyft, tmp_path: Path
) -> None:
    (tmp_path / "cra-reports").mkdir()
    (tmp_path / "cra-reports" / "bom.json").write_text("{}")

    result = runner.invoke(app, ["sbom"], env=BASE_ENV)

    assert result.exit_code == 0, result.output
    assert _ignores_everything(tmp_path / "cra-reports")


def test_an_upload_leaves_nothing_in_the_working_tree(syft: FakeSyft, tmp_path: Path) -> None:
    result = _sbom([], CRA_API_URL="https://cra.example", CRA_API_TOKEN="tok")

    assert result.exit_code == 0, result.output
    client = FakeIngestClient.instances[0]
    _, path, _ = client.uploads[0]
    assert json.loads(client.sent[0])["bomFormat"] == "CycloneDX"
    assert not path.is_relative_to(tmp_path)
    assert not path.exists()
    assert list(tmp_path.iterdir()) == []
    assert "--output-dir" in result.output


def test_a_failed_upload_leaves_nothing_behind(
    syft: FakeSyft, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        cli,
        "_ingest_client_factory",
        lambda url, token: FakeIngestClient(url, token, fail=True),
    )

    result = _sbom([], CRA_API_URL="https://cra.example", CRA_API_TOKEN="tok")

    assert result.exit_code == FAILURE_EXIT_CODE
    assert list(tmp_path.iterdir()) == []


def test_an_upload_keeps_the_sbom_where_asked(syft: FakeSyft, tmp_path: Path) -> None:
    result = _sbom(
        ["--output-dir", "out/sbom"], CRA_API_URL="https://cra.example", CRA_API_TOKEN="tok"
    )

    assert result.exit_code == 0, result.output
    assert (tmp_path / "out" / "sbom" / "bom.json").is_file()
    assert _ignores_everything(tmp_path / "out" / "sbom")


def test_an_existing_folder_of_the_user_is_not_ignored_for_them(
    syft: FakeSyft, tmp_path: Path
) -> None:
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "notes.md").write_text("kept in git")

    result = runner.invoke(app, ["sbom", "--output-dir", "reports"], env=BASE_ENV)

    assert result.exit_code == 0, result.output
    assert (tmp_path / "reports" / "bom.json").is_file()
    assert not (tmp_path / "reports" / ".gitignore").exists()

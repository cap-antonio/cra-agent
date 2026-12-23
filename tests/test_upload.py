import json
from pathlib import Path

import httpx
import pytest

from cra_agent.ci import BuildContext
from cra_agent.upload import IngestClient, IngestError, IngestMetadata, ToolInfo

CONTEXT = BuildContext(
    ci_provider="github",
    commit_sha="a" * 40,
    ref="v1.0.0",
    ref_type="tag",
    pipeline_url=None,
)
OK_BODY = {"artifact_id": "art-1", "release_id": "rel-1", "sha256": "0" * 64, "duplicate": False}


def _metadata() -> IngestMetadata:
    return IngestMetadata.from_context(
        CONTEXT, agent_version="0.1.0", tool=ToolInfo(name="syft", version="1.57.2")
    )


def _bom(tmp_path: Path) -> Path:
    path = tmp_path / "bom.json"
    path.write_text('{"bomFormat": "CycloneDX", "specVersion": "1.6"}')
    return path


def test_upload_sends_token_metadata_and_file(tmp_path: Path) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(201, json=OK_BODY)

    client = IngestClient(
        "https://platform.example/", "tok", transport=httpx.MockTransport(handler)
    )
    result = client.upload("sbom", _bom(tmp_path), _metadata())

    assert result.artifact_id == "art-1"
    request = seen[0]
    assert request.url == "https://platform.example/api/v1/ingest/sbom"
    assert request.headers["Authorization"] == "Bearer tok"
    body = request.read().decode()
    assert '"release_version":"v1.0.0"' in body
    assert '"specVersion": "1.6"' in body


def test_upload_retries_on_503_then_succeeds(tmp_path: Path) -> None:
    statuses = iter([503, 201])

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(next(statuses), json=OK_BODY)

    client = IngestClient(
        "https://p.example", "tok", transport=httpx.MockTransport(handler), retry_delay_seconds=0
    )

    assert client.upload("sbom", _bom(tmp_path), _metadata()).sha256 == "0" * 64

    # A connection dropped while waiting for the gate does not fail the build either.
    dropped = iter([True, False])

    def gate(request: httpx.Request) -> httpx.Response:
        if next(dropped):
            raise httpx.ReadError("dropped", request=request)
        return httpx.Response(200, json={"status": "passed", "blocking": []})

    waiting = IngestClient(
        "https://p.example", "tok", transport=httpx.MockTransport(gate), retry_delay_seconds=0
    )
    assert waiting.gate("art-1").status == "passed"


def test_upload_does_not_retry_client_errors(tmp_path: Path) -> None:
    calls = 0

    def handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(401, json={"detail": "invalid token"})

    client = IngestClient(
        "https://p.example", "tok", transport=httpx.MockTransport(handler), retry_delay_seconds=0
    )

    with pytest.raises(IngestError, match="HTTP 401"):
        client.upload("sbom", _bom(tmp_path), _metadata())
    assert calls == 1


def test_metadata_release_version_override_wins() -> None:
    metadata = IngestMetadata.from_context(
        CONTEXT,
        agent_version="0.1.0",
        tool=ToolInfo(name="syft", version="1.57.2"),
        release_version="1.0.0-rc1",
    )

    assert json.loads(metadata.model_dump_json())["release_version"] == "1.0.0-rc1"

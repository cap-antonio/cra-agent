"""Client for the platform's ingest API v1 (docs/ingest-api-v1.md)."""

import time
from pathlib import Path
from typing import Literal

import httpx
from pydantic import BaseModel

from cra_agent.ci import BuildContext, CIProvider, RefType

ArtifactKind = Literal["sbom", "sarif"]
ScanKind = Literal["secrets", "sast", "dast"]

MAX_ARTIFACT_BYTES = 50 * 1024 * 1024
_RETRY_STATUSES = {502, 503, 504}
_ATTEMPTS = 3

# multipart part name -> (filename, content, content type)
_MultipartFiles = dict[str, tuple[str | None, bytes | str, str]]


class ToolInfo(BaseModel):
    name: str
    version: str


class IngestMetadata(BaseModel):
    schema_version: Literal["1"] = "1"
    agent_version: str
    release_version: str | None
    commit_sha: str | None
    ref: str | None
    ref_type: RefType | None
    ci_provider: CIProvider
    pipeline_url: str | None
    tool: ToolInfo
    scan_kind: ScanKind | None = None

    @classmethod
    def from_context(
        cls,
        context: BuildContext,
        *,
        agent_version: str,
        tool: ToolInfo,
        release_version: str | None = None,
        scan_kind: ScanKind | None = None,
    ) -> "IngestMetadata":
        return cls(
            agent_version=agent_version,
            release_version=release_version or context.release_version,
            commit_sha=context.commit_sha,
            ref=context.ref,
            ref_type=context.ref_type,
            ci_provider=context.ci_provider,
            pipeline_url=context.pipeline_url,
            tool=tool,
            scan_kind=scan_kind,
        )


class IngestResult(BaseModel):
    artifact_id: str
    release_id: str | None
    sha256: str
    duplicate: bool


class IngestError(Exception):
    pass


class GateBlocking(BaseModel):
    vulnerability_id: str
    component: str
    exploited: bool
    severity: str


class GateResult(BaseModel):
    """The platform's verdict on an SBOM (docs/ingest-api-v1.md, "Release gate")."""

    status: Literal["pending", "passed", "blocked"]
    blocking: list[GateBlocking] = []


class IngestClient:
    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        transport: httpx.BaseTransport | None = None,
        retry_delay_seconds: float = 2.0,
    ) -> None:
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers={"Authorization": f"Bearer {token}"},
            timeout=httpx.Timeout(60.0, connect=10.0),
            transport=transport,
        )
        self._retry_delay_seconds = retry_delay_seconds

    def upload(self, kind: ArtifactKind, path: Path, metadata: IngestMetadata) -> IngestResult:
        content = path.read_bytes()
        if len(content) > MAX_ARTIFACT_BYTES:
            raise IngestError(f"{path} is larger than {MAX_ARTIFACT_BYTES} bytes")
        files: _MultipartFiles = {
            "metadata": (None, metadata.model_dump_json(), "application/json"),
            "file": (path.name, content, "application/json"),
        }
        response = self._post_with_retry(f"/api/v1/ingest/{kind}", files)
        if response.status_code not in (200, 201):
            raise IngestError(
                f"Upload of {path.name} failed: HTTP {response.status_code} {response.text[:500]}"
            )
        return IngestResult.model_validate_json(response.content)

    def gate(self, artifact_id: str) -> GateResult:
        """Read only: the gate of an SBOM this token uploaded."""
        try:
            response = self._client.get(f"/api/v1/ingest/sbom/{artifact_id}/gate")
        except httpx.TransportError as exc:
            raise IngestError(f"Platform unreachable: {exc}") from exc
        if response.status_code in _RETRY_STATUSES:
            return GateResult(status="pending")
        if response.status_code != 200:
            detail = response.text[:500]
            try:
                detail = str(response.json().get("detail", detail))
            except ValueError:
                pass
            raise IngestError(
                f"Reading the release gate failed: HTTP {response.status_code} {detail}"
            )
        return GateResult.model_validate_json(response.content)

    def _post_with_retry(self, url: str, files: _MultipartFiles) -> httpx.Response:
        for attempt in range(1, _ATTEMPTS + 1):
            try:
                response = self._client.post(url, files=files)
            except httpx.TransportError as exc:
                if attempt == _ATTEMPTS:
                    raise IngestError(f"Platform unreachable: {exc}") from exc
            else:
                if response.status_code not in _RETRY_STATUSES or attempt == _ATTEMPTS:
                    return response
            time.sleep(self._retry_delay_seconds * attempt)
        raise AssertionError("unreachable")

    def close(self) -> None:
        self._client.close()

import os
import time
from enum import StrEnum
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

import typer

from cra_agent import __version__
from cra_agent.ci import BuildContext, detect_build_context
from cra_agent.dast import DEFAULT_RATE_LIMIT, DastError, DastReport
from cra_agent.dast import scan as scan_deployment
from cra_agent.output import ReportDir, report_dir
from cra_agent.sast import (
    DEFAULT_EXCLUDES as SAST_EXCLUDES,
)
from cra_agent.sast import (
    SastError,
    SastReport,
    resolve_commit,
    scan_code,
    scan_secrets,
)
from cra_agent.sbom import DEFAULT_EXCLUDES, SbomError, SbomResult, generate_sbom
from cra_agent.suppressions import DEFAULT_PATH as SUPPRESSIONS_PATH
from cra_agent.suppressions import SuppressionError
from cra_agent.suppressions import load as load_suppressions
from cra_agent.tools import ToolError, run_tool
from cra_agent.upload import GateResult, IngestClient, IngestError, IngestMetadata

app = typer.Typer(
    name="cra-agent",
    help="Produce CycloneDX SBOMs and sanitized SARIF reports for EU CRA compliance.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)

NOT_IMPLEMENTED_EXIT_CODE = 3
FAILURE_EXIT_CODE = 1

# Plain HTTP is accepted only where the token cannot leave the machine.
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "host.docker.internal"}

# Seams for tests.
_tool_runner = run_tool
_ingest_client_factory = IngestClient
_sleep = time.sleep
_clock = time.monotonic

GATE_POLL_SECONDS = 10


class FailOn(StrEnum):
    """The threshold the agent applies to the gate's blocking list (docs/ingest-api-v1.md)."""

    KEV = "kev"
    CRITICAL = "critical"
    HIGH = "high"


ApiUrlOption = Annotated[
    str | None,
    typer.Option(envvar="CRA_API_URL", help="Platform base URL. Empty: keep reports local."),
]
ApiTokenOption = Annotated[
    str | None,
    typer.Option(envvar="CRA_API_TOKEN", help="Product ingest token.", show_default=False),
]
InsecureHttpOption = Annotated[
    bool,
    typer.Option(
        envvar="CRA_INSECURE_HTTP",
        help="Allow sending the token over plain HTTP to a non-local host.",
    ),
]
OutputDirOption = Annotated[
    Path | None,
    typer.Option(
        envvar="CRA_OUTPUT_DIR",
        help="Keep reports in this directory. Default: cra-reports/ (git-ignored) without an "
        "upload; with an upload, a temporary directory removed after the run.",
        show_default=False,
    ),
]
ReleaseVersionOption = Annotated[
    str | None,
    typer.Option(envvar="CRA_RELEASE_VERSION", help="Override the version (default: the tag)."),
]


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """Every option can also be set with a CRA_* environment variable."""


@app.command()
def context() -> None:
    """Print the build metadata detected from the CI environment (what uploads will carry)."""
    typer.echo(detect_build_context(os.environ).model_dump_json(indent=2))


def _not_implemented(name: str) -> None:
    typer.echo(f"`cra-agent {name}` is not implemented yet.", err=True)
    raise typer.Exit(NOT_IMPLEMENTED_EXIT_CODE)


def _fail(message: str) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(FAILURE_EXIT_CODE)


def _upload_target(api_url: str | None, api_token: str | None, insecure_http: bool) -> str | None:
    """Return the platform URL to upload to, or None to keep reports local."""
    if not api_url:
        return None
    parts = urlsplit(api_url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise _fail(f"CRA_API_URL must be an http(s) URL, got {api_url!r}")
    if parts.scheme == "http" and parts.hostname not in _LOOPBACK_HOSTS and not insecure_http:
        raise _fail(
            "refusing to send the ingest token over plain HTTP to a non-local host; "
            "use https or pass --insecure-http"
        )
    if not api_token:
        raise _fail("CRA_API_URL is set but CRA_API_TOKEN is empty")
    return api_url


def _product_version(context: BuildContext, release_version: str | None) -> str | None:
    if release_version or context.release_version:
        return release_version or context.release_version
    return context.commit_sha[:12] if context.commit_sha else None


@app.command()
def sbom(
    target: Annotated[
        str,
        typer.Option(
            envvar="CRA_SBOM_TARGET",
            help="What to scan, as a syft source: dir:PATH, registry:IMAGE, docker:IMAGE, ...",
        ),
    ] = "dir:.",
    product_name: Annotated[
        str | None,
        typer.Option(envvar="CRA_PRODUCT_NAME", help="Product name (default: repository name)."),
    ] = None,
    exclude: Annotated[
        list[str] | None,
        typer.Option(envvar="CRA_SBOM_EXCLUDE", help="Extra glob to exclude (repeatable)."),
    ] = None,
    allow_empty: Annotated[
        bool,
        typer.Option(
            envvar="CRA_SBOM_ALLOW_EMPTY",
            help="Accept an SBOM without components (normally a sign of a missing lockfile).",
        ),
    ] = False,
    release_version: ReleaseVersionOption = None,
    output_dir: OutputDirOption = None,
    api_url: ApiUrlOption = None,
    api_token: ApiTokenOption = None,
    insecure_http: InsecureHttpOption = False,
    fail_on: Annotated[
        FailOn | None,
        typer.Option(
            envvar="CRA_FAIL_ON",
            help="After the upload, wait for the platform's release gate and fail the build if "
            "it blocks: kev (known exploited only), critical, or high (any blocking finding). "
            "Off by default.",
            case_sensitive=False,
        ),
    ] = None,
    gate_timeout: Annotated[
        int,
        typer.Option(
            envvar="CRA_GATE_TIMEOUT", min=10, help="Seconds to wait for the gate with --fail-on."
        ),
    ] = 900,
) -> None:
    """Generate a CycloneDX 1.6 SBOM, keep it locally and upload it if a platform is set."""
    upload_url = _upload_target(api_url, api_token, insecure_http)
    if fail_on is not None and upload_url is None:
        raise _fail("--fail-on needs the platform: set CRA_API_URL and CRA_API_TOKEN")
    context = detect_build_context(os.environ)
    name = product_name or context.repository or Path.cwd().name
    version = _product_version(context, release_version)

    with report_dir(output_dir, uploading=upload_url is not None) as reports:
        try:
            result = generate_sbom(
                target,
                reports.path / "bom.json",
                product_name=name,
                product_version=version,
                excludes=[*DEFAULT_EXCLUDES, *(exclude or [])],
                runner=_tool_runner,
                allow_empty=allow_empty,
            )
        except (ToolError, SbomError) as exc:
            raise _fail(str(exc)) from exc

        where = result.path if reports.kept else "temporary file"
        typer.echo(
            f"SBOM: {where} — {name} {version or '(no version)'}, "
            f"{result.component_count} components, CycloneDX 1.6, sha256 {result.sha256[:16]}…"
        )
        if upload_url is None:
            typer.echo("Upload skipped: CRA_API_URL is not set.")
        else:
            artifact_id = _upload_sbom(
                upload_url, api_token or "", context, result, release_version
            )
            if fail_on is not None:
                _check_gate(upload_url, api_token or "", artifact_id, fail_on, gate_timeout)
        typer.echo(_kept_note(reports))


def _upload_sbom(
    upload_url: str,
    api_token: str,
    context: BuildContext,
    result: SbomResult,
    release_version: str | None,
) -> str:
    metadata = IngestMetadata.from_context(
        context, agent_version=__version__, tool=result.tool, release_version=release_version
    )
    client = _ingest_client_factory(upload_url, api_token)
    try:
        ingest = client.upload("sbom", result.path, metadata)
    except IngestError as exc:
        raise _fail(str(exc)) from exc
    finally:
        client.close()
    state = "already stored" if ingest.duplicate else "stored"
    typer.echo(f"Uploaded: {state} as artifact {ingest.artifact_id}.")
    return ingest.artifact_id


def _fails(gate: GateResult, fail_on: FailOn) -> list[str]:
    """The blocking findings that cross the threshold, described for the build log."""
    crossing = [
        b
        for b in gate.blocking
        if fail_on is FailOn.HIGH
        or b.exploited
        or (fail_on is FailOn.CRITICAL and b.severity == "critical")
    ]
    return [
        f"{b.vulnerability_id} in {b.component} ({b.severity}"
        f"{', known exploited' if b.exploited else ''})"
        for b in crossing
    ]


def _check_gate(
    upload_url: str, api_token: str, artifact_id: str, fail_on: FailOn, timeout: int
) -> None:
    """Wait while the platform scans the SBOM, then fail the build if the gate blocks at the
    threshold. A VEX decision of not_affected or fixed on the platform clears a finding."""
    client = _ingest_client_factory(upload_url, api_token)
    deadline = _clock() + timeout
    try:
        while True:
            try:
                gate = client.gate(artifact_id)
            except IngestError as exc:
                raise _fail(str(exc)) from exc
            if gate.status != "pending":
                break
            if _clock() >= deadline:
                raise _fail(f"the release gate was still pending after {timeout} s")
            typer.echo("Release gate: waiting for the vulnerability scan…")
            _sleep(GATE_POLL_SECONDS)
    finally:
        client.close()
    failing = _fails(gate, fail_on)
    if not failing:
        typer.echo(f"Release gate: {gate.status}; nothing blocks at --fail-on {fail_on.value}.")
        return
    for line in failing:
        typer.echo(f"  blocks: {line}", err=True)
    raise _fail(
        f"the release gate blocks at --fail-on {fail_on.value}: {len(failing)} "
        f"{'finding' if len(failing) == 1 else 'findings'}. Fix them, or decide them as "
        "not affected or fixed on the platform."
    )


def _kept_note(reports: ReportDir) -> str:
    if reports.kept:
        return f"Kept in {reports.path}/: build output, not for version control."
    return "The local copy was temporary and is removed; pass --output-dir to keep it."


@app.command()
def sast(
    target: Annotated[
        Path, typer.Option(envvar="CRA_SAST_TARGET", help="Source directory to scan.")
    ] = Path("."),
    semgrep_config: Annotated[
        list[str] | None,
        typer.Option(
            envvar="CRA_SEMGREP_CONFIG",
            help="Your own semgrep rules, a local file or directory (repeatable); the agent's "
            "rules always run.",
        ),
    ] = None,
    exclude: Annotated[
        list[str] | None,
        typer.Option(envvar="CRA_SAST_EXCLUDE", help="Extra path to skip in code analysis."),
    ] = None,
    baseline_ref: Annotated[
        str | None,
        typer.Option(
            envvar="CRA_BASELINE_REF",
            help="Report only what changed since this ref, such as origin/main.",
        ),
    ] = None,
    suppressions: Annotated[
        Path | None,
        typer.Option(
            envvar="CRA_SUPPRESSIONS",
            help="Suppressions with a justification (default: TARGET/.cra-agent/suppressions.yml).",
            show_default=False,
        ),
    ] = None,
    release_version: ReleaseVersionOption = None,
    output_dir: OutputDirOption = None,
    api_url: ApiUrlOption = None,
    api_token: ApiTokenOption = None,
    insecure_http: InsecureHttpOption = False,
) -> None:
    """Scan for secrets (gitleaks) and code issues (semgrep); upload sanitized SARIF."""
    upload_url = _upload_target(api_url, api_token, insecure_http)
    context = detect_build_context(os.environ)
    try:
        accepted = load_suppressions(suppressions or target / SUPPRESSIONS_PATH)
    except SuppressionError as exc:
        raise _fail(str(exc)) from exc
    with report_dir(output_dir, uploading=upload_url is not None) as reports:
        try:
            baseline = resolve_commit(_tool_runner, target, baseline_ref) if baseline_ref else None
            found = [
                scan_secrets(
                    target,
                    reports.path,
                    runner=_tool_runner,
                    suppressions=accepted,
                    baseline_ref=baseline,
                ),
                scan_code(
                    target,
                    reports.path,
                    runner=_tool_runner,
                    suppressions=accepted,
                    configs=semgrep_config or [],
                    excludes=[*SAST_EXCLUDES, *(exclude or [])],
                    baseline_commit=baseline,
                ),
            ]
        except (ToolError, SastError) as exc:
            raise _fail(str(exc)) from exc
        for report in found:
            where = report.path if reports.kept else "temporary file"
            typer.echo(
                f"{report.tool.name} {report.tool.version} ({report.kind}): {report.results} "
                f"results, {report.suppressed} suppressed with a reason — {where}"
            )
        if not reports.kept:
            for report in found:  # the full reports hold code and secrets; never uploaded
                report.raw_path.unlink(missing_ok=True)
        if upload_url is None:
            typer.echo("Upload skipped: CRA_API_URL is not set.")
        else:
            _upload_reports(upload_url, api_token or "", context, found, release_version)
        typer.echo(_kept_note(reports))


def _upload_reports(
    upload_url: str,
    api_token: str,
    context: BuildContext,
    reports: list[SastReport] | list[DastReport],
    release_version: str | None,
) -> None:
    client = _ingest_client_factory(upload_url, api_token)
    try:
        for report in reports:
            metadata = IngestMetadata.from_context(
                context,
                agent_version=__version__,
                tool=report.tool,
                release_version=release_version,
                scan_kind=report.kind,
            )
            ingest = client.upload("sarif", report.path, metadata)
            state = "already stored" if ingest.duplicate else "stored"
            typer.echo(f"Uploaded {report.tool.name}: {state} as artifact {ingest.artifact_id}.")
    except IngestError as exc:
        raise _fail(str(exc)) from exc
    finally:
        client.close()


@app.command()
def dast(
    target: Annotated[
        str,
        typer.Option(
            envvar="CRA_DAST_TARGET",
            help="The staging URL to scan. Scan only what you are allowed to test.",
        ),
    ],
    rate_limit: Annotated[
        int,
        typer.Option(
            envvar="CRA_DAST_RATE_LIMIT", min=1, max=500, help="Requests per second at most."
        ),
    ] = DEFAULT_RATE_LIMIT,
    suppressions: Annotated[
        Path | None,
        typer.Option(
            envvar="CRA_SUPPRESSIONS",
            help="Suppressions with a justification (default: .cra-agent/suppressions.yml).",
            show_default=False,
        ),
    ] = None,
    release_version: ReleaseVersionOption = None,
    output_dir: OutputDirOption = None,
    api_url: ApiUrlOption = None,
    api_token: ApiTokenOption = None,
    insecure_http: InsecureHttpOption = False,
) -> None:
    """Non-destructive scan of a staging URL (nuclei); upload sanitized SARIF."""
    upload_url = _upload_target(api_url, api_token, insecure_http)
    context = detect_build_context(os.environ)
    try:
        accepted = load_suppressions(suppressions or Path(SUPPRESSIONS_PATH))
    except SuppressionError as exc:
        raise _fail(str(exc)) from exc
    with report_dir(output_dir, uploading=upload_url is not None) as reports:
        try:
            found = scan_deployment(
                target,
                reports.path,
                runner=_tool_runner,
                suppressions=accepted,
                rate_limit=rate_limit,
            )
        except (ToolError, DastError) as exc:
            raise _fail(str(exc)) from exc
        where = found.path if reports.kept else "temporary file"
        typer.echo(
            f"{found.tool.name} {found.tool.version} (dast): {found.results} results, "
            f"{found.suppressed} suppressed with a reason — {where}"
        )
        if not reports.kept:  # the matches hold the target's address; never uploaded
            found.raw_path.unlink(missing_ok=True)
        if upload_url is None:
            typer.echo("Upload skipped: CRA_API_URL is not set.")
        else:
            _upload_reports(upload_url, api_token or "", context, [found], release_version)
        typer.echo(_kept_note(reports))

import os
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

import typer

from cra_agent import __version__
from cra_agent.ci import BuildContext, detect_build_context
from cra_agent.output import ReportDir, report_dir
from cra_agent.sbom import DEFAULT_EXCLUDES, SbomError, SbomResult, generate_sbom
from cra_agent.tools import ToolError, run_tool
from cra_agent.upload import IngestClient, IngestError, IngestMetadata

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
) -> None:
    """Generate a CycloneDX 1.6 SBOM, keep it locally and upload it if a platform is set."""
    upload_url = _upload_target(api_url, api_token, insecure_http)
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
            _upload_sbom(upload_url, api_token or "", context, result, release_version)
        typer.echo(_kept_note(reports))


def _upload_sbom(
    upload_url: str,
    api_token: str,
    context: BuildContext,
    result: SbomResult,
    release_version: str | None,
) -> None:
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


def _kept_note(reports: ReportDir) -> str:
    if reports.kept:
        return f"Kept in {reports.path}/: build output, not for version control."
    return "The local copy was temporary and is removed; pass --output-dir to keep it."


@app.command()
def sast() -> None:
    """Scan for secrets (gitleaks) and code issues (semgrep); upload sanitized SARIF."""
    _not_implemented("sast")


@app.command()
def dast() -> None:
    """Non-destructive scan of a staging URL (nuclei); upload sanitized SARIF."""
    _not_implemented("dast")

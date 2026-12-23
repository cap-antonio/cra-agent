import json
import subprocess
from pathlib import Path
from typing import Any

SYFT_VERSION = "1.57.2"


def cyclonedx_bom(spec_version: str = "1.6", components: int = 2) -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "syft"}]},
            "component": {"type": "file", "name": "app", "version": "1.0.0"},
        },
        "components": [
            {
                "bom-ref": f"lib{i}",
                "type": "library",
                "name": f"lib{i}",
                "purl": f"pkg:npm/lib{i}@1.0.{i}",
            }
            for i in range(components)
        ],
    }


class FakeSyft:
    """Stands in for the syft binary: records argv and writes the requested SBOM."""

    def __init__(
        self, bom: dict[str, Any] | None = None, scan_exit_code: int = 0, stderr: str = ""
    ) -> None:
        self.bom = bom if bom is not None else cyclonedx_bom()
        self.scan_exit_code = scan_exit_code
        self.stderr = stderr
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str]) -> subprocess.CompletedProcess[str]:
        self.calls.append(argv)
        if argv[:2] == ["syft", "version"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps({"version": SYFT_VERSION}), "")
        if argv[:2] == ["syft", "scan"]:
            if self.scan_exit_code == 0:
                output = argv[argv.index("--output") + 1].split("=", 1)[1]
                Path(output).write_text(json.dumps(self.bom))
            return subprocess.CompletedProcess(argv, self.scan_exit_code, "", self.stderr)
        raise AssertionError(f"unexpected tool call: {argv}")

    @property
    def scan_argv(self) -> list[str]:
        return next(call for call in self.calls if call[:2] == ["syft", "scan"])


SECRET = "ghp_" + "x" * 36
CODE = 'subprocess.run(f"ls {user}", shell=True)'


def scanner_sarif(tool: str, root: str) -> dict[str, Any]:
    """What a scanner writes before sanitizing: code, secrets and absolute paths included."""
    # semgrep names a local rule by the path of its file and then its id.
    rule = (
        "github-pat"
        if tool == "gitleaks"
        else "opt.agent.lib.cra_agent.resources.semgrep.cra.python.subprocess-shell"
    )
    path = "settings.py" if tool == "gitleaks" else "app/run.py"
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool,
                        "rules": [
                            {
                                "id": rule,
                                # semgrep names only the rule in the short text.
                                "shortDescription": {
                                    "text": f"Semgrep Finding: {rule}"
                                    if tool == "semgrep"
                                    else f"{rule} found"
                                },
                                "fullDescription": {"text": f"What {tool} found"},
                                "help": {"text": f"Example: {CODE}"},
                            }
                        ],
                    }
                },
                "invocations": [{"commandLine": f"{tool} --token {SECRET}"}],
                "results": [
                    {
                        "ruleId": rule,
                        "level": "error",
                        "message": {"text": f"Found {SECRET} in {CODE}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f"file://{root}/{path}"},
                                    "region": {"startLine": 3, "snippet": {"text": CODE}},
                                }
                            }
                        ],
                        "fingerprints": {"matchBasedId/v1": "requires login"},
                        "suppressions": [{"kind": "inSource"}],
                    }
                ],
            }
        ],
    }


class FakeScanners:
    """Stands in for gitleaks, semgrep and git: records argv and writes raw SARIF reports."""

    def __init__(self, semgrep_exit_code: int = 0) -> None:
        self.semgrep_exit_code = semgrep_exit_code
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str]) -> subprocess.CompletedProcess[str]:
        self.calls.append(argv)
        if argv == ["gitleaks", "version"]:
            return subprocess.CompletedProcess(argv, 0, "8.30.1\n", "")
        if argv == ["semgrep", "--version"]:
            return subprocess.CompletedProcess(argv, 0, "1.187.0\n", "")
        if argv[0] == "git" and "rev-parse" in argv:
            return subprocess.CompletedProcess(argv, 0, "c" * 40 + "\n", "")
        if argv[0] == "gitleaks":
            target = argv[2]
            report = argv[argv.index("--report-path") + 1]
            Path(report).write_text(
                json.dumps(scanner_sarif("gitleaks", str(Path(target).resolve())))
            )
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[:2] == ["semgrep", "scan"]:
            if self.semgrep_exit_code in (0, 1):
                report = argv[argv.index("--output") + 1]
                target = argv[-1]
                Path(report).write_text(
                    json.dumps(scanner_sarif("semgrep", str(Path(target).resolve())))
                )
            return subprocess.CompletedProcess(argv, self.semgrep_exit_code, "", "boom")
        raise AssertionError(f"unexpected tool call: {argv}")

    def call(self, tool: str) -> list[str]:
        return next(c for c in self.calls if c[0] == tool and c[1] not in ("version", "--version"))


STAGING = "https://staging.acme.test:8443"
ENV_SECRET = "DB_PASSWORD=supersecret123"


def nuclei_line(
    template: str, path: str, severity: str, matcher: str | None = None
) -> dict[str, Any]:
    """One match as nuclei 3.11.1 writes it with -jsonl (taken from a real run): host, address,
    query, curl command and extracted values all included."""
    line: dict[str, Any] = {
        "template-id": template,
        "template-path": f"/opt/nuclei-templates/http/{template}.yaml",
        "info": {
            "name": f"{template} found",
            "tags": ["config", "exposure"],
            "description": f"Found on {STAGING}",
            "severity": severity,
        },
        "type": "http",
        "host": "staging.acme.test",
        "port": "8443",
        "scheme": "https",
        "url": f"{STAGING}/?token=abc",
        "matched-at": f"{STAGING}/{path}?token=abc",
        "ip": "10.1.2.3",
        "extracted-results": [ENV_SECRET],
        "curl-command": f"curl '{STAGING}/{path}?token=abc'",
        "matcher-status": True,
    }
    if matcher:
        line["matcher-name"] = matcher
    return line


class FakeNuclei:
    """Stands in for nuclei: records argv and writes its JSON lines."""

    def __init__(self, lines: list[dict[str, Any]] | None = None, exit_code: int = 0) -> None:
        self.lines = (
            lines
            if lines is not None
            else [
                nuclei_line("laravel-env", "/.env", "high"),
                nuclei_line("http-missing-security-headers", "", "info", "content-security-policy"),
                nuclei_line("http-missing-security-headers", "", "info", "x-frame-options"),
            ]
        )
        self.exit_code = exit_code
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str]) -> subprocess.CompletedProcess[str]:
        self.calls.append(argv)
        if argv == ["nuclei", "-version"]:
            return subprocess.CompletedProcess(argv, 0, "", "Nuclei Engine Version: v3.11.1\n")
        if argv[0] == "nuclei":
            if self.exit_code == 0 and self.lines:
                output = argv[argv.index("-output") + 1]
                Path(output).write_text("\n".join(json.dumps(line) for line in self.lines) + "\n")
            return subprocess.CompletedProcess(argv, self.exit_code, "", "boom")
        raise AssertionError(f"unexpected tool call: {argv}")

    @property
    def scan_argv(self) -> list[str]:
        return next(c for c in self.calls if c != ["nuclei", "-version"])

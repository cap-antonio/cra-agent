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
    rule = "github-pat" if tool == "gitleaks" else "cra.python.subprocess-shell"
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
                                "shortDescription": {"text": f"{rule} found"},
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

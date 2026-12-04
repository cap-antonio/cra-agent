"""Where a run writes its reports: never into the repository unless asked.

Reports are build output. Committed, an SBOM drifts from the build it describes and adds
hundreds of kilobytes of noise to every dependency bump; its home is the platform or the CI
artifacts. So:

- no `--output-dir` and an upload: a temporary directory outside the working tree, removed
  when the run ends, whether the upload succeeded or not;
- no `--output-dir` and no upload (a local check): `cra-reports/`, which the agent owns and
  keeps git-ignored with its own `.gitignore`;
- an explicit `--output-dir`: there. A directory the agent creates gets the same
  `.gitignore`; an existing one is the user's, and the agent does not hide its files from git.
"""

import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

DEFAULT_OUTPUT_DIR = Path("cra-reports")
GITIGNORE = "# Written by cra-agent: reports are build output, not source. Do not commit them.\n*\n"


@dataclass(frozen=True)
class ReportDir:
    path: Path
    kept: bool  # False: a temporary directory, removed when the run ends


@contextmanager
def report_dir(output_dir: Path | None, *, uploading: bool) -> Iterator[ReportDir]:
    if output_dir is None and uploading:
        with tempfile.TemporaryDirectory(prefix="cra-agent-") as temporary:
            yield ReportDir(Path(temporary), kept=False)
        return

    path = output_dir or DEFAULT_OUTPUT_DIR
    owned = output_dir is None or not path.exists()
    path.mkdir(parents=True, exist_ok=True)
    ignore = path / ".gitignore"
    if owned and not ignore.exists():
        ignore.write_text(GITIGNORE, encoding="utf-8")
    yield ReportDir(path, kept=True)

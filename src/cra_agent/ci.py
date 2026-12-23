"""Detect build metadata from the CI environment.

Only the variables read below are ever looked at; nothing else from the environment is sent.
"""

import re
import subprocess
from collections.abc import Callable, Mapping
from typing import Literal

from pydantic import BaseModel

CIProvider = Literal["github", "gitlab", "azure", "bitbucket", "jenkins", "local"]
RefType = Literal["branch", "tag"]

GitRunner = Callable[[list[str]], str | None]


class BuildContext(BaseModel):
    ci_provider: CIProvider
    commit_sha: str | None
    ref: str | None
    ref_type: RefType | None
    pipeline_url: str | None
    # Repository name without owner; the default product name in the SBOM.
    repository: str | None = None

    @property
    def release_version(self) -> str | None:
        """A build is a release only when it was triggered by a tag."""
        return self.ref if self.ref_type == "tag" else None


def run_git(args: list[str]) -> str | None:
    try:
        # S603/S607: argv is fixed by this module; `git` is resolved from PATH on purpose.
        completed = subprocess.run(  # noqa: S603
            ["git", *args],  # noqa: S607
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return completed.stdout.strip() or None


def _last_segment(value: str | None) -> str | None:
    if not value:
        return None
    # Handles paths, URLs and scp-style remotes such as git@host:owner/repo.
    return re.split(r"[/:]", value.rstrip("/"))[-1] or None


def _strip_git_suffix(url: str | None) -> str | None:
    return url.removesuffix(".git") if url else None


def _branch_or_tag(tag: str | None, branch: str | None) -> tuple[str | None, RefType | None]:
    if tag:
        return tag, "tag"
    if branch:
        return branch, "branch"
    return None, None


def _github(env: Mapping[str, str]) -> BuildContext:
    ref_type: RefType | None = "tag" if env.get("GITHUB_REF_TYPE") == "tag" else "branch"
    # On pull requests GITHUB_REF_NAME is "<n>/merge"; the head branch is more useful.
    ref = env.get("GITHUB_HEAD_REF") or env.get("GITHUB_REF_NAME")
    run_url = None
    if env.get("GITHUB_SERVER_URL") and env.get("GITHUB_REPOSITORY") and env.get("GITHUB_RUN_ID"):
        run_url = (
            f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}"
            f"/actions/runs/{env['GITHUB_RUN_ID']}"
        )
    return BuildContext(
        ci_provider="github",
        commit_sha=env.get("GITHUB_SHA"),
        ref=ref,
        ref_type=ref_type if ref else None,
        pipeline_url=run_url,
        repository=_last_segment(env.get("GITHUB_REPOSITORY")),
    )


def _gitlab(env: Mapping[str, str]) -> BuildContext:
    ref, ref_type = _branch_or_tag(env.get("CI_COMMIT_TAG"), env.get("CI_COMMIT_REF_NAME"))
    return BuildContext(
        ci_provider="gitlab",
        commit_sha=env.get("CI_COMMIT_SHA"),
        ref=ref,
        ref_type=ref_type,
        pipeline_url=env.get("CI_PIPELINE_URL"),
        repository=env.get("CI_PROJECT_NAME"),
    )


def _azure(env: Mapping[str, str]) -> BuildContext:
    # On pull requests BUILD_SOURCEBRANCH is refs/pull/<n>/merge. BUILD_SOURCEBRANCHNAME is only
    # the last segment of a name: "tools" for the branch feature/tools.
    source_ref = env.get("SYSTEM_PULLREQUEST_SOURCEBRANCH") or env.get("BUILD_SOURCEBRANCH", "")
    tag = source_ref.removeprefix("refs/tags/") if source_ref.startswith("refs/tags/") else None
    branch = source_ref.removeprefix("refs/heads/") or env.get("BUILD_SOURCEBRANCHNAME")
    ref, ref_type = _branch_or_tag(tag, branch)
    run_url = None
    if (
        env.get("SYSTEM_COLLECTIONURI")
        and env.get("SYSTEM_TEAMPROJECT")
        and env.get("BUILD_BUILDID")
    ):
        run_url = (
            f"{env['SYSTEM_COLLECTIONURI']}{env['SYSTEM_TEAMPROJECT']}"
            f"/_build/results?buildId={env['BUILD_BUILDID']}"
        )
    return BuildContext(
        ci_provider="azure",
        commit_sha=env.get("BUILD_SOURCEVERSION"),
        ref=ref,
        ref_type=ref_type,
        pipeline_url=run_url,
        repository=_last_segment(env.get("BUILD_REPOSITORY_NAME")),
    )


def _bitbucket(env: Mapping[str, str]) -> BuildContext:
    ref, ref_type = _branch_or_tag(env.get("BITBUCKET_TAG"), env.get("BITBUCKET_BRANCH"))
    run_url = None
    if env.get("BITBUCKET_REPO_FULL_NAME"):
        run_url = (
            f"https://bitbucket.org/{env['BITBUCKET_REPO_FULL_NAME']}"
            f"/pipelines/results/{env['BITBUCKET_BUILD_NUMBER']}"
        )
    return BuildContext(
        ci_provider="bitbucket",
        commit_sha=env.get("BITBUCKET_COMMIT"),
        ref=ref,
        ref_type=ref_type,
        pipeline_url=run_url,
        repository=env.get("BITBUCKET_REPO_SLUG"),
    )


def _jenkins(env: Mapping[str, str]) -> BuildContext:
    branch = env.get("BRANCH_NAME") or env.get("GIT_BRANCH", "").removeprefix("origin/") or None
    ref, ref_type = _branch_or_tag(env.get("TAG_NAME"), branch)
    return BuildContext(
        ci_provider="jenkins",
        commit_sha=env.get("GIT_COMMIT"),
        ref=ref,
        ref_type=ref_type,
        pipeline_url=env.get("BUILD_URL"),
        repository=_last_segment(_strip_git_suffix(env.get("GIT_URL"))),
    )


def _local(git: GitRunner) -> BuildContext:
    tag = git(["describe", "--exact-match", "--tags", "HEAD"])
    branch = git(["rev-parse", "--abbrev-ref", "HEAD"])
    ref, ref_type = _branch_or_tag(tag, None if branch == "HEAD" else branch)
    return BuildContext(
        ci_provider="local",
        commit_sha=git(["rev-parse", "HEAD"]),
        ref=ref,
        ref_type=ref_type,
        pipeline_url=None,
        # The origin URL names the repository even when the checkout is mounted elsewhere
        # (e.g. /workspace in Docker); the top-level directory is the fallback.
        repository=_last_segment(_strip_git_suffix(git(["config", "--get", "remote.origin.url"])))
        or _last_segment(git(["rev-parse", "--show-toplevel"])),
    )


def detect_build_context(env: Mapping[str, str], git: GitRunner = run_git) -> BuildContext:
    if env.get("GITHUB_ACTIONS") == "true":
        return _github(env)
    if env.get("GITLAB_CI") == "true":
        return _gitlab(env)
    if env.get("TF_BUILD", "").lower() == "true":
        return _azure(env)
    if env.get("BITBUCKET_BUILD_NUMBER"):
        return _bitbucket(env)
    if env.get("JENKINS_URL"):
        return _jenkins(env)
    return _local(git)

import pytest

from cra_agent.ci import BuildContext, detect_build_context


def _no_git(_: list[str]) -> str | None:
    raise AssertionError("git must not be called inside a CI provider")


def test_github_tag_build_is_a_release() -> None:
    context = detect_build_context(
        {
            "GITHUB_ACTIONS": "true",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_REF_NAME": "v1.4.2",
            "GITHUB_REF_TYPE": "tag",
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_REPOSITORY": "acme/router-fw",
            "GITHUB_RUN_ID": "42",
        },
        git=_no_git,
    )

    assert context == BuildContext(
        ci_provider="github",
        commit_sha="a" * 40,
        ref="v1.4.2",
        ref_type="tag",
        pipeline_url="https://github.com/acme/router-fw/actions/runs/42",
        repository="router-fw",
    )
    assert context.release_version == "v1.4.2"


def test_github_pull_request_uses_head_branch() -> None:
    context = detect_build_context(
        {
            "GITHUB_ACTIONS": "true",
            "GITHUB_REF_NAME": "17/merge",
            "GITHUB_HEAD_REF": "feature/login",
            "GITHUB_REF_TYPE": "branch",
        },
        git=_no_git,
    )

    assert (context.ref, context.ref_type, context.release_version) == (
        "feature/login",
        "branch",
        None,
    )


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        (
            {
                "GITLAB_CI": "true",
                "CI_COMMIT_SHA": "b" * 40,
                "CI_COMMIT_TAG": "2.0.0",
                "CI_COMMIT_REF_NAME": "2.0.0",
                "CI_PIPELINE_URL": "https://gitlab.example/p/-/pipelines/7",
            },
            ("gitlab", "b" * 40, "2.0.0", "tag", "https://gitlab.example/p/-/pipelines/7"),
        ),
        (
            {
                "TF_BUILD": "True",
                "BUILD_SOURCEVERSION": "c" * 40,
                "BUILD_SOURCEBRANCH": "refs/heads/feature/tools",
                "BUILD_SOURCEBRANCHNAME": "tools",
                "SYSTEM_COLLECTIONURI": "https://dev.azure.com/acme/",
                "SYSTEM_TEAMPROJECT": "fw",
                "BUILD_BUILDID": "9",
            },
            (
                "azure",
                "c" * 40,
                "feature/tools",
                "branch",
                "https://dev.azure.com/acme/fw/_build/results?buildId=9",
            ),
        ),
        (
            {
                "TF_BUILD": "True",
                "BUILD_SOURCEVERSION": "c" * 40,
                "BUILD_SOURCEBRANCH": "refs/tags/v3.1.0",
                "BUILD_SOURCEBRANCHNAME": "v3.1.0",
            },
            ("azure", "c" * 40, "v3.1.0", "tag", None),
        ),
        (
            {
                "BITBUCKET_BUILD_NUMBER": "5",
                "BITBUCKET_COMMIT": "d" * 40,
                "BITBUCKET_BRANCH": "develop",
                "BITBUCKET_REPO_FULL_NAME": "acme/cam",
            },
            (
                "bitbucket",
                "d" * 40,
                "develop",
                "branch",
                "https://bitbucket.org/acme/cam/pipelines/results/5",
            ),
        ),
        (
            {
                "JENKINS_URL": "https://ci.acme/",
                "GIT_COMMIT": "e" * 40,
                "GIT_BRANCH": "origin/release",
                "BUILD_URL": "https://ci.acme/job/fw/3/",
            },
            ("jenkins", "e" * 40, "release", "branch", "https://ci.acme/job/fw/3/"),
        ),
    ],
)
def test_other_providers(env: dict[str, str], expected: tuple[object, ...]) -> None:
    context = detect_build_context(env, git=_no_git)

    assert (
        context.ci_provider,
        context.commit_sha,
        context.ref,
        context.ref_type,
        context.pipeline_url,
    ) == expected


def test_local_falls_back_to_git() -> None:
    answers = {
        ("describe", "--exact-match", "--tags", "HEAD"): None,
        ("rev-parse", "--abbrev-ref", "HEAD"): "main",
        ("rev-parse", "HEAD"): "f" * 40,
        ("config", "--get", "remote.origin.url"): None,
        ("rev-parse", "--show-toplevel"): "/home/dev/router-fw",
    }

    context = detect_build_context({}, git=lambda args: answers[tuple(args)])

    assert context == BuildContext(
        ci_provider="local",
        commit_sha="f" * 40,
        ref="main",
        ref_type="branch",
        pipeline_url=None,
        repository="router-fw",
    )


def test_local_detached_head_without_tag_has_no_ref() -> None:
    answers = {
        ("describe", "--exact-match", "--tags", "HEAD"): None,
        ("rev-parse", "--abbrev-ref", "HEAD"): "HEAD",
        ("rev-parse", "HEAD"): "f" * 40,
        ("config", "--get", "remote.origin.url"): None,
        ("rev-parse", "--show-toplevel"): None,
    }

    context = detect_build_context({}, git=lambda args: answers[tuple(args)])

    assert (context.ref, context.ref_type, context.repository) == (None, None, None)


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({"GITLAB_CI": "true", "CI_PROJECT_NAME": "cam-fw"}, "cam-fw"),
        ({"TF_BUILD": "True", "BUILD_REPOSITORY_NAME": "acme/hub"}, "hub"),
        ({"BITBUCKET_BUILD_NUMBER": "1", "BITBUCKET_REPO_SLUG": "lock"}, "lock"),
        ({"JENKINS_URL": "https://ci/", "GIT_URL": "https://git.acme/fw/gateway.git"}, "gateway"),
    ],
)
def test_repository_name_per_provider(env: dict[str, str], expected: str) -> None:
    assert detect_build_context(env, git=_no_git).repository == expected


@pytest.mark.parametrize(
    "remote",
    [
        "git@github.com:acme/router-fw.git",
        "https://github.com/acme/router-fw.git",
        "ssh://git@git.acme:2222/fw/router-fw",
    ],
)
def test_local_repository_name_prefers_origin_over_mount_directory(remote: str) -> None:
    answers = {
        ("describe", "--exact-match", "--tags", "HEAD"): None,
        ("rev-parse", "--abbrev-ref", "HEAD"): "main",
        ("rev-parse", "HEAD"): "f" * 40,
        ("config", "--get", "remote.origin.url"): remote,
        ("rev-parse", "--show-toplevel"): "/workspace",
    }

    context = detect_build_context({}, git=lambda args: answers[tuple(args)])

    assert context.repository == "router-fw"

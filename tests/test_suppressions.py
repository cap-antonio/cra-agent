from pathlib import Path

import pytest

from cra_agent.suppressions import Suppression, SuppressionError, apply, load


def test_no_file_means_no_suppressions(tmp_path: Path) -> None:
    assert load(tmp_path / "missing.yml") == []


@pytest.mark.parametrize(
    "text",
    [
        "suppressions:\n  - rule: x\n",
        "suppressions:\n  - rule: x\n    justification: '  '\n",
        "suppressions:\n  - path: a/**\n    justification: why\n",
        "suppressions:\n  - rule: x\n    justification: why\n    reason: extra\n",
        "suppressions: [",
    ],
)
def test_every_suppression_has_a_reason_and_a_target(tmp_path: Path, text: str) -> None:
    path = tmp_path / "s.yml"
    path.write_text(text)
    with pytest.raises(SuppressionError):
        load(path)


def test_matching_by_rule_path_and_fingerprint() -> None:
    by_rule = Suppression(rule="cra.python.*", path="tools/**", justification="why")
    assert by_rule.matches("cra.python.eval", "tools/build.py", [])
    assert not by_rule.matches("cra.python.eval", "src/app.py", [])
    assert not by_rule.matches("github-pat", "tools/build.py", [])
    exact = Suppression(fingerprint="abc", justification="why")
    assert exact.matches("any", None, ["abc"]) and not exact.matches("any", None, ["abd"])


def test_apply_replaces_reasonless_suppressions_of_the_scanner() -> None:
    log = {
        "runs": [
            {
                "results": [
                    {"ruleId": "a", "suppressions": [{"kind": "inSource"}]},
                    {"ruleId": "b"},
                ]
            }
        ]
    }
    count = apply(log, [Suppression(rule="b", justification="Accepted risk.")])
    results = log["runs"][0]["results"]
    assert count == 1 and "suppressions" not in results[0]
    assert results[1]["suppressions"][0]["justification"] == "Accepted risk."

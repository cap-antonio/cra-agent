import json

from cra_agent.sarif import sanitize_sarif

SECRET = "AKIAIOSFODNN7EXAMPLE"
CODE = 'query = "SELECT * FROM users WHERE id=" + user_id'


def _log() -> dict[str, object]:
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "semgrep",
                        "version": "1.187.0",
                        "rules": [
                            {
                                "id": "python.sqli",
                                "shortDescription": {"text": "SQL built by concatenation"},
                            }
                        ],
                    }
                },
                "invocations": [
                    {"commandLine": "semgrep --token secret", "environmentVariables": {"X": "y"}}
                ],
                "artifacts": [{"location": {"uri": "app/db.py"}, "contents": {"text": CODE}}],
                "originalUriBaseIds": {"SRCROOT": {"uri": "file:///home/runner/work/repo/"}},
                "results": [
                    {
                        "ruleId": "python.sqli",
                        "level": "error",
                        "message": {"text": f"Found {CODE}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": "app/db.py",
                                        "uriBaseId": "SRCROOT",
                                    },
                                    "region": {
                                        "startLine": 10,
                                        "endLine": 10,
                                        "snippet": {"text": CODE},
                                    },
                                    "contextRegion": {"startLine": 9, "snippet": {"text": CODE}},
                                },
                                "logicalLocations": [{"fullyQualifiedName": "app.db.get_user"}],
                            }
                        ],
                        "codeFlows": [{"message": {"text": CODE}}],
                        "fixes": [
                            {
                                "artifactChanges": [
                                    {"replacements": [{"insertedContent": {"text": CODE}}]}
                                ]
                            }
                        ],
                        "fingerprints": {"matchBasedId/v1": "abc123"},
                        "partialFingerprints": {
                            "matchBasedId/v1": "abc123",
                            "commitSha": "deadbeef",
                            "author": "Jane Developer",
                            "email": "jane@example.com",
                            "commitMessage": "add db layer",
                        },
                        "suppressions": [
                            {"kind": "inSource", "justification": "Input is a validated integer"}
                        ],
                        "properties": {"lines": CODE},
                    },
                    {
                        "ruleId": "generic-api-key",
                        "message": {"text": f"secret {SECRET} detected"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "config.py"},
                                    "region": {"startLine": 3, "snippet": {"text": SECRET}},
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }


def test_no_code_or_secret_survives_anywhere() -> None:
    dumped = json.dumps(sanitize_sarif(_log()))

    assert CODE not in dumped
    assert SECRET not in dumped
    assert "--token" not in dumped
    assert "/home/runner" not in dumped
    assert "get_user" not in dumped


def test_personal_data_is_removed_from_fingerprints() -> None:
    result = sanitize_sarif(_log())["runs"][0]["results"][0]

    assert result["partialFingerprints"] == {"matchBasedId/v1": "abc123", "commitSha": "deadbeef"}


def test_message_is_replaced_by_rule_description_or_rule_id() -> None:
    results = sanitize_sarif(_log())["runs"][0]["results"]

    assert results[0]["message"] == {"text": "SQL built by concatenation"}
    assert results[1]["message"] == {"text": "generic-api-key"}


def test_location_keeps_only_path_and_line_numbers() -> None:
    result = sanitize_sarif(_log())["runs"][0]["results"][0]

    assert result["locations"] == [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": "app/db.py", "uriBaseId": "SRCROOT"},
                "region": {"startLine": 10, "endLine": 10},
            }
        }
    ]


def test_suppression_justification_is_kept() -> None:
    result = sanitize_sarif(_log())["runs"][0]["results"][0]

    assert result["suppressions"] == [
        {"kind": "inSource", "justification": "Input is a validated integer"}
    ]


def test_tool_identity_and_rules_are_kept() -> None:
    driver = sanitize_sarif(_log())["runs"][0]["tool"]["driver"]

    assert driver["name"] == "semgrep"
    assert driver["version"] == "1.187.0"
    assert driver["rules"][0]["id"] == "python.sqli"


def test_rules_keep_only_identity_descriptions_and_classification() -> None:
    log = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "semgrep",
                        "rules": [
                            {
                                "id": "r1",
                                "name": "r1",
                                "shortDescription": {"text": "x" * 5000, "markdown": CODE},
                                "help": {"text": CODE, "markdown": CODE},
                                "defaultConfiguration": {"level": "error", "rank": 5},
                                "properties": {"tags": ["CWE-89"], "precision": "high", "x": CODE},
                            }
                        ],
                    }
                },
                "automationDetails": {"id": "ci/1", "description": {"text": CODE}},
                "results": [],
            }
        ],
    }
    rule = sanitize_sarif(log)["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule == {
        "id": "r1",
        "name": "r1",
        "shortDescription": {"text": "x" * 2000},
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["CWE-89"], "precision": "high"},
    }
    assert sanitize_sarif(log)["runs"][0]["automationDetails"] == {"id": "ci/1"}


def test_text_in_fingerprints_and_reasonless_suppressions_are_dropped() -> None:
    log = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "semgrep"}},
                "results": [
                    {
                        "ruleId": "r1",
                        "message": {"text": "m"},
                        "fingerprints": {"matchBasedId/v1": "requires login", "h/v1": "ab12"},
                        "suppressions": [{"kind": "inSource"}],
                    }
                ],
            }
        ],
    }
    result = sanitize_sarif(log)["runs"][0]["results"][0]
    assert result["fingerprints"] == {"h/v1": "ab12"} and "suppressions" not in result

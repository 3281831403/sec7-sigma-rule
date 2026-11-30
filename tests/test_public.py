"""Public contract tests for Sigma style detection rules."""

from __future__ import annotations

import pytest

from sigmarule import (
    advance_rule,
    evaluate_condition,
    match_field,
    open_rule,
    parse_condition,
    parse_field,
)


def rule(condition="selection and not filter"):
    return {
        "title": "suspicious powershell",
        "logsource": {"product": "windows"},
        "detection": {
            "selection": [{"field": "CommandLine|contains", "value": "powershell"}],
            "filter": [{"field": "CommandLine|contains", "value": "legit"}],
        },
        "condition": condition,
    }


def test_field_modifiers_are_canonical() -> None:
    assert parse_field("CommandLine|contains|all") == {
        "name": "commandline",
        "modifiers": ["all", "contains"],
    }
    assert parse_field("Image") == {"name": "image", "modifiers": []}
    with pytest.raises(ValueError):
        parse_field("CommandLine|contains|contains")
    with pytest.raises(ValueError):
        parse_field("CommandLine|regex")


def test_values_match_case_insensitively_and_regexes_are_anchored() -> None:
    spec = {"field": "commandline", "mode": "contains", "values": ["powershell"], "all": False}
    assert match_field({"commandline": "C:\\Windows\\PowerShell.exe -enc"}, spec) is True
    regex = {"field": "commandline", "mode": "re", "values": ["cmd\\.exe"], "all": False}
    assert match_field({"commandline": "prefix cmd.exe suffix"}, regex) is False
    assert match_field({"commandline": "cmd.exe"}, regex) is True
    assert match_field({}, spec) is False


def test_all_modifier_requires_every_value() -> None:
    spec = {"field": "commandline", "mode": "contains", "values": ["a", "b"], "all": True}
    assert match_field({"commandline": "a b"}, spec) is True
    assert match_field({"commandline": "a"}, spec) is False
    loose = {"field": "commandline", "mode": "contains", "values": ["a", "b"], "all": False}
    assert match_field({"commandline": "a"}, loose) is True


def test_condition_counts_and_thresholds() -> None:
    tree = parse_condition("1 of them")
    assert tree == {"op": "of", "count": 1}
    assert evaluate_condition(tree, {"a": True, "b": False}) is True
    assert evaluate_condition({"op": "of", "count": 2}, {"a": True, "b": True, "c": True}) is True
    assert evaluate_condition({"op": "of", "count": 3}, {"a": True, "b": True, "c": True}) is True
    assert evaluate_condition({"op": "of", "count": 4}, {"a": True, "b": True, "c": True}) is False


def test_rule_stages_run_in_order() -> None:
    session = open_rule(rule())
    with pytest.raises(ValueError):
        advance_rule(session, "compiled")
    assert session["stage"] == "received"
    parsed = advance_rule(session, "parsed")
    assert parsed["tree"]["op"] == "and"
    with pytest.raises(ValueError):
        advance_rule(parsed, "parsed")
    assert parsed["stage"] == "parsed"
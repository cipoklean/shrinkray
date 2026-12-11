"""Tests for the approval-gated apply tool and sample-workspace tools."""

from __future__ import annotations

import json

import pytest

from shrinkray.agents import make_apply_tool
from shrinkray.config_io import validate_with_openminion
from shrinkray.sample_tools import (
    check_docstrings,
    delete_repo_file,
    list_repo_files,
    read_repo_file,
    write_audit_note,
)


@pytest.fixture()
def workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("SHRINKRAY_SAMPLE_ROOT", str(tmp_path))
    (tmp_path / "mod.py").write_text("def f():\n    pass\n")
    return tmp_path


def test_list_repo_files(workspace):
    assert "mod.py" in list_repo_files()


def test_read_repo_file(workspace):
    assert "def f" in read_repo_file(path="mod.py")


def test_check_docstrings_finds_missing(workspace):
    report = check_docstrings(path="mod.py")
    assert "function f" in report or "f" in report


def test_write_audit_note_inside_workspace(workspace):
    write_audit_note(path="AUDIT.md", content="report")
    assert (workspace / "AUDIT.md").read_text() == "report"


def test_workspace_escape_blocked(workspace):
    with pytest.raises(ValueError):
        read_repo_file(path="../outside.txt")
    with pytest.raises(ValueError):
        delete_repo_file(path="/etc/passwd")


def test_apply_tool_writes_valid_candidate(tmp_path):
    config = tmp_path / "agents.json"
    config.write_text(json.dumps({"agents": {"openminion": {"provider": "ollama"}}}))
    candidate = {
        "agents": {"openminion": {"provider": "ollama"}},
        "action_policy": {
            "mode": "ask",
            "default_action": "require_confirm",
            "allow_read_only_without_prompt": True,
            "rules": [
                {"match": {"tool_name": "read_repo_file", "min_risk_class": ""}, "mode": "auto"}
            ],
        },
    }
    candidate_path = tmp_path / "candidate.json"
    candidate_path.write_text(json.dumps(candidate))

    apply_tool = make_apply_tool()
    result = apply_tool(config_path=str(config), candidate_path=str(candidate_path))
    assert "hardened config written" in result
    written = json.loads(config.read_text())
    assert written["action_policy"]["mode"] == "ask"
    # backup created
    assert list(tmp_path.glob("agents.backup-*.json"))
    # final config passes OpenMinion's own parser
    validate_with_openminion(written)


def test_apply_tool_rejects_invalid_candidate(tmp_path):
    config = tmp_path / "agents.json"
    config.write_text(json.dumps({"original": True}))
    bad_candidate = {
        "action_policy": {
            "mode": "ask",
            "rules": [{"match": {"tool_name": "bad*glob", "min_risk_class": ""}, "mode": "block"}],
        }
    }
    candidate_path = tmp_path / "candidate.json"
    candidate_path.write_text(json.dumps(bad_candidate))

    apply_tool = make_apply_tool()
    with pytest.raises(Exception):
        apply_tool(config_path=str(config), candidate_path=str(candidate_path))
    # config untouched after rejection
    assert json.loads(config.read_text()) == {"original": True}

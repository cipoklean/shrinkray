"""Tests for shrinkray.grounding — hallucinated citation detection + repair."""

from __future__ import annotations

from shrinkray.agents import PolicyAuditSummary
from shrinkray.grounding import (
    build_repair_prompt,
    check_grounding,
    extract_cited_tools,
)

VALID = {"list_repo_files", "read_repo_file", "write_audit_note", "delete_repo_file"}


def _summary(cited=None, summary="", narrative=""):
    return PolicyAuditSummary(
        summary=summary or "did things",
        risk_narrative=narrative or "some risk",
        cited_tools=cited or [],
    )


def test_extract_cited_tools_from_structured_field():
    output = _summary(cited=["read_repo_file", "delete_repo_file"])
    cited = extract_cited_tools(output, VALID)
    assert set(cited) == {"read_repo_file", "delete_repo_file"}


def test_extract_cited_tools_scans_narrative_for_real_names():
    output = _summary(narrative="the delete_repo_file tool is dangerous here")
    cited = extract_cited_tools(output, VALID)
    assert "delete_repo_file" in cited


def test_grounding_passes_when_all_cited_exist():
    result = check_grounding(["read_repo_file"], VALID)
    assert result.grounded
    assert result.missing == []


def test_grounding_flags_hallucinated_names():
    result = check_grounding(["read_repo_file", "nuke_everything"], VALID)
    assert not result.grounded
    assert result.missing == ["nuke_everything"]


def test_repair_prompt_lists_missing_and_valid():
    prompt = build_repair_prompt(["nuke_everything"], sorted(VALID))
    assert "nuke_everything" in prompt
    assert "read_repo_file" in prompt
    assert "hallucination" in prompt.lower() or "do not exist" in prompt


def test_word_boundary_matching_no_false_positives():
    # 'read_repo_file_extra' should not count as citing 'read_repo_file'
    output = _summary(narrative="read_repo_file_extra is not a real citation target")
    cited = extract_cited_tools(output, VALID)
    assert "read_repo_file" not in cited

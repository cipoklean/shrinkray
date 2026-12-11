"""Tests for shrinkray.tracing — argument capture and hash correlation."""

from __future__ import annotations

import json

from openminion.modules.tool.plugin_api import stable_invocation_hash

from shrinkray.tracing import TraceWriter, correlate_args_by_hash



def test_trace_writer_records_invocation_hash(tmp_path):
    writer = TraceWriter(tmp_path / "trace.jsonl")
    args = {"path": "main.py"}
    expected = stable_invocation_hash(tool="read_repo_file", method="default", args=args)
    actual = writer.record(tool_name="read_repo_file", args=args)
    assert actual == expected
    rows = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
    assert len(rows) == 1
    assert rows[0]["invocation_hash"] == expected
    assert rows[0]["args"] == args


def test_build_toolset_traced_records_invocations(tmp_path, monkeypatch):
    from shrinkray.sample_tools import build_toolset

    monkeypatch.setenv("SHRINKRAY_SAMPLE_ROOT", str(tmp_path))
    (tmp_path / "x.py").write_text("print(1)")
    writer = TraceWriter(tmp_path / "trace.jsonl")
    tools = build_toolset(writer)
    by_name = {fn.tool_decl.name: fn for fn in tools}
    assert hasattr(by_name["read_repo_file"], "tool_family_spec")
    result = by_name["read_repo_file"](path="x.py")
    assert result == "print(1)"
    rows = (tmp_path / "trace.jsonl").read_text().splitlines()
    assert len(rows) == 1
    assert json.loads(rows[0])["args"] == {"path": "x.py"}


def test_correlate_args_by_hash(tmp_path):
    writer = TraceWriter(tmp_path / "trace.jsonl")
    args = {"path": "a.py"}
    h = writer.record(tool_name="read_repo_file", args=args)
    from shrinkray.trace import read_trace_jsonl

    trace = read_trace_jsonl(tmp_path / "trace.jsonl")
    by_hash = correlate_args_by_hash([], trace)
    assert by_hash == {h: args}

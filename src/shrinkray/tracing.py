"""Argument-level invocation tracing for shrinkray recorder runs.

OpenMinion's ``policy.db`` is the authoritative decision ledger but stores only
``invocation_hash`` -- never arguments. ``traced`` wraps a ``@tool`` function
so each invocation appends one JSONL row keyed by the exact same
``stable_invocation_hash`` the policy engine computes, enabling precise
correlation between decisions and the arguments that caused them.
"""

from __future__ import annotations

import functools
import json
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from openminion.modules.tool.plugin_api import stable_invocation_hash

_lock = threading.Lock()


def _jsonable(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    return repr(value)


class TraceWriter:
    """Append-only JSONL writer for tool invocations."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, *, tool_name: str, args: dict[str, Any]) -> str:
        invocation_hash = stable_invocation_hash(tool=tool_name, method="default", args=args)
        row = {
            "invocation_id": uuid.uuid4().hex,
            "invocation_hash": invocation_hash,
            "tool": tool_name,
            "method": "default",
            "args": _jsonable(args),
            "ts": time.time(),
        }
        with _lock:
            with self.path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(row, sort_keys=True) + "\n")
        return invocation_hash


def traced(func: Callable[..., Any], writer: TraceWriter) -> Callable[..., Any]:
    """Wrap a ``@tool``-decorated function with argument tracing.

    The wrapper preserves the attributes OpenMinion's ``Agent`` inspects
    (``tool_decl``, ``tool_family_spec``, ``tool_args_model``) so the traced
    tool registers exactly like the original.
    """
    tool_decl = getattr(func, "tool_decl", None)
    tool_name = str(getattr(tool_decl, "name", "") or getattr(func, "__name__", "tool"))

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        call_args = _bind_args(func, args, kwargs)
        writer.record(tool_name=tool_name, args=call_args)
        return func(*args, **kwargs)

    for attr in ("tool_decl", "tool_family_spec", "tool_args_model"):
        if hasattr(func, attr):
            setattr(wrapper, attr, getattr(func, attr))
    return wrapper


def _bind_args(func: Callable[..., Any], args: tuple, kwargs: dict) -> dict[str, Any]:
    import inspect

    try:
        signature = inspect.signature(func)
        bound = signature.bind_partial(*args, **kwargs)
        bound.apply_defaults()
        return {key: _jsonable(value) for key, value in bound.arguments.items()}
    except (TypeError, ValueError):
        return {f"arg{idx}": _jsonable(value) for idx, value in enumerate(args)} | {
            str(key): _jsonable(value) for key, value in kwargs.items()
        }


def correlate_args_by_hash(
    records: list, args_trace: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """Map invocation_hash -> args for merging into decision rows.

    The JSONL trace rows are keyed by invocation id; this re-keys them by the
    hash that ``policy.db`` actually stores.
    """
    by_hash: dict[str, dict[str, Any]] = {}
    for row in args_trace.values():
        row_hash = row.get("invocation_hash")
        if row_hash and isinstance(row.get("args"), dict):
            by_hash.setdefault(str(row_hash), row["args"])
    return by_hash

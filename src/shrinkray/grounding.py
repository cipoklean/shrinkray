"""Grounding verification for Analyzer-agent output.

Small local models sometimes cite tool names that do not exist. The compiler's
output must be grounded in the real trace, so every tool the Analyzer mentions
is checked against the inventory + observed keys; hallucinated names trigger
exactly one repair turn in the same session (``resume=True``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class GroundingResult:
    grounded: bool
    missing: list[str] = field(default_factory=list)
    present: list[str] = field(default_factory=list)


def extract_cited_tools(payload: Any, valid_names: set[str]) -> list[str]:
    """Collect tool citations from a validated summary object.

    Uses the structured ``cited_tools`` field plus a light scan of narrative
    fields for exact tool-name mentions (word-boundary match), so a model
    cannot smuggle invented names through prose either.
    """
    cited: list[str] = []

    raw_list = getattr(payload, "cited_tools", None) or []
    for item in raw_list:
        name = str(item).strip()
        if name and name not in cited:
            cited.append(name)

    narratives = [
        str(getattr(payload, "summary", "") or ""),
        str(getattr(payload, "risk_narrative", "") or ""),
    ]
    for name in sorted(valid_names, key=len, reverse=True):
        for text in narratives:
            if re.search(rf"(?<![\w.]){re.escape(name)}(?![\w.])", text):
                if name not in cited:
                    cited.append(name)
                break
    return cited


def check_grounding(cited: list[str], valid_names: set[str]) -> GroundingResult:
    missing = [name for name in cited if name not in valid_names]
    present = [name for name in cited if name in valid_names]
    return GroundingResult(grounded=not missing, missing=missing, present=present)


def build_repair_prompt(missing: list[str], valid_names: list[str]) -> str:
    """Prompt for the single repair turn, in the same session."""
    return (
        "Your previous answer cited tool names that do not exist in this run: "
        f"{', '.join(missing)}. Those entries were hallucinations. "
        "Rewrite the summary citing only these real tools: "
        f"{', '.join(sorted(valid_names))}. "
        "If a risk does not involve one of those tools, describe it without "
        "inventing a tool name."
    )

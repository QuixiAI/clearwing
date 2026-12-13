"""Offline security taxonomy lookup tool (MITRE ATT&CK, OWASP WSTG, MITRE CWE)."""

from __future__ import annotations

import json
from typing import Any, Literal, cast

from clearwing.agent.tooling import tool
from clearwing.knowledge import KnowledgeSource, get_default_pack

_VALID_SOURCES: frozenset[str] = frozenset({"attack", "wstg", "cwe", "all"})


@tool
def knowledge_lookup(source: str, query: str, limit: int = 10) -> str:
    """Look up MITRE ATT&CK, OWASP WSTG, or MITRE CWE entries offline.

    Args:
        source: Taxonomy to search: ``attack``, ``wstg``, ``cwe``, or ``all``.
        query: Exact ID (e.g. ``T1190``, ``WSTG-INPV-05``, ``CWE-89``) or keywords.
        limit: Maximum number of results to return (1-50, default 10).

    Returns:
        JSON string containing matched taxonomy entries, canonical URLs, and
        truncation metadata.
    """
    normalized = source.strip().lower()
    if normalized not in _VALID_SOURCES:
        return json.dumps(
            {
                "error": f"Invalid source '{source}'. Expected one of: attack, wstg, cwe, all.",
                "results": [],
            },
            indent=2,
        )

    try:
        typed_source = cast(KnowledgeSource, cast(Literal["attack", "wstg", "cwe", "all"], normalized))
        payload = get_default_pack().lookup(typed_source, query, limit=limit)
        return json.dumps(payload, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc), "results": []}, indent=2)


def get_taxonomy_tools() -> list[Any]:
    """Return the taxonomy lookup tools for agent registration."""
    return [knowledge_lookup]

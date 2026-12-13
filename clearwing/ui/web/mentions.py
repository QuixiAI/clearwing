"""Structured ``@[kind#id]`` chat mention parser and validator."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

ALLOWED_MENTION_KINDS: frozenset[str] = frozenset({"finding", "asset", "endpoint", "session"})

_MENTION_RE = re.compile(r"@\[([a-zA-Z0-9_-]+)#([a-zA-Z0-9_.:/-]+)\]")


@dataclass(frozen=True)
class ChatMention:
    """A validated structured reference to a Clearwing domain record."""

    kind: str
    record_id: str


def parse_chat_mentions(
    text: str,
    *,
    max_mentions: int = 10,
    allowed_kinds: frozenset[str] = ALLOWED_MENTION_KINDS,
    validator_fn: Callable[[ChatMention], bool] | None = None,
) -> list[ChatMention]:
    """Parse and validate ``@[kind#id]`` mentions from ``text``.

    Raises ``ValueError`` when:
    - more than ``max_mentions`` mentions appear in ``text``,
    - any mention uses a ``kind`` outside ``allowed_kinds``, or
    - ``validator_fn`` is provided and returns ``False`` for any parsed mention.
    """
    if max_mentions < 0:
        raise ValueError("max_mentions must be >= 0")

    matches = _MENTION_RE.findall(text)
    if len(matches) > max_mentions:
        raise ValueError(
            f"Too many mentions: found {len(matches)}, maximum allowed is {max_mentions}"
        )

    mentions: list[ChatMention] = []
    seen: set[ChatMention] = set()
    for raw_kind, record_id in matches:
        kind = raw_kind.lower()
        if kind not in allowed_kinds:
            allowed_str = ", ".join(sorted(allowed_kinds))
            raise ValueError(
                f"Unsupported mention kind {raw_kind!r}; expected one of: {allowed_str}"
            )
        mention = ChatMention(kind=kind, record_id=record_id)
        if validator_fn is not None and not validator_fn(mention):
            raise ValueError(f"Unknown mention reference: @[{mention.kind}#{mention.record_id}]")
        if mention not in seen:
            seen.add(mention)
            mentions.append(mention)

    return mentions


__all__ = [
    "ALLOWED_MENTION_KINDS",
    "ChatMention",
    "parse_chat_mentions",
]

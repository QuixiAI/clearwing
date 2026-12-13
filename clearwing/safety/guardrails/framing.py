from __future__ import annotations

PLATFORM_CONTROL_PREFIX = "[Clearwing platform control, not target defense]"


def format_platform_block(reason: str, next_step: str = "", *, max_chars: int = 4000) -> str:
    """Format a platform-control block message clearly distinct from target defenses."""
    cleaned_reason = reason.strip()
    cleaned_next = next_step.strip()

    parts = [PLATFORM_CONTROL_PREFIX]
    if cleaned_reason:
        parts.append(cleaned_reason)
    if cleaned_next:
        parts.append(f"Next step: {cleaned_next}")

    message = " ".join(parts)
    if max_chars <= 0:
        return ""
    if len(message) <= max_chars:
        return message
    if max_chars <= 3:
        return message[:max_chars]
    return f"{message[: max_chars - 3].rstrip()}..."

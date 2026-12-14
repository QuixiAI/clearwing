"""Provider-neutral 33-action browser automation contract.

Decouples agent browser tools from any single backend (Playwright, Obscura Rust MCP,
or remote CDP) with bounded request/response payloads and strict http(s) URL validation.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlparse

MAX_BROWSER_REQUEST_BYTES: int = 256 * 1024
MAX_BROWSER_TEXT_CHARS: int = 40_000


class BrowserAction(str, Enum):
    """Canonical 33-action browser contract."""

    NAVIGATE = "navigate"
    BACK = "back"
    FORWARD = "forward"
    RELOAD = "reload"
    SNAPSHOT = "snapshot"
    MARKDOWN = "markdown"
    HTML = "html"
    TEXT = "text"
    LINKS = "links"
    FORMS = "forms"
    CLICK = "click"
    DBLCLICK = "dblclick"
    HOVER = "hover"
    FILL = "fill"
    FILL_FORM = "fill_form"
    SELECT = "select"
    PRESS = "press"
    SCROLL = "scroll"
    WAIT_FOR = "wait_for"
    EVALUATE = "evaluate"
    NETWORK_LIST = "network_list"
    CONSOLE_LIST = "console_list"
    COOKIES_GET = "cookies_get"
    COOKIES_SET = "cookies_set"
    COOKIES_CLEAR = "cookies_clear"
    STORAGE_GET = "storage_get"
    STORAGE_SET = "storage_set"
    TAB_LIST = "tab_list"
    TAB_NEW = "tab_new"
    TAB_SELECT = "tab_select"
    TAB_CLOSE = "tab_close"
    SCREENSHOT = "screenshot"
    CAPABILITIES = "capabilities"


def validate_browser_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Browser URL must use http:// or https:// with a host: {url!r}")
    return url


@dataclass(frozen=True)
class BrowserRequest:
    """Validated provider-neutral browser action request."""

    action: BrowserAction
    params: dict[str, Any] = field(default_factory=dict)
    tab: str = "default"

    def __post_init__(self) -> None:
        encoded = json.dumps(self.params, default=str).encode("utf-8")
        if len(encoded) > MAX_BROWSER_REQUEST_BYTES:
            raise ValueError(f"BrowserRequest exceeds {MAX_BROWSER_REQUEST_BYTES} bytes")
        if self.action == BrowserAction.NAVIGATE and "url" in self.params:
            validate_browser_url(str(self.params["url"]))


@dataclass(frozen=True)
class BrowserResponse:
    """Bounded browser action response."""

    ok: bool
    action: BrowserAction
    data: Any = None
    error: str = ""
    truncated: bool = False

    @classmethod
    def from_text(cls, action: BrowserAction, text: str) -> BrowserResponse:
        if len(text) > MAX_BROWSER_TEXT_CHARS:
            return cls(
                ok=True,
                action=action,
                data=text[:MAX_BROWSER_TEXT_CHARS],
                truncated=True,
            )
        return cls(ok=True, action=action, data=text, truncated=False)


@runtime_checkable
class BrowserBackend(Protocol):
    """Protocol implemented by Playwright or Obscura MCP browser backends."""

    name: str

    def execute(self, request: BrowserRequest) -> BrowserResponse: ...
    def close(self) -> None: ...

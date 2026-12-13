"""External HTTP capture ingestion (e.g. Chrome extension) into TrafficStore."""

from __future__ import annotations

import base64
from collections.abc import Sequence
from typing import Any

from clearwing.traffic.store import INLINE_BODY_LIMIT, TrafficStore


def _coerce_body(raw: Any, encoding: str | None, max_body_bytes: int) -> bytes:
    if raw is None:
        return b""
    if isinstance(raw, bytes):
        return raw[:max_body_bytes]
    if isinstance(raw, str):
        if (encoding or "").lower() == "base64":
            try:
                decoded = base64.b64decode(raw)
                return decoded[:max_body_bytes]
            except ValueError:
                return raw.encode("utf-8", errors="replace")[:max_body_bytes]
        return raw.encode("utf-8", errors="replace")[:max_body_bytes]
    return b""


def _coerce_headers(raw: Any) -> list[tuple[str, str]]:
    if isinstance(raw, dict):
        return [(str(k), str(v)) for k, v in raw.items()]
    if isinstance(raw, list):
        out: list[tuple[str, str]] = []
        for item in raw:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                out.append((str(item[0]), str(item[1])))
            elif isinstance(item, dict) and "name" in item:
                out.append((str(item["name"]), str(item.get("value", ""))))
        return out
    return []


def ingest_external_exchanges(
    store: TrafficStore,
    batch: Sequence[dict[str, Any]],
    *,
    max_batch: int = 50,
    max_body_bytes: int = INLINE_BODY_LIMIT,
) -> int:
    """Ingest external HTTP captures through TrafficStore and FTS5.

    Caps the number of records processed to *max_batch* and bounds each
    request/response body to *max_body_bytes*.
    """
    ingested = 0
    for item in batch[: max(0, max_batch)]:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "").strip()
        if not url:
            continue
        method = str(item.get("method") or "GET").upper()
        req_headers = _coerce_headers(item.get("request_headers"))
        resp_headers = _coerce_headers(item.get("response_headers"))
        req_body = _coerce_body(
            item.get("request_body"),
            item.get("request_body_encoding"),
            max_body_bytes,
        )
        resp_body = _coerce_body(
            item.get("response_body"),
            item.get("response_body_encoding"),
            max_body_bytes,
        )
        tags = item.get("tags")
        tag_list = [str(t) for t in tags] if isinstance(tags, list) else []

        ex_id = store.record_exchange(
            exchange_id=str(item["id"]) if item.get("id") else None,
            method=method,
            url=url,
            request_headers=req_headers,
            request_body=req_body,
            response_status=int(item.get("response_status", 0) or 0),
            response_reason=str(item.get("response_reason") or ""),
            response_headers=resp_headers,
            response_body=resp_body,
            duration_ms=float(item.get("duration_ms", 0.0) or 0.0),
            source=str(item.get("source") or "external"),
            client_ip=str(item.get("client_ip") or ""),
            protocol=str(item.get("protocol") or "HTTP/1.1"),
            tags=tag_list,
        )
        if ex_id is not None:
            ingested += 1

    return ingested

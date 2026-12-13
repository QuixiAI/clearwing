"""HAR 1.2 export and import for TrafficStore."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
from collections.abc import Sequence
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from clearwing.traffic.store import TrafficStore

DEFAULT_MAX_RAW_BYTES = 20 * 1024 * 1024  # 20 MiB
DEFAULT_MAX_JSON_BYTES = 31 * 1024 * 1024  # 31 MiB
DEFAULT_MAX_IMPORT_BYTES = 32 * 1024 * 1024  # 32 MiB


def strip_url_userinfo(url: str) -> str:
    """Remove username/password credentials from a URL."""
    parts = urlsplit(url)
    if not parts.username and not parts.password:
        return url
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port is not None else host
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


def _iso_utc(timestamp: float) -> str:
    return dt.datetime.fromtimestamp(timestamp, tz=dt.timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso_ts(value: str | None) -> float | None:
    if not value:
        return None
    try:
        norm = value.replace("Z", "+00:00")
        return dt.datetime.fromisoformat(norm).timestamp()
    except ValueError:
        return None


def _headers_to_har(headers: Sequence[Sequence[str]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for pair in headers:
        if len(pair) == 2:
            out.append({"name": str(pair[0]), "value": str(pair[1])})
    return out


def _find_header(headers: Sequence[Sequence[str]], name: str) -> str:
    target = name.lower()
    for pair in headers:
        if len(pair) == 2 and str(pair[0]).lower() == target:
            return str(pair[1])
    return ""


def _encode_body_content(raw: bytes, mime_type: str) -> dict[str, Any]:
    if not raw:
        return {"size": 0, "mimeType": mime_type, "text": ""}
    try:
        text = raw.decode("utf-8")
        return {"size": len(raw), "mimeType": mime_type, "text": text}
    except UnicodeDecodeError:
        return {
            "size": len(raw),
            "mimeType": mime_type,
            "text": base64.b64encode(raw).decode("ascii"),
            "encoding": "base64",
        }


def _build_timings(raw_timings: dict[str, Any]) -> dict[str, float]:
    keys = ("blocked", "dns", "connect", "ssl", "send", "wait", "receive")
    result: dict[str, float] = {}
    for key in keys:
        val = raw_timings.get(key)
        result[key] = float(val) if isinstance(val, (int, float)) else -1.0
    return result


def _build_har_entry(
    store: TrafficStore,
    ex: dict[str, Any],
    remaining_raw: int,
) -> tuple[dict[str, Any], int, bool]:
    ex_id = str(ex["id"])
    clean_url = strip_url_userinfo(str(ex["url"]))
    parsed = urlsplit(clean_url)
    query_string = [{"name": k, "value": v} for k, v in parse_qsl(parsed.query, keep_blank_values=True)]

    req_headers = ex.get("request_headers") or []
    resp_headers = ex.get("response_headers") or []

    req_body = store.read_body(ex_id, "request")
    resp_body = store.read_body(ex_id, "response")
    truncated = False

    if len(req_body) > remaining_raw:
        req_body = req_body[: max(0, remaining_raw)]
        truncated = True
    consumed = len(req_body)
    remaining_after_req = max(0, remaining_raw - consumed)

    if len(resp_body) > remaining_after_req:
        resp_body = resp_body[:remaining_after_req]
        truncated = True
    consumed += len(resp_body)

    req_mime = _find_header(req_headers, "content-type") or "application/octet-stream"
    resp_mime = _find_header(resp_headers, "content-type") or "application/octet-stream"

    request_obj: dict[str, Any] = {
        "method": str(ex["method"]),
        "url": clean_url,
        "httpVersion": str(ex.get("protocol") or "HTTP/1.1"),
        "cookies": [],
        "headers": _headers_to_har(req_headers),
        "queryString": query_string,
        "headersSize": -1,
        "bodySize": len(req_body),
    }
    if req_body:
        post_content = _encode_body_content(req_body, req_mime)
        post_data: dict[str, Any] = {"mimeType": req_mime, "text": post_content["text"]}
        if "encoding" in post_content:
            post_data["encoding"] = post_content["encoding"]
        request_obj["postData"] = post_data

    response_obj: dict[str, Any] = {
        "status": int(ex.get("response_status", 0)),
        "statusText": str(ex.get("response_reason", "")),
        "httpVersion": str(ex.get("protocol") or "HTTP/1.1"),
        "cookies": [],
        "headers": _headers_to_har(resp_headers),
        "content": _encode_body_content(resp_body, resp_mime),
        "redirectURL": _find_header(resp_headers, "location"),
        "headersSize": -1,
        "bodySize": len(resp_body),
    }

    entry: dict[str, Any] = {
        "_clearwingExchangeId": ex_id,
        "startedDateTime": _iso_utc(float(ex["created_at"])),
        "time": float(ex.get("duration_ms", 0.0)),
        "request": request_obj,
        "response": response_obj,
        "cache": {},
        "timings": _build_timings(ex.get("timings") or {}),
    }
    return entry, consumed, truncated


def export_har(
    store: TrafficStore,
    *,
    exchange_ids: Sequence[str] | None = None,
    max_raw_bytes: int = DEFAULT_MAX_RAW_BYTES,
    max_json_bytes: int = DEFAULT_MAX_JSON_BYTES,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Export exchanges from *store* as HAR 1.2 with raw and JSON size budgets."""
    if exchange_ids is not None:
        exchanges: list[dict[str, Any]] = []
        for ex_id in exchange_ids:
            ex = store.get_exchange(ex_id)
            if ex is not None:
                exchanges.append(ex)
    else:
        exchanges = store.list_exchanges(limit=100_000)

    har_log: dict[str, Any] = {
        "log": {
            "version": "1.2",
            "creator": {"name": "clearwing", "version": "1.0.0"},
            "entries": [],
        }
    }
    base_overhead = len(json.dumps(har_log, separators=(",", ":")).encode("utf-8"))
    current_json_bytes = base_overhead
    remaining_raw = max(0, max_raw_bytes)
    any_truncated = False
    dropped_count = 0

    entries: list[dict[str, Any]] = har_log["log"]["entries"]
    for ex in exchanges:
        entry, consumed_raw, was_truncated = _build_har_entry(store, ex, remaining_raw)
        entry_size = len(json.dumps(entry, separators=(",", ":")).encode("utf-8")) + 1
        if current_json_bytes + entry_size > max_json_bytes:
            dropped_count += 1
            continue
        entries.append(entry)
        current_json_bytes += entry_size
        remaining_raw = max(0, remaining_raw - consumed_raw)
        if was_truncated:
            any_truncated = True

    response_headers: dict[str, str] = {}
    if any_truncated:
        response_headers["X-Clearwing-HAR-Truncated"] = "true"
    if dropped_count > 0:
        response_headers["X-Clearwing-HAR-Dropped"] = str(dropped_count)

    return har_log, response_headers


def _extract_har_headers(
    raw_headers: Sequence[dict[str, Any]] | None,
) -> list[tuple[str, str]]:
    result: list[tuple[str, str]] = []
    if not raw_headers:
        return result
    for item in raw_headers:
        if isinstance(item, dict) and "name" in item:
            result.append((str(item["name"]), str(item.get("value", ""))))
    return result


def _synthesize_request_cookies(
    headers: list[tuple[str, str]], cookies: Sequence[dict[str, Any]] | None
) -> None:
    if not cookies:
        return
    if any(k.lower() == "cookie" for k, _ in headers):
        return
    pairs = [
        f"{c['name']}={c.get('value', '')}"
        for c in cookies
        if isinstance(c, dict) and c.get("name")
    ]
    if pairs:
        headers.append(("Cookie", "; ".join(pairs)))


def _synthesize_response_cookies(
    headers: list[tuple[str, str]], cookies: Sequence[dict[str, Any]] | None
) -> None:
    if not cookies:
        return
    if any(k.lower() == "set-cookie" for k, _ in headers):
        return
    for c in cookies:
        if not isinstance(c, dict) or not c.get("name"):
            continue
        parts = [f"{c['name']}={c.get('value', '')}"]
        if c.get("path"):
            parts.append(f"Path={c['path']}")
        if c.get("domain"):
            parts.append(f"Domain={c['domain']}")
        if c.get("httpOnly"):
            parts.append("HttpOnly")
        if c.get("secure"):
            parts.append("Secure")
        headers.append(("Set-Cookie", "; ".join(parts)))


def _decode_har_post_data(post_data: dict[str, Any] | None) -> bytes:
    if not isinstance(post_data, dict):
        return b""
    text = post_data.get("text")
    if isinstance(text, str) and text:
        if post_data.get("encoding") == "base64":
            try:
                return base64.b64decode(text)
            except ValueError:
                return text.encode("utf-8", errors="replace")
        return text.encode("utf-8")

    params = post_data.get("params")
    if isinstance(params, list) and params:
        pairs = [
            (str(p.get("name", "")), str(p.get("value", "")))
            for p in params
            if isinstance(p, dict) and "name" in p
        ]
        if pairs:
            return urlencode(pairs).encode("utf-8")
    return b""


def _decode_har_response_content(content: dict[str, Any] | None) -> bytes:
    if not isinstance(content, dict):
        return b""
    text = content.get("text")
    if not isinstance(text, str) or not text:
        return b""
    if content.get("encoding") == "base64":
        try:
            return base64.b64decode(text)
        except ValueError:
            return text.encode("utf-8", errors="replace")
    return text.encode("utf-8")


def _compute_har_dedup_id(
    started: str,
    method: str,
    url: str,
    status: int,
    req_body: bytes,
    resp_body: bytes,
) -> str:
    h = hashlib.sha256()
    h.update(started.encode("utf-8"))
    h.update(b"\x00")
    h.update(method.upper().encode("utf-8"))
    h.update(b"\x00")
    h.update(url.encode("utf-8"))
    h.update(b"\x00")
    h.update(str(status).encode("ascii"))
    h.update(b"\x00")
    h.update(hashlib.sha256(req_body).digest())
    h.update(hashlib.sha256(resp_body).digest())
    return f"har-{h.hexdigest()}"


def import_har(
    store: TrafficStore,
    har_data: dict[str, Any],
    *,
    max_import_bytes: int = DEFAULT_MAX_IMPORT_BYTES,
) -> dict[str, int]:
    """Import a HAR 1.2 payload with deterministic dedup IDs (hot rows win)."""
    encoded_size = len(json.dumps(har_data, separators=(",", ":")).encode("utf-8"))
    if encoded_size > max_import_bytes:
        raise ValueError(
            f"HAR payload size ({encoded_size} bytes) exceeds max_import_bytes ({max_import_bytes})"
        )

    log = har_data.get("log")
    if not isinstance(log, dict):
        raise ValueError("Invalid HAR payload: missing 'log' object")
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise ValueError("Invalid HAR payload: missing 'log.entries' list")

    imported = 0
    skipped = 0
    errors = 0

    for entry in entries:
        if not isinstance(entry, dict):
            errors += 1
            continue
        try:
            res = _import_single_entry(store, entry)
        except (KeyError, TypeError, ValueError):
            errors += 1
            continue
        if res:
            imported += 1
        else:
            skipped += 1

    return {"imported": imported, "skipped": skipped, "errors": errors}


def _import_single_entry(store: TrafficStore, entry: dict[str, Any]) -> bool:
    req = entry.get("request")
    resp = entry.get("response")
    if not isinstance(req, dict) or not isinstance(resp, dict):
        raise ValueError("Entry missing request or response")

    method = str(req.get("method") or "GET").upper()
    url = str(req.get("url") or "")
    if not url:
        raise ValueError("Entry missing request.url")

    existing_id = entry.get("_clearwingExchangeId")
    if isinstance(existing_id, str) and existing_id and store.get_exchange(existing_id) is not None:
        return False

    req_headers = _extract_har_headers(req.get("headers"))
    _synthesize_request_cookies(req_headers, req.get("cookies"))
    req_body = _decode_har_post_data(req.get("postData"))
    if req_body and not any(k.lower() == "content-type" for k, _ in req_headers):
        post_data = req.get("postData") or {}
        if isinstance(post_data, dict) and post_data.get("params") and not post_data.get("text"):
            req_headers.append(("Content-Type", "application/x-www-form-urlencoded"))

    resp_headers = _extract_har_headers(resp.get("headers"))
    _synthesize_response_cookies(resp_headers, resp.get("cookies"))
    resp_body = _decode_har_response_content(resp.get("content"))
    status = int(resp.get("status", 0))
    reason = str(resp.get("statusText", ""))

    started = str(entry.get("startedDateTime") or "")
    created_at = _parse_iso_ts(started)
    dedup_id = _compute_har_dedup_id(started, method, url, status, req_body, resp_body)

    raw_timings = entry.get("timings")
    timings: dict[str, float] = {}
    if isinstance(raw_timings, dict):
        for k, v in raw_timings.items():
            if isinstance(v, (int, float)):
                timings[str(k)] = float(v)

    inserted = store.record_exchange(
        exchange_id=dedup_id,
        method=method,
        url=url,
        request_headers=req_headers,
        request_body=req_body,
        response_status=status,
        response_reason=reason,
        response_headers=resp_headers,
        response_body=resp_body,
        duration_ms=float(entry.get("time", 0.0) or 0.0),
        source="har_import",
        protocol=str(req.get("httpVersion") or "HTTP/1.1"),
        timings=timings,
        created_at=created_at,
        insert_or_ignore=True,
    )
    return inserted is not None

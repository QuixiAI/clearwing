"""Tests for Wave 4A: standalone recording MITM proxy and traffic subsystem."""

from __future__ import annotations

import asyncio
import gzip
import json
import socket
import ssl
import stat
import struct
import time
import zlib
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509

from clearwing.traffic import (
    INLINE_BODY_LIMIT,
    REPLAY_NONCE_HEADER,
    BotCheckpoint,
    CAError,
    EgressGovernor,
    HookRevisionStore,
    HookValidationError,
    LocalCA,
    NoiseProfile,
    ProfilePolicy,
    RecordingProxy,
    ReplayNonceRegistry,
    RewriteAction,
    RewriteActionType,
    RewriteEngine,
    RewriteMessage,
    RewriteRule,
    Socks5RecordingProxy,
    TamperHookVM,
    TrafficStore,
    build_socks5_udp_packet,
    decode_body_for_search,
    detect_bot_checkpoint,
    export_har,
    has_pace_marker,
    import_har,
    ingest_external_exchanges,
    is_self_redirect,
    parse_original_dst,
    parse_retry_after,
    parse_socks5_udp_packet,
    render_noise_prompt_block,
)

# ---------------------------------------------------------------------------
# 1. LocalCA
# ---------------------------------------------------------------------------


def test_local_ca_generation_reload_and_leaf_minting(tmp_path: Path) -> None:
    ca_dir = tmp_path / "ca"
    ca = LocalCA(ca_dir)
    assert ca.ca_path.is_file()
    assert ca.cert_path.is_file()
    assert stat.S_IMODE(ca.ca_path.stat().st_mode) == 0o600

    # Reload existing CA without error
    ca2 = LocalCA(ca_dir)
    assert ca2.cert_pem == ca.cert_pem

    # Mint DNS leaf and verify caching
    leaf1 = ca.mint_leaf("example.com")
    leaf2 = ca.mint_leaf("EXAMPLE.COM")
    assert leaf1 is leaf2
    cert = x509.load_pem_x509_certificate(leaf1.cert_pem)
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["example.com"]

    # Mint IP leaf
    ip_leaf = ca.mint_leaf("127.0.0.1")
    ip_cert = x509.load_pem_x509_certificate(ip_leaf.cert_pem)
    ip_san = ip_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert str(ip_san.get_values_for_type(x509.IPAddress)[0]) == "127.0.0.1"


def test_local_ca_refuses_symlinks_and_mismatched_state(tmp_path: Path) -> None:
    # Symlinked CA file
    ca_dir = tmp_path / "sym"
    ca_dir.mkdir()
    target = tmp_path / "real.pem"
    target.write_text("dummy")
    (ca_dir / "mitmproxy-ca.pem").symlink_to(target)
    with pytest.raises(CAError, match="symlink"):
        LocalCA(ca_dir)

    # Mismatched cert-without-key state
    mismatch_dir = tmp_path / "mismatch"
    ca = LocalCA(tmp_path / "good")
    mismatch_dir.mkdir()
    (mismatch_dir / "mitmproxy-ca-cert.pem").write_bytes(ca.cert_pem)
    with pytest.raises(CAError, match="Mismatched CA state"):
        LocalCA(mismatch_dir)

    # CA file containing only a cert (no private key)
    cert_only_dir = tmp_path / "cert_only"
    cert_only_dir.mkdir()
    (cert_only_dir / "mitmproxy-ca.pem").write_bytes(ca.cert_pem)
    with pytest.raises(CAError, match="missing a valid private key"):
        LocalCA(cert_only_dir)


# ---------------------------------------------------------------------------
# 2. TrafficStore + Blob Spill + Async Trigram FTS5 + WS/SSE
# ---------------------------------------------------------------------------


def test_traffic_store_inline_blob_spill_refcount_and_gzip_search(tmp_path: Path) -> None:
    store = TrafficStore(tmp_path / "traffic.db", tmp_path / "blobs")
    try:
        # Inline body
        small_body = b'{"hello": "clearwing_inline_token"}'
        ex1 = store.record_exchange(
            method="POST",
            url="https://api.example.com/v1/items?page=1",
            request_headers=[("Content-Type", "application/json")],
            request_body=small_body,
            response_status=200,
            response_headers=[("Content-Type", "application/json")],
            response_body=b'{"ok": true}',
        )
        assert ex1 is not None
        assert store.read_body(ex1, "request") == small_body
        meta1 = store.get_exchange(ex1)
        assert meta1 is not None
        assert meta1["bodies"]["request"]["blob_hash"] is None

        # Spilled body (> 256 KiB) with duplicate refcounting
        large_body = b"A" * (INLINE_BODY_LIMIT + 4096) + b"spilled_needle_xyz"
        ex2 = store.record_exchange(
            method="GET",
            url="https://cdn.example.com/big1",
            response_status=200,
            response_body=large_body,
        )
        ex3 = store.record_exchange(
            method="GET",
            url="https://cdn.example.com/big2",
            response_status=200,
            response_body=large_body,
        )
        assert ex2 is not None and ex3 is not None
        meta2 = store.get_exchange(ex2)
        assert meta2 is not None
        blob_hash = meta2["bodies"]["response"]["blob_hash"]
        assert blob_hash is not None
        blob_file = tmp_path / "blobs" / "sha256" / blob_hash[:2] / blob_hash
        assert blob_file.is_file()
        assert store.read_body(ex2, "response") == large_body

        # Delete one reference -> blob persists
        assert store.delete_exchange(ex2) is True
        assert blob_file.is_file()
        # Delete last reference -> blob removed
        assert store.delete_exchange(ex3) is True
        assert not blob_file.exists()

        # Gzipped body: searchable via decoded text, wire bytes preserved untouched
        plain_text = b"secret_gzip_searchable_marker_999"
        gz_wire = gzip.compress(plain_text)
        ex_gz = store.record_exchange(
            method="GET",
            url="https://example.com/compressed",
            response_status=200,
            response_headers=[("Content-Encoding", "gzip"), ("Content-Type", "text/plain")],
            response_body=gz_wire,
        )
        assert ex_gz is not None
        assert store.read_body(ex_gz, "response") == gz_wire
        assert store.fts_queue.wait(timeout=10.0) is True
        hits = store.search_exchanges("searchable_marker_999")
        assert [h["id"] for h in hits] == [ex_gz]

        # Deflate helper and chained encoding safety
        deflated = zlib.compress(b"deflate_payload")
        assert decode_body_for_search(deflated, "deflate") == b"deflate_payload"
        assert decode_body_for_search(gz_wire, "gzip, deflate") == gz_wire
    finally:
        store.close()


def test_fts_crash_safe_resume_and_stream_bounds(tmp_path: Path) -> None:
    db_path = tmp_path / "resume.db"
    blob_dir = tmp_path / "blobs"

    # Record without starting FTS worker (simulates crash before drain)
    store1 = TrafficStore(db_path, blob_dir, auto_start_fts=False)
    ex_id = store1.record_exchange(
        method="GET",
        url="https://resume.example.com/path",
        response_status=200,
        response_body=b"crash_resume_token_abc",
    )
    assert ex_id is not None
    store1.close()

    # Reopen with FTS worker active -> automatically drains pending queue
    store2 = TrafficStore(db_path, blob_dir, auto_start_fts=True)
    try:
        assert store2.fts_queue.wait(timeout=10.0) is True
        hits = store2.search_exchanges("crash_resume_token_abc")
        assert [h["id"] for h in hits] == [ex_id]

        # Stream message bounds + synthetic meta row for drops
        assert store2.record_stream_message(
            ex_id,
            stream_type="ws",
            direction="recv",
            payload=b"x" * 200,
            max_msg_bytes=50,
            max_messages=2,
            max_total_bytes=120,
        )
        assert store2.record_stream_message(
            ex_id,
            stream_type="sse",
            direction="recv",
            payload=b"event-2",
            event_type="update",
            event_id="42",
            max_msg_bytes=50,
            max_messages=2,
            max_total_bytes=120,
        )
        # Third message exceeds max_messages=2 -> dropped and tracked in meta row
        assert not store2.record_stream_message(
            ex_id,
            stream_type="ws",
            direction="recv",
            payload=b"dropped-payload",
            max_msg_bytes=50,
            max_messages=2,
            max_total_bytes=120,
        )
        msgs = store2.get_stream_messages(ex_id)
        assert len(msgs) == 3
        assert msgs[0]["truncated"] is True
        assert msgs[0]["size_bytes"] == 50
        meta_rows = [m for m in msgs if m["stream_type"] == "meta"]
        assert len(meta_rows) == 1
        meta_payload = json.loads(meta_rows[0]["payload"].decode("utf-8"))
        assert meta_payload["dropped_messages"] == 1
        assert meta_payload["dropped_bytes"] == len(b"dropped-payload")
    finally:
        store2.close()


# ---------------------------------------------------------------------------
# 3. HAR 1.2 Export / Import
# ---------------------------------------------------------------------------


def test_har_export_import_dedup_and_budgets(tmp_path: Path) -> None:
    store = TrafficStore(tmp_path / "har.db", tmp_path / "blobs")
    try:
        ex1 = store.record_exchange(
            method="POST",
            url="https://alice:s3cr3t@example.com:8443/login?next=/home",
            request_headers=[("Content-Type", "text/plain")],
            request_body=b"0123456789",
            response_status=200,
            response_reason="OK",
            response_headers=[("Content-Type", "text/plain")],
            response_body=b"ABCDEFGHIJ",
            duration_ms=12.5,
        )
        assert ex1 is not None

        har_data, headers = export_har(store, max_raw_bytes=12)
        assert har_data["log"]["version"] == "1.2"
        assert headers.get("X-Clearwing-HAR-Truncated") == "true"
        entry = har_data["log"]["entries"][0]
        assert entry["_clearwingExchangeId"] == ex1
        assert "alice" not in entry["request"]["url"]
        assert "s3cr3t" not in entry["request"]["url"]
        assert entry["timings"]["dns"] == -1.0

        # JSON budget dropping
        har_small, small_hdrs = export_har(store, max_json_bytes=100)
        assert har_small["log"]["entries"] == []
        assert small_hdrs.get("X-Clearwing-HAR-Dropped") == "1"

        # Import back: hot row wins
        reimport = import_har(store, har_data)
        assert reimport == {"imported": 0, "skipped": 1, "errors": 0}

        # Import external HAR with cookies and postData.params
        external_har: dict[str, Any] = {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "startedDateTime": "2026-01-01T00:00:00Z",
                        "time": 5.0,
                        "request": {
                            "method": "POST",
                            "url": "https://target.local/form",
                            "headers": [],
                            "cookies": [{"name": "sid", "value": "abc"}],
                            "postData": {
                                "params": [
                                    {"name": "user", "value": "bob"},
                                    {"name": "role", "value": "admin"},
                                ]
                            },
                        },
                        "response": {
                            "status": 201,
                            "statusText": "Created",
                            "headers": [],
                            "cookies": [{"name": "csrf", "value": "tok1", "httpOnly": True}],
                            "content": {"text": "created"},
                        },
                    }
                ],
            }
        }
        res1 = import_har(store, external_har)
        assert res1 == {"imported": 1, "skipped": 0, "errors": 0}
        # Re-import is idempotent (deterministic har-<sha256> ID)
        res2 = import_har(store, external_har)
        assert res2 == {"imported": 0, "skipped": 1, "errors": 0}

        imported_rows = [e for e in store.list_exchanges() if e["id"].startswith("har-")]
        assert len(imported_rows) == 1
        imp = imported_rows[0]
        assert ["Cookie", "sid=abc"] in imp["request_headers"]
        assert any(k == "Set-Cookie" and "csrf=tok1" in v for k, v in imp["response_headers"])
        assert store.read_body(imp["id"], "request") == b"user=bob&role=admin"
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 4. Replay Nonce Registry
# ---------------------------------------------------------------------------


def test_replay_nonce_registry_single_use_and_strip() -> None:
    reg = ReplayNonceRegistry()
    nonce = reg.issue()
    assert len(nonce) == 64
    assert reg.consume(nonce) is True
    assert reg.consume(nonce) is False

    expired = reg.issue(ttl_seconds=0.0)
    time.sleep(0.01)
    assert reg.consume(expired) is False

    cleaned, extracted = ReplayNonceRegistry.strip_header(
        [("Host", "example.com"), (REPLAY_NONCE_HEADER.lower(), nonce), ("Accept", "*/*")]
    )
    assert extracted == nonce
    assert all(k.lower() != REPLAY_NONCE_HEADER.lower() for k, _ in cleaned)


# ---------------------------------------------------------------------------
# 5. Declarative Rewrite Engine
# ---------------------------------------------------------------------------


def test_rewrite_engine_priority_guards_and_taint_propagation() -> None:
    engine = RewriteEngine(
        rules=[
            RewriteRule(
                rule_id="r-low",
                phase="request",
                priority=20,
                actions=(
                    RewriteAction(
                        action_type=RewriteActionType.REPLACE_HEADER,
                        target="Authorization",
                        value="Bearer ",
                        replacement="Token ",
                        sensitive=False,
                    ),
                ),
            ),
            RewriteRule(
                rule_id="r-high",
                phase="request",
                priority=10,
                actions=(
                    RewriteAction(
                        action_type=RewriteActionType.SET_HEADER,
                        target="Authorization",
                        value="Bearer top-secret-jwt",
                        sensitive=True,
                    ),
                    # Forbidden header and scheme-relative path mutation must be rejected
                    RewriteAction(
                        action_type=RewriteActionType.SET_HEADER,
                        target="Host",
                        value="evil.com",
                    ),
                    RewriteAction(
                        action_type=RewriteActionType.SET_HEADER,
                        target="Proxy-Authorization",
                        value="Basic xxx",
                    ),
                    RewriteAction(
                        action_type=RewriteActionType.SET_PATH_QUERY,
                        value="//evil.com/pwn",
                    ),
                ),
            ),
            RewriteRule(
                rule_id="r-resp",
                phase="response",
                priority=10,
                actions=(
                    RewriteAction(action_type=RewriteActionType.SET_STATUS, value="202"),
                    RewriteAction(
                        action_type=RewriteActionType.REPLACE_BODY,
                        value="old",
                        replacement="new",
                    ),
                ),
            ),
        ],
        hmac_key=b"test-hmac-key",
    )

    req = RewriteMessage(
        method="GET",
        scheme="https",
        host="app.example.com",
        port=443,
        path_query="/v1/profile",
        headers=[("Host", "app.example.com")],
    )
    out_req, req_trace = engine.apply_request(req)
    assert out_req.host == "app.example.com"
    assert out_req.path_query == "/v1/profile"
    auth_vals = [v for k, v in out_req.headers if k == "Authorization"]
    assert auth_vals == ["Token top-secret-jwt"]
    assert all(k != "Proxy-Authorization" for k, _ in out_req.headers)

    # Taint propagated from r-high (sensitive=True) to r-low (sensitive=False) on Authorization
    auth_traces = [e for e in req_trace.entries if e.target == "Authorization"]
    assert len(auth_traces) == 2
    for entry in auth_traces:
        assert entry.tainted is True
        assert entry.value_hmac is not None
        assert "top-secret-jwt" not in entry.detail
        assert "top-secret-jwt" not in (entry.value_hmac or "")

    resp = RewriteMessage(status=200, body=b"old value")
    out_resp, _ = engine.apply_response(resp)
    assert out_resp.status == 202
    assert out_resp.body == b"new value"


# ---------------------------------------------------------------------------
# 6. Sandboxed Tamper Hook VM
# ---------------------------------------------------------------------------


def test_tamper_hook_vm_allowlist_limits_rollback_and_revisions() -> None:
    vm = TamperHookVM(max_steps=500, timeout_ms=25.0, max_output_bytes=1024)

    # Valid hook using json, hashlib, base64, urllib.parse
    src = """
data = json.loads(msg["body"].decode("utf-8"))
data["sig"] = hashlib.sha256(data["user"].encode("utf-8")).hexdigest()[:8]
data["b64"] = base64.b64encode(b"ok").decode("ascii")
data["qs"] = urllib.parse.urlencode({"a": "1"})
msg["body"] = json.dumps(data).encode("utf-8")
"""
    sample = {"method": "POST", "body": b'{"user": "alice"}'}
    res = vm.dry_run(src, sample)
    assert res.ok is True
    assert res.rolled_back is False
    parsed = json.loads(res.message["body"].decode("utf-8"))
    assert len(parsed["sig"]) == 8
    assert parsed["b64"] == "b2s="
    assert parsed["qs"] == "a=1"
    # dry_run did not mutate caller's input
    assert sample["body"] == b'{"user": "alice"}'

    # Rejects imports and dunders
    with pytest.raises(HookValidationError):
        vm.validate("import os\nmsg['x'] = 1")
    with pytest.raises(HookValidationError):
        vm.validate("x = ().__class__.__mro__")

    # Step limit triggers atomic rollback
    loop_res = vm.execute("msg['mutated'] = True\nwhile True:\n    pass\n", sample)
    assert loop_res.ok is False
    assert loop_res.rolled_back is True
    assert loop_res.message == sample

    # Output size limit triggers atomic rollback
    big_res = vm.execute("msg['body'] = b'X' * 5000", sample)
    assert big_res.ok is False
    assert big_res.rolled_back is True
    assert big_res.message == sample

    # Revision store bounded to 20 revisions + rollback
    revs = HookRevisionStore()
    for i in range(25):
        revs.save("req-hook", f"msg['v'] = {i}")
    history = revs.list_revisions("req-hook")
    assert len(history) == 20
    assert history[0].revision == 6
    assert history[-1].revision == 25
    rolled = revs.rollback("req-hook", 10)
    assert rolled.revision == 26
    assert rolled.source == "msg['v'] = 9"


# ---------------------------------------------------------------------------
# 7. Egress Governor & Bot Checkpoint
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_egress_governor_backoff_singleflight_and_prompt_block() -> None:
    gov = EgressGovernor(
        NoiseProfile.BALANCED,
        policy_override=ProfilePolicy(
            rps=100.0,
            burst=10,
            max_in_flight=4,
            jitter_min_s=0.0,
            jitter_max_s=0.0,
            cache_ttl_s=30.0,
            max_retries=2,
        ),
    )

    # Proxy-marker detection bypasses double-pacing
    assert has_pace_marker([("Via", "1.1 clearwing-pace")]) is True
    assert await gov.acquire("example.com", headers=[("X-Clearwing-Pace", "1")]) is None

    # Retry-After backoff applies to GET/HEAD/OPTIONS only, never POST
    assert parse_retry_after("2") == 2.0
    assert gov.record_response_status("example.com", "POST", 429, "5") == 0.0
    assert gov.should_retry("POST", 429, 0) is False
    assert gov.record_response_status("example.com", "GET", 503, "0.01") == 0.01
    assert gov.should_retry("GET", 503, 0) is True

    # Singleflight GET coalescing + TTL cache
    calls = 0

    async def slow_fetch() -> str:
        nonlocal calls
        calls += 1
        await asyncio.sleep(0.02)
        return f"val-{calls}"

    r1, r2 = await asyncio.gather(
        gov.execute_get("task-1", "https://example.com/a", slow_fetch),
        gov.execute_get("task-1", "https://example.com/a", slow_fetch),
    )
    assert r1 == r2 == "val-1"
    assert calls == 1
    # Cached hit
    r3 = await gov.execute_get("task-1", "https://example.com/a", slow_fetch)
    assert r3 == "val-1"
    assert calls == 1
    # Never caches POST
    r4 = await gov.execute_get("task-1", "https://example.com/a", slow_fetch, method="POST")
    assert r4 == "val-2"
    assert calls == 2

    block = render_noise_prompt_block(NoiseProfile.QUIET)
    for tool in ("nmap", "nuclei", "httpx", "katana", "ffuf", "dalfox", "sqlmap"):
        assert tool in block


def test_bot_checkpoint_detection() -> None:
    cp1 = detect_bot_checkpoint(403, {"Cf-Mitigated": "challenge"}, b"")
    assert isinstance(cp1, BotCheckpoint) and cp1.provider == "cloudflare"

    cp2 = detect_bot_checkpoint(429, {"X-Vercel-Mitigated": "challenge"}, b"")
    assert cp2 is not None and cp2.provider == "vercel"

    cp3 = detect_bot_checkpoint(202, {"X-Amzn-Waf-Action": "challenge"}, b"")
    assert cp3 is not None and cp3.provider == "aws_waf"

    cp4 = detect_bot_checkpoint(
        403, {}, b"<html><script>window._cf_chl_opt = {};</script></html>"
    )
    assert cp4 is not None and cp4.provider == "cloudflare"

    # Marker beyond first 8 KiB is ignored
    far_body = (b"A" * 9000) + b"cf_chl_opt"
    assert detect_bot_checkpoint(200, {}, far_body) is None


# ---------------------------------------------------------------------------
# 8. RecordingProxy (HTTP + HTTPS CONNECT MITM), SOCKS5, Transparent, Ingest
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_recording_proxy_http_and_https_mitm(tmp_path: Path) -> None:
    seen_headers: list[dict[str, str]] = []

    async def upstream_handler(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        raw = await reader.readuntil(b"\r\n\r\n")
        lines = raw.decode("iso-8859-1").split("\r\n")
        hdrs: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        seen_headers.append(hdrs)
        body = b"upstream-hello"
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + body
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    ca = LocalCA(tmp_path / "ca")
    http_upstream = await asyncio.start_server(upstream_handler, "127.0.0.1", 0)
    http_port = http_upstream.sockets[0].getsockname()[1]

    tls_ctx = ca.create_server_ssl_context("127.0.0.1")
    https_upstream = await asyncio.start_server(
        upstream_handler, "127.0.0.1", 0, ssl=tls_ctx
    )
    https_port = https_upstream.sockets[0].getsockname()[1]

    store = TrafficStore(tmp_path / "proxy.db", tmp_path / "blobs")
    replay_reg = ReplayNonceRegistry()
    nonce = replay_reg.issue()
    rewrite = RewriteEngine(
        [
            RewriteRule(
                rule_id="add-hdr",
                phase="request",
                actions=(
                    RewriteAction(
                        action_type=RewriteActionType.SET_HEADER,
                        target="X-Injected",
                        value="yes",
                    ),
                ),
            )
        ]
    )
    proxy = RecordingProxy(
        store,
        ca=ca,
        rewrite_engine=rewrite,
        replay_registry=replay_reg,
        governor=EgressGovernor(NoiseProfile.OFF),
    )
    proxy_host, proxy_port = await proxy.start()

    try:
        # 1. Plain HTTP request through proxy with replay nonce
        r, w = await asyncio.open_connection(proxy_host, proxy_port)
        w.write(
            f"GET http://127.0.0.1:{http_port}/plain HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{http_port}\r\n"
            f"{REPLAY_NONCE_HEADER}: {nonce}\r\n"
            f"Connection: close\r\n\r\n".encode("ascii")
        )
        await w.drain()
        resp_raw = await r.read()
        w.close()
        await w.wait_closed()
        assert b"upstream-hello" in resp_raw
        # Upstream never received the replay nonce, but did receive X-Injected
        assert REPLAY_NONCE_HEADER.lower() not in seen_headers[0]
        assert seen_headers[0].get("x-injected") == "yes"

        # 2. HTTPS CONNECT MITM through proxy
        r2, w2 = await asyncio.open_connection(proxy_host, proxy_port)
        w2.write(f"CONNECT 127.0.0.1:{https_port} HTTP/1.1\r\nHost: 127.0.0.1:{https_port}\r\n\r\n".encode("ascii"))
        await w2.drain()
        connect_resp = await r2.readuntil(b"\r\n\r\n")
        assert b"200 Connection Established" in connect_resp

        client_ctx = ssl.create_default_context()
        client_ctx.load_verify_locations(cadata=ca.cert_pem.decode("ascii"))
        loop = asyncio.get_running_loop()
        tls_transport = await loop.start_tls(
            w2.transport,
            w2.transport.get_protocol(),
            client_ctx,
            server_hostname="127.0.0.1",
        )
        w2._transport = tls_transport  # type: ignore[attr-defined]
        w2.write(f"GET /secure HTTP/1.1\r\nHost: 127.0.0.1:{https_port}\r\nConnection: close\r\n\r\n".encode("ascii"))
        await w2.drain()
        https_resp = await r2.read()
        w2.close()
        await w2.wait_closed()
        assert b"upstream-hello" in https_resp

        exchanges = store.list_exchanges()
        assert len(exchanges) == 2
        replay_flags = sorted(e["is_replay"] for e in exchanges)
        assert replay_flags == [False, True]
    finally:
        await proxy.stop()
        http_upstream.close()
        await http_upstream.wait_closed()
        https_upstream.close()
        await https_upstream.wait_closed()
        store.close()


@pytest.mark.asyncio
async def test_socks5_loopback_tcp_and_udp_associate(tmp_path: Path) -> None:
    store = TrafficStore(tmp_path / "socks.db", tmp_path / "blobs")
    # Non-loopback bind is refused
    with pytest.raises(ValueError, match="loopback"):
        Socks5RecordingProxy(store, host="0.0.0.0")

    # TCP echo server
    async def tcp_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(1024)
        writer.write(b"echo:" + data)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    tcp_srv = await asyncio.start_server(tcp_echo, "127.0.0.1", 0)
    tcp_port = tcp_srv.sockets[0].getsockname()[1]

    # UDP echo server
    class _UdpEcho(asyncio.DatagramProtocol):
        transport: asyncio.DatagramTransport

        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            self.transport = transport  # type: ignore[assignment]

        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            self.transport.sendto(b"udpecho:" + data, addr)

    loop = asyncio.get_running_loop()
    udp_srv_transport, _ = await loop.create_datagram_endpoint(
        _UdpEcho, local_addr=("127.0.0.1", 0)
    )
    udp_port = int(udp_srv_transport.get_extra_info("sockname")[1])

    # Target gate allows only tcp_port and udp_port
    socks = Socks5RecordingProxy(
        store,
        target_gate=lambda h, p: h == "127.0.0.1" and p in {tcp_port, udp_port},
    )
    shost, sport = await socks.start()

    try:
        # 1. SOCKS5 TCP CONNECT
        r, w = await asyncio.open_connection(shost, sport)
        w.write(b"\x05\x01\x00")
        await w.drain()
        assert await r.readexactly(2) == b"\x05\x00"
        w.write(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", tcp_port))
        await w.drain()
        rep = await r.readexactly(10)
        assert rep[1] == 0x00
        w.write(b"ping")
        await w.drain()
        assert await r.read(1024) == b"echo:ping"
        w.close()
        await w.wait_closed()
        await asyncio.sleep(0.05)

        tcp_rows = store.list_raw_tcp_streams()
        assert len(tcp_rows) == 1
        assert tcp_rows[0]["bytes_sent"] == 4
        assert tcp_rows[0]["bytes_recv"] == 9

        # 2. SOCKS5 UDP ASSOCIATE (valid + FRAG!=0 dropped + gated target dropped)
        cr, cw = await asyncio.open_connection(shost, sport)
        cw.write(b"\x05\x01\x00")
        await cw.drain()
        assert await cr.readexactly(2) == b"\x05\x00"
        cw.write(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        await cw.drain()
        urep = await cr.readexactly(10)
        assert urep[1] == 0x00
        relay_port = struct.unpack("!H", urep[8:10])[0]

        received: list[bytes] = []
        recv_event = asyncio.Event()

        class _ClientUdp(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
                received.append(data)
                recv_event.set()

        client_udp, _ = await loop.create_datagram_endpoint(
            _ClientUdp, local_addr=("127.0.0.1", 0)
        )
        try:
            # FRAG != 0 -> must be dropped
            frag_pkt = b"\x00\x00\x01\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", udp_port) + b"frag"
            client_udp.sendto(frag_pkt, ("127.0.0.1", relay_port))
            # Disallowed port -> must be dropped by target_gate
            blocked_pkt = build_socks5_udp_packet("127.0.0.1", 9, b"blocked")
            client_udp.sendto(blocked_pkt, ("127.0.0.1", relay_port))
            # Valid datagram
            ok_pkt = build_socks5_udp_packet("127.0.0.1", udp_port, b"hello")
            client_udp.sendto(ok_pkt, ("127.0.0.1", relay_port))

            await asyncio.wait_for(recv_event.wait(), timeout=2.0)
            parsed = parse_socks5_udp_packet(received[0])
            assert parsed is not None
            assert parsed[3] == b"udpecho:hello"
        finally:
            client_udp.close()
            cw.close()
            await cw.wait_closed()

        udp_rows = store.list_raw_udp_datagrams()
        assert len(udp_rows) == 2  # send + recv for valid packet only
    finally:
        await socks.stop()
        tcp_srv.close()
        await tcp_srv.wait_closed()
        udp_srv_transport.close()
        store.close()


def test_transparent_helpers_and_external_ingest(tmp_path: Path) -> None:
    # Pack a synthetic Linux sockaddr_in for 10.20.30.40:8443
    raw_sockaddr = struct.pack("=H", socket.AF_INET) + struct.pack("!H4s8x", 8443, socket.inet_aton("10.20.30.40"))
    assert parse_original_dst(raw_sockaddr) == ("10.20.30.40", 8443)

    assert is_self_redirect("127.0.0.1", 8080, [("0.0.0.0", 8080)]) is True
    assert is_self_redirect("localhost", 8080, [("127.0.0.1", 8080)]) is True
    assert is_self_redirect("10.20.30.40", 443, [("0.0.0.0", 8080)]) is False

    store = TrafficStore(tmp_path / "ingest.db", tmp_path / "blobs")
    try:
        batch = [
            {
                "method": "GET",
                "url": f"https://ext.example.com/item/{i}",
                "response_status": 200,
                "response_body": f"external_token_{i}_" + ("Z" * 500),
                "source": "chrome-ext",
            }
            for i in range(60)
        ]
        count = ingest_external_exchanges(store, batch, max_batch=50, max_body_bytes=100)
        assert count == 50
        assert store.fts_queue.wait(timeout=10.0) is True
        hits = store.search_exchanges("external_token_12")
        assert len(hits) == 1
        assert len(store.read_body(hits[0]["id"], "response")) == 100
    finally:
        store.close()

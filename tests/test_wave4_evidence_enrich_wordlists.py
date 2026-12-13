"""Unit tests for Wave 4B: evidence store/md-zip/verifier, MV3 extension, ASM enricher, wordlists."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import stat
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

from clearwing.asm.enrich import (
    AssetEnricher,
    EnrichmentTarget,
    HttpProbeResult,
    ResolverConfig,
    ResolverConfigError,
)
from clearwing.asm.scope import Scope
from clearwing.evidence import (
    BlobIntegrityError,
    ConflictError,
    EvidenceRole,
    EvidenceSnapshot,
    EvidenceStore,
    SenderAuthenticity,
    export_md_zip,
    verify_evidence_zip,
)
from clearwing.safety.intercept.pinned_dialer import PinnedResolution
from clearwing.wordlists import AVAILABLE_WORDLISTS, get_wordlist_path, load_wordlist

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_fetch_wordlists_module() -> Any:
    script_path = REPO_ROOT / "scripts" / "fetch_wordlists.py"
    spec = importlib.util.spec_from_file_location("fetch_wordlists", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["fetch_wordlists"] = module
    spec.loader.exec_module(module)
    return module


def _make_sample_snapshot(
    *,
    url: str = "https://app.example.com/api/v1/secret",
    req_body: bytes = b'{"token":"super-secret-req"}',
    resp_body: bytes = b'{"leak":"super-secret-resp"}',
    rewritten: bool = True,
    rewrite_rule_ids: tuple[str, ...] = ("rule-redact-auth",),
) -> tuple[EvidenceSnapshot, bytes, bytes]:
    snap = EvidenceSnapshot.from_exchange(
        method="POST",
        url=url,
        status_code=200,
        reason_phrase="OK",
        request_headers=[
            ("Host", "app.example.com"),
            ("Authorization", "Bearer TOP_SECRET_BEARER_VALUE"),
            ("Content-Type", "application/json"),
        ],
        response_headers=[
            ("Content-Type", "application/json"),
            ("X-Internal-Secret", "SENSITIVE_HEADER_VALUE"),
        ],
        request_body=req_body,
        response_body=resp_body,
        rewritten=rewritten,
        rewrite_rule_ids=rewrite_rule_ids,
        captured_at="2026-01-15T12:00:00+00:00",
        source="proxy",
    )
    return snap, req_body, resp_body


# ---------------------------------------------------------------------------
# 1. Immutable Evidence Store + Staleness/Conflict + GC
# ---------------------------------------------------------------------------


def test_evidence_store_blob_atomic_write_and_integrity(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "evidence.db", tmp_path / "blobs")
    try:
        payload = b"immutable-evidence-payload"
        digest = store.put_blob(payload)
        expected_path = tmp_path / "blobs" / digest[:2] / f"{digest}.bin"
        assert expected_path.is_file()
        assert store.open_body(digest) == payload

        # Tamper with blob on disk -> open_body must fail hash verification
        expected_path.write_bytes(b"corrupted-payload")
        with pytest.raises(BlobIntegrityError):
            store.open_body(digest)
    finally:
        store.close()


def test_evidence_store_versioning_staleness_and_conflict(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "evidence.db", tmp_path / "blobs")
    try:
        snap1, req1, resp1 = _make_sample_snapshot()
        assert store.get_evidence_version("finding-1") == 0
        assert store.is_report_stale("finding-1") is False

        b1 = store.bind_evidence(
            "finding-1",
            snap1,
            EvidenceRole.PROOF,
            "Initial PoC exchange",
            request_body=req1,
            response_body=resp1,
        )
        assert b1.order_index == 0
        assert b1.role == EvidenceRole.PROOF
        assert b1.snapshot is not None
        assert b1.snapshot.rewritten is True
        assert b1.snapshot.rewrite_rule_ids == ("rule-redact-auth",)
        assert store.get_evidence_version("finding-1") == 1
        assert store.is_report_stale("finding-1") is True

        # Committing against wrong version raises ConflictError
        with pytest.raises(ConflictError):
            store.mark_report_rendered("finding-1", evidence_version=0)

        # Committing against current version clears staleness
        store.mark_report_rendered("finding-1", evidence_version=1)
        assert store.is_report_stale("finding-1") is False

        # Binding another snapshot bumps version -> stale again, and stale commit conflicts
        snap2, req2, resp2 = _make_sample_snapshot(resp_body=b'{"verified":true}')
        b2 = store.bind_evidence(
            "finding-1",
            snap2,
            EvidenceRole.VERIFICATION,
            "Post-fix verification",
            request_body=req2,
            response_body=resp2,
        )
        assert b2.order_index == 1
        assert store.get_evidence_version("finding-1") == 2
        assert store.is_report_stale("finding-1") is True

        with pytest.raises(ConflictError):
            store.mark_report_rendered("finding-1", evidence_version=1)

        store.mark_report_rendered("finding-1", evidence_version=2)
        assert store.is_report_stale("finding-1") is False
    finally:
        store.close()


def test_evidence_store_gc_respects_grace_period(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "evidence.db", tmp_path / "blobs")
    try:
        snap, req, resp = _make_sample_snapshot()
        store.bind_evidence(
            "finding-gc",
            snap,
            EvidenceRole.BASELINE,
            request_body=req,
            response_body=resp,
        )

        orphan_fresh = store.put_blob(b"fresh-orphan")
        orphan_old = store.put_blob(b"old-orphan")

        now = 2_000_000.0
        # Fresh orphan is 1 hour old (< 24h grace)
        os.utime(store.blob_path(orphan_fresh), (now - 3600, now - 3600))
        # Old orphan is 25 hours old (> 24h grace)
        os.utime(store.blob_path(orphan_old), (now - 90_000, now - 90_000))
        # Referenced blob is 48 hours old, but must NEVER be deleted
        os.utime(store.blob_path(snap.request_sha256), (now - 172_800, now - 172_800))

        deleted = store.gc_unreferenced_blobs(grace_seconds=86400.0, now=now)
        assert deleted == [orphan_old]
        assert not store.blob_path(orphan_old).exists()
        assert store.blob_path(orphan_fresh).exists()
        assert store.blob_path(snap.request_sha256).exists()
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 2. md-zip Export + Offline In-Place Verifier
# ---------------------------------------------------------------------------


def _export_sample_bundle(tmp_path: Path) -> tuple[Path, str, str]:
    store = EvidenceStore(tmp_path / "evidence.db", tmp_path / "blobs")
    try:
        snap, req, resp = _make_sample_snapshot()
        binding = store.bind_evidence(
            "finding-42",
            snap,
            EvidenceRole.PROOF,
            "Exploit proof",
            request_body=req,
            response_body=resp,
            binding_id="bind-0001",
        )
        out_zip = tmp_path / "bundle.zip"
        bundle_sha = export_md_zip(
            store,
            [
                {
                    "id": "finding-42",
                    "title": "Auth Bypass",
                    "severity": "high",
                    "description": "Unauthenticated access to secret endpoint.",
                }
            ],
            out_zip,
        )
        return out_zip, bundle_sha, binding.binding_id
    finally:
        store.close()


def test_md_zip_export_and_offline_verify_roundtrip(tmp_path: Path) -> None:
    out_zip, bundle_sha, binding_id = _export_sample_bundle(tmp_path)

    with zipfile.ZipFile(out_zip, "r") as zf:
        report_md = zf.read("report.md").decode("utf-8")
        assert f"evidence/finding-42/{binding_id}/manifest.json" in report_md
        assert f"evidence/finding-42/{binding_id}/request.http" in report_md
        assert f"evidence/finding-42/{binding_id}/response.http" in report_md
        assert f"evidence/finding-42/{binding_id}/request.bin" in report_md
        assert f"evidence/finding-42/{binding_id}/response.bin" in report_md

    # Matched sender authenticity
    matched = verify_evidence_zip(out_zip, expected_sha256=bundle_sha)
    assert matched.ok is True
    assert matched.internal_consistency is True
    assert matched.sender_authenticity == SenderAuthenticity.MATCHED
    assert matched.checked_bindings == 1
    assert matched.errors == ()

    # Absent sender authenticity (still internally consistent)
    absent = verify_evidence_zip(out_zip)
    assert absent.ok is True
    assert absent.internal_consistency is True
    assert absent.sender_authenticity == SenderAuthenticity.ABSENT

    # Mismatched sender authenticity (internally consistent, but authenticity fails)
    mismatched = verify_evidence_zip(out_zip, expected_sha256="0" * 64)
    assert mismatched.ok is False
    assert mismatched.internal_consistency is True
    assert mismatched.sender_authenticity == SenderAuthenticity.MISMATCHED


def _rewrite_zip(
    src_zip: Path,
    dst_zip: Path,
    *,
    overrides: dict[str, bytes] | None = None,
    extra_entries: list[tuple[zipfile.ZipInfo | str, bytes]] | None = None,
) -> None:
    overrides = overrides or {}
    extra_entries = extra_entries or []
    with zipfile.ZipFile(src_zip, "r") as zin, zipfile.ZipFile(dst_zip, "w") as zout:
        for info in zin.infolist():
            data = overrides.get(info.filename, zin.read(info.filename))
            zout.writestr(info, data)
        for entry, data in extra_entries:
            zout.writestr(entry, data)


def test_verify_rejects_tampered_bin_http_and_never_leaks_secrets(tmp_path: Path) -> None:
    out_zip, _sha, binding_id = _export_sample_bundle(tmp_path)

    # 1. Tamper response.bin
    tampered_bin = tmp_path / "tampered_bin.zip"
    _rewrite_zip(
        out_zip,
        tampered_bin,
        overrides={f"evidence/finding-42/{binding_id}/response.bin": b"TAMPERED_BODY"},
    )
    res_bin = verify_evidence_zip(tampered_bin)
    assert res_bin.ok is False
    assert res_bin.internal_consistency is False
    assert any("response.bin" in e for e in res_bin.errors)

    # 2. Tamper request.http (ensure sensitive header/url/body never appear in error messages)
    tampered_http = tmp_path / "tampered_http.zip"
    _rewrite_zip(
        out_zip,
        tampered_http,
        overrides={
            f"evidence/finding-42/{binding_id}/request.http": (
                b"GET /tampered HTTP/1.1\r\nAuthorization: Bearer TOP_SECRET_BEARER_VALUE\r\n\r\n"
            )
        },
    )
    res_http = verify_evidence_zip(tampered_http)
    assert res_http.ok is False
    joined_errors = " ".join(res_http.errors)
    assert "TOP_SECRET_BEARER_VALUE" not in joined_errors
    assert "SENSITIVE_HEADER_VALUE" not in joined_errors
    assert "super-secret-req" not in joined_errors
    assert "app.example.com" not in joined_errors


def test_verify_rejects_zip_slip_duplicates_symlinks_unknown_and_bounds(tmp_path: Path) -> None:
    out_zip, _sha, binding_id = _export_sample_bundle(tmp_path)

    # Zip-slip traversal
    zip_slip = tmp_path / "zip_slip.zip"
    _rewrite_zip(out_zip, zip_slip, extra_entries=[("../escape.txt", b"boom")])
    res_slip = verify_evidence_zip(zip_slip)
    assert res_slip.internal_consistency is False
    assert any("traversal" in e for e in res_slip.errors)

    # Duplicate ZIP entries
    dup_zip = tmp_path / "dup.zip"
    with zipfile.ZipFile(out_zip, "r") as zin, zipfile.ZipFile(dup_zip, "w") as zout:
        for info in zin.infolist():
            zout.writestr(info, zin.read(info.filename))
        zout.writestr("report.md", b"duplicate")
    res_dup = verify_evidence_zip(dup_zip)
    assert res_dup.internal_consistency is False
    assert any("duplicate" in e for e in res_dup.errors)

    # Symlink entry
    sym_zip = tmp_path / "symlink.zip"
    sym_info = zipfile.ZipInfo("link.txt")
    sym_info.external_attr = (stat.S_IFLNK | 0o777) << 16
    _rewrite_zip(out_zip, sym_zip, extra_entries=[(sym_info, b"/etc/passwd")])
    res_sym = verify_evidence_zip(sym_zip)
    assert res_sym.internal_consistency is False
    assert any("symbolic link" in e for e in res_sym.errors)

    # Unknown file under evidence/
    unk_zip = tmp_path / "unknown.zip"
    _rewrite_zip(
        out_zip,
        unk_zip,
        extra_entries=[(f"evidence/finding-42/{binding_id}/sneaky.txt", b"hi")],
    )
    res_unk = verify_evidence_zip(unk_zip)
    assert res_unk.internal_consistency is False
    assert any("unknown file" in e for e in res_unk.errors)

    # Manifest size bound
    res_manifest_cap = verify_evidence_zip(out_zip, max_manifest_bytes=16)
    assert res_manifest_cap.internal_consistency is False
    assert any("exceeds maximum size" in e for e in res_manifest_cap.errors)

    # Entry count bound
    res_entries_cap = verify_evidence_zip(out_zip, max_entries=2)
    assert res_entries_cap.internal_consistency is False
    assert any("entry count" in e for e in res_entries_cap.errors)


# ---------------------------------------------------------------------------
# 3. Chrome MV3 Extension Structural Verification
# ---------------------------------------------------------------------------


def test_chrome_mv3_extension_files_and_invariants() -> None:
    ext_dir = REPO_ROOT / "extension"
    manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert "debugger" in manifest["permissions"]
    assert manifest["background"]["service_worker"] == "background.js"
    assert manifest["action"]["default_popup"] == "popup.html"

    bg_js = (ext_dir / "background.js").read_text(encoding="utf-8")
    assert "MAX_BATCH_SIZE = 10" in bg_js
    assert "MAX_BODY_BYTES = 256 * 1024" in bg_js
    assert "MAX_IN_FLIGHT = 500" in bg_js
    assert "MAX_RETRY_QUEUE = 200" in bg_js
    for prefix in ("image/", "font/", "audio/", "video/", "application/octet-stream"):
        assert prefix in bg_js
    assert "chrome.debugger.onDetach" in bg_js
    assert "/api/traffic/ingest" in bg_js
    assert "Authorization" in bg_js
    assert "X-API-Key" in bg_js

    assert (ext_dir / "popup.html").is_file()
    assert (ext_dir / "popup.js").is_file()


# ---------------------------------------------------------------------------
# 4. Scope-Gated Async Asset Enricher + Resolver Hygiene
# ---------------------------------------------------------------------------


def test_resolver_config_hygiene_and_fail_closed(tmp_path: Path) -> None:
    # Ensure enrich.py never hardcodes public resolvers 8.8.8.8 or 1.1.1.1
    enrich_src = (REPO_ROOT / "clearwing" / "asm" / "enrich.py").read_text(encoding="utf-8")
    assert "8.8.8.8" not in enrich_src
    assert "1.1.1.1" not in enrich_src

    # CLEARWING_DNS_RESOLVERS=off fails closed
    cfg_off = ResolverConfig.from_env(env={"CLEARWING_DNS_RESOLVERS": "off"})
    assert cfg_off.disabled is True
    assert cfg_off.is_enabled is False
    assert cfg_off.nameservers == ()

    # Reads custom env resolvers
    cfg_env = ResolverConfig.from_env(env={"CLEARWING_DNS_RESOLVERS": "192.0.2.53, 198.51.100.53"})
    assert cfg_env.is_enabled is True
    assert cfg_env.nameservers == ("192.0.2.53", "198.51.100.53")

    # Rejects invalid resolver IP
    with pytest.raises(ResolverConfigError):
        ResolverConfig.from_env(env={"CLEARWING_DNS_RESOLVERS": "not-an-ip"})

    # Parses /etc/resolv.conf when env var is unset
    resolv = tmp_path / "resolv.conf"
    resolv.write_text("# comment\nnameserver 10.0.0.53\nnameserver 10.0.0.54\n", encoding="utf-8")
    cfg_file = ResolverConfig.from_env(resolv_conf=resolv, env={})
    assert cfg_file.is_enabled is True
    assert cfg_file.nameservers == ("10.0.0.53", "10.0.0.54")

    # Missing resolv.conf fails closed
    cfg_missing = ResolverConfig.from_env(resolv_conf=tmp_path / "missing.conf", env={})
    assert cfg_missing.is_enabled is False
    assert cfg_missing.nameservers == ()


@pytest.mark.asyncio
async def test_asset_enricher_cooldown_scope_and_pinned_dialer() -> None:
    now = [1000.0]
    dns_calls: list[str] = []
    http_calls: list[tuple[str, str]] = []

    async def fake_dns(host: str, nameservers: tuple[str, ...]) -> list[str]:
        dns_calls.append(host)
        if host == "internal.example.com":
            return ["127.0.0.1"]
        return ["93.184.216.34"]

    async def fake_http(pinned: PinnedResolution, target: EnrichmentTarget) -> HttpProbeResult:
        http_calls.append((pinned.pinned_ip, target.value))
        return HttpProbeResult(status_code=302, headers={"location": "https://other.invalid/"}, redirect_location="https://other.invalid/")

    scope = Scope.from_domain("example.com")
    resolver_cfg = ResolverConfig(nameservers=("192.0.2.53",), disabled=False, source="test")
    enricher = AssetEnricher(
        resolver_cfg,
        cooldown_seconds=300.0,
        max_concurrency=4,
        dns_fn=fake_dns,
        http_fn=fake_http,
        scope=scope,
        clock=lambda: now[0],
    )

    async with enricher:
        t_ok = EnrichmentTarget(kind="domain", id="dom-1", value="api.example.com")
        r1 = await enricher.enqueue(t_ok)
        assert r1.status == "enriched"
        assert r1.pinned_ip == "93.184.216.34"
        assert r1.http_status == 302
        assert r1.redirect_location == "https://other.invalid/"
        assert len(http_calls) == 1

        # Second enrichment within 5-minute cooldown is skipped
        now[0] += 60.0
        r2 = await enricher.enqueue(t_ok)
        assert r2.status == "skipped_cooldown"
        assert len(http_calls) == 1

        # After 5-minute cooldown expires, it enriches again
        now[0] += 250.0
        r3 = await enricher.enqueue(t_ok)
        assert r3.status == "enriched"
        assert len(http_calls) == 2

        # Out-of-scope target is gated
        t_oos = EnrichmentTarget(kind="domain", id="dom-oos", value="evil.other.org")
        r_oos = await enricher.enqueue(t_oos)
        assert r_oos.status == "skipped_out_of_scope"

        # Loopback/private IP returned by DNS is blocked by PinnedDialer
        t_priv = EnrichmentTarget(kind="domain", id="dom-priv", value="internal.example.com")
        r_priv = await enricher.enqueue(t_priv)
        assert r_priv.status == "blocked"
        assert len(http_calls) == 2


@pytest.mark.asyncio
async def test_asset_enricher_fails_closed_when_dns_off() -> None:
    called = False

    async def should_not_run(host: str, nameservers: tuple[str, ...]) -> list[str]:
        nonlocal called
        called = True
        return ["93.184.216.34"]

    cfg_off = ResolverConfig.from_env(env={"CLEARWING_DNS_RESOLVERS": "off"})
    enricher = AssetEnricher(cfg_off, dns_fn=should_not_run)
    res = await enricher.enrich_one(EnrichmentTarget(kind="domain", id="d1", value="example.com"))
    assert res.status == "dns_disabled"
    assert called is False


# ---------------------------------------------------------------------------
# 5. Bundled Wordlists & SHA-256 Pinned Fetcher
# ---------------------------------------------------------------------------


def test_bundled_wordlists_exist_and_load() -> None:
    assert set(AVAILABLE_WORDLISTS) == {"common", "api", "subdomains", "params"}
    for name in AVAILABLE_WORDLISTS:
        path = get_wordlist_path(name)
        assert path.is_file()
        entries = load_wordlist(name)
        assert len(entries) >= 100
        assert all(not e.startswith("#") for e in entries)

    with pytest.raises(FileNotFoundError):
        get_wordlist_path("nonexistent_list")
    with pytest.raises(ValueError):
        get_wordlist_path("../etc/passwd")


def test_fetch_wordlists_case_sensitive_dedup_and_pinned_checksums(tmp_path: Path) -> None:
    mod = _load_fetch_wordlists_module()

    # Case-sensitive, order-preserving deduplication
    deduped = mod.deduplicate_lines(
        ["# comment", "Admin", "ADMIN", "admin", "Admin", "", "login", "admin"]
    )
    assert deduped == ["Admin", "ADMIN", "admin", "login"]

    # Refuses unpinned URL
    unpinned = mod.WordlistSource(
        name="bad",
        category="common",
        tier="small",
        url="https://example.com/list.txt",
        sha256="",
    )
    with pytest.raises(mod.UnpinnedSourceError):
        mod.fetch_wordlists(tier="small", output_dir=tmp_path / "out1", sources=[unpinned])

    # Rejects checksum mismatch
    payload_a = b"Admin\nADMIN\nadmin\nlogin\n"
    payload_b = b"admin\nstatus\nhealth\n"
    sha_a = hashlib.sha256(payload_a).hexdigest()
    sha_b = hashlib.sha256(payload_b).hexdigest()

    bad_hash_src = mod.WordlistSource(
        name="tampered",
        category="common",
        tier="small",
        url="https://example.com/a.txt",
        sha256="0" * 64,
    )
    with pytest.raises(mod.ChecksumMismatchError):
        mod.fetch_wordlists(
            tier="small",
            output_dir=tmp_path / "out2",
            sources=[bad_hash_src],
            fetch_fn=lambda _url, _t: payload_a,
        )

    # Valid pinned sources -> atomic staging + case-sensitive dedup + MANIFEST.txt
    sources = [
        mod.WordlistSource("src-a", "common", "small", "https://example.com/a.txt", sha_a),
        mod.WordlistSource("src-b", "common", "medium", "https://example.com/b.txt", sha_b),
    ]
    url_map = {"https://example.com/a.txt": payload_a, "https://example.com/b.txt": payload_b}
    out_dir = tmp_path / "staged"
    manifest_path = mod.fetch_wordlists(
        tier="medium",
        output_dir=out_dir,
        sources=sources,
        fetch_fn=lambda url, _t: url_map[url],
    )
    assert manifest_path == out_dir / "MANIFEST.txt"
    assert manifest_path.is_file()

    common_lines = (out_dir / "common.txt").read_text(encoding="utf-8").splitlines()
    assert common_lines == ["Admin", "ADMIN", "admin", "login", "status", "health"]

    manifest_text = manifest_path.read_text(encoding="utf-8")
    assert "tier=medium" in manifest_text
    assert sha_a in manifest_text
    assert sha_b in manifest_text
    assert "common.txt" in manifest_text

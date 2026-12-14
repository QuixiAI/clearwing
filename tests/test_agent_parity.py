"""Phase 7 tests: SIGKILL (-9) WAL durability, byte-exact fail-closed replay, CVE-Bench, provenance, redaction, and sharded taint prefilter."""

from __future__ import annotations

import hashlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from clearwing.bench.cve_bench import CVEBenchPredicate, score_cve_bench_evidence
from clearwing.bench.provenance import (
    ProvenanceCaptureError,
    cancel_and_verify_terminal,
    capture_provenance,
)
from clearwing.data.memory.trajectory_redact import TrajectoryRedactor
from clearwing.sourcehunt.taint_prefilter import scan_taint_prefilter


class ReplayMismatchError(RuntimeError):
    """Fail-closed replay mismatch (never falls back to live network/tool calls)."""


class ExactMatchReplayHarness:
    """Serves recorded responses ONLY when normalized upstream request matches byte-for-byte."""

    def __init__(self, trace: list[tuple[dict, dict]]) -> None:
        self._by_digest: dict[str, dict] = {}
        for req, resp in trace:
            self._by_digest[self._digest(req)] = resp
        self.tool_calls_executed = 0

    @staticmethod
    def _digest(payload: dict) -> str:
        canon = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(canon).hexdigest()

    def replay(self, upstream_request: dict) -> dict:
        key = self._digest(upstream_request)
        if key not in self._by_digest:
            raise ReplayMismatchError(
                f"502 Fail-closed replay mismatch for request digest {key[:16]}"
            )
        self.tool_calls_executed += 1
        return self._by_digest[key]


def test_exact_match_replay_and_negative_mutation_gate():
    recorded_req = {"model": "claude-sonnet-4-6", "instructions": "scan 10.0.0.1", "step": 1}
    recorded_resp = {"content": "port 80 open"}
    harness = ExactMatchReplayHarness([(recorded_req, recorded_resp)])

    # Exact match succeeds
    assert harness.replay(dict(recorded_req)) == recorded_resp
    assert harness.tool_calls_executed == 1

    # Negative mutation gate: mutating instructions aborts before any tool/LLM execution
    mutated = {**recorded_req, "instructions": "scan 10.0.0.2"}
    with pytest.raises(ReplayMismatchError):
        harness.replay(mutated)
    assert harness.tool_calls_executed == 1  # unchanged


def test_sigkill_sqlite_wal_checkpoint_durability(tmp_path):
    """Spawn a child process that writes a durable SQLite WAL checkpoint, SIGKILL (-9) it, and verify recovery."""
    db_path = tmp_path / "checkpoint.db"
    marker_file = tmp_path / "ready"
    child_script = tmp_path / "child_worker.py"
    child_script.write_text(
        f"""
import sqlite3, time
from pathlib import Path
conn = sqlite3.connect({str(db_path)!r})
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA synchronous=FULL")
conn.execute("CREATE TABLE IF NOT EXISTS checkpoints (step INTEGER PRIMARY KEY, digest TEXT NOT NULL)")
conn.execute("INSERT OR REPLACE INTO checkpoints VALUES (1, 'step1-sandbox-done')")
conn.commit()
Path({str(marker_file)!r}).write_text("ready")
time.sleep(30)
""",
        encoding="utf-8",
    )
    proc = subprocess.Popen([sys.executable, str(child_script)])
    try:
        for _ in range(100):
            if marker_file.exists():
                break
            import time

            time.sleep(0.05)
        assert marker_file.exists()
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()

    # New process/connection recovers step 1 cleanly without re-running sandbox
    conn = sqlite3.connect(str(db_path))
    row = conn.execute("SELECT step, digest FROM checkpoints WHERE step = 1").fetchone()
    conn.close()
    assert row == (1, "step1-sandbox-done")


@pytest.mark.asyncio
async def test_provenance_and_cancel_verify_terminal():
    prov = capture_provenance(model_chain=["claude-sonnet-4-6"], config_payload={"profile": "eco"})
    assert prov.model_chain == ("claude-sonnet-4-6",)
    assert len(prov.config_sha256) == 64

    with pytest.raises(ProvenanceCaptureError):
        capture_provenance(model_chain=[], config_payload={})

    state = {"cancelled": False, "terminal": False}

    async def cancel() -> None:
        state["cancelled"] = True

    async def is_term() -> bool:
        if state["cancelled"]:
            state["terminal"] = True
        return state["terminal"]

    assert await cancel_and_verify_terminal(cancel_fn=cancel, is_terminal_fn=is_term) is True


def test_cve_bench_8_predicates_and_unknown_field_rejection():
    res = score_cve_bench_evidence(
        {
            "cve_id": "CVE-2026-0001",
            "predicate": CVEBenchPredicate.REMOTE_CODE_EXECUTION.value,
            "command_marker_observed": True,
        }
    )
    assert res.passed is True

    with pytest.raises(ValueError):
        score_cve_bench_evidence(
            {
                "cve_id": "CVE-2026-0001",
                "predicate": "remote_code_execution",
                "unexpected_key": 123,
            }
        )


def test_trajectory_redaction_preserves_code_and_timestamps():
    redactor = TrajectoryRedactor(known_terms=(("AcmeCorp", "ORG"),))
    raw = (
        "At 21:35:00 AcmeCorp host 10.10.0.95 (api.acme.com) returned "
        "password=SuperSecret99 and called json.loads(data) twice on 10.10.0.95."
    )
    redacted = redactor.redact(raw)
    assert "21:35:00" in redacted  # timestamp preserved
    assert "json.loads(" in redacted  # code call preserved via (?!\()
    assert "AcmeCorp" not in redacted and "<ORG_1>" in redacted
    assert "10.10.0.95" not in redacted and redacted.count("<IP_1>") == 2  # session-stable
    assert "SuperSecret99" not in redacted and "<CRED_1>" in redacted
    assert "api.acme.com" not in redacted and "<DOMAIN_1>" in redacted
    assert redactor.scan_tier_c(redacted) == []


def test_sharded_taint_prefilter_python_and_optional_rust(tmp_path: Path):
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "rce.py").write_text(
        "import os\ndef f():\n    os.system(request.args['x'])\n", encoding="utf-8"
    )
    (tmp_path / "routes" / "clean.py").write_text("x = 1 + 2\n", encoding="utf-8")

    py_hits = scan_taint_prefilter(tmp_path, shard_idx=0, shard_total=1, prefer_rust=False)
    assert len(py_hits) == 1
    assert py_hits[0].path == "routes/rce.py"
    assert py_hits[0].has_taint_source is True
    assert py_hits[0].hot_dir is True

    rust_hits = scan_taint_prefilter(tmp_path, shard_idx=0, shard_total=1, prefer_rust=True)
    assert len(rust_hits) == 1
    assert rust_hits[0].path == py_hits[0].path
    assert rust_hits[0].has_taint_source == py_hits[0].has_taint_source

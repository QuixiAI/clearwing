"""Unit tests for Wave 7A: migrations, AES-256-GCM secrets + rotation, Asset DSL, and S3 archive."""

from __future__ import annotations

import io
import json
import os
import sqlite3
import stat
import tarfile
from pathlib import Path
from typing import Any

import pytest
import zstandard as zstd

from clearwing.archive import (
    READBACK_CHUNK_SIZE,
    ArchiveIntegrityError,
    ArchiveManifest,
    S3ArchiveBackend,
    create_tar_zst,
    extract_tar_zst,
)
from clearwing.data.database.asset_dsl import (
    AssetDSLCompiler,
    AssetDSLError,
    compile_asset_query,
)
from clearwing.data.database.migrations import (
    MigrationError,
    MigrationRunner,
    MigrationSpec,
)
from clearwing.data.database.secrets import (
    KEY_SIZE_BYTES,
    SecretBox,
    SecretDecryptionError,
    load_or_create_key,
)
from scripts.rotate_secrets import rotate_sqlite_secrets

# ---------------------------------------------------------------------------
# 1. Fail-Closed Versioned DB Migrations
# ---------------------------------------------------------------------------


def test_migrations_apply_and_idempotent() -> None:
    conn = sqlite3.connect(":memory:")
    specs = [
        MigrationSpec(1, "create_items", "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);"),
        MigrationSpec(2, "add_tag", "ALTER TABLE items ADD COLUMN tag TEXT;"),
    ]
    runner = MigrationRunner(specs)

    applied = runner.apply(conn)
    assert applied == [1, 2]

    # Idempotent second run
    assert runner.apply(conn) == []

    rows = runner.get_applied(conn)
    assert list(rows.keys()) == [1, 2]
    assert rows[1].name == "create_items"
    assert rows[1].sha256 == specs[0].sha256
    assert rows[2].sha256 == specs[1].sha256


def test_migrations_refuse_newer_db_version() -> None:
    conn = sqlite3.connect(":memory:")
    full = MigrationRunner(
        [
            MigrationSpec(1, "init", "CREATE TABLE t (id INTEGER PRIMARY KEY);"),
            MigrationSpec(2, "add_col", "ALTER TABLE t ADD COLUMN v TEXT;"),
        ]
    )
    full.apply(conn)

    older_binary = MigrationRunner(
        [MigrationSpec(1, "init", "CREATE TABLE t (id INTEGER PRIMARY KEY);")]
    )
    with pytest.raises(MigrationError, match="newer than binary max known version"):
        older_binary.apply(conn)


def test_migrations_refuse_name_or_sha256_drift() -> None:
    conn = sqlite3.connect(":memory:")
    MigrationRunner(
        [MigrationSpec(1, "init", "CREATE TABLE t (id INTEGER PRIMARY KEY);")]
    ).apply(conn)

    # Name drift
    with pytest.raises(MigrationError, match="name drift"):
        MigrationRunner(
            [MigrationSpec(1, "renamed_init", "CREATE TABLE t (id INTEGER PRIMARY KEY);")]
        ).apply(conn)

    # SHA-256 drift
    with pytest.raises(MigrationError, match="SHA-256 drift"):
        MigrationRunner(
            [MigrationSpec(1, "init", "CREATE TABLE t (id INTEGER PRIMARY KEY, extra INT);")]
        ).apply(conn)


def test_migrations_refuse_out_of_order_pending() -> None:
    conn = sqlite3.connect(":memory:")
    MigrationRunner(
        [
            MigrationSpec(1, "m1", "CREATE TABLE t1 (id INTEGER PRIMARY KEY);"),
            MigrationSpec(3, "m3", "CREATE TABLE t3 (id INTEGER PRIMARY KEY);"),
        ]
    ).apply(conn)

    runner_with_gap_fill = MigrationRunner(
        [
            MigrationSpec(1, "m1", "CREATE TABLE t1 (id INTEGER PRIMARY KEY);"),
            MigrationSpec(2, "m2_inserted", "CREATE TABLE t2 (id INTEGER PRIMARY KEY);"),
            MigrationSpec(3, "m3", "CREATE TABLE t3 (id INTEGER PRIMARY KEY);"),
        ]
    )
    with pytest.raises(MigrationError, match="Out-of-order pending migration"):
        runner_with_gap_fill.apply(conn)


def test_migrations_transactional_rollback_on_failure() -> None:
    conn = sqlite3.connect(":memory:")
    bad_spec = MigrationSpec(
        1,
        "partial_fail",
        "CREATE TABLE good_table (id INTEGER PRIMARY KEY); INVALID SQL SYNTAX HERE;",
    )
    runner = MigrationRunner([bad_spec])
    with pytest.raises(MigrationError, match="Failed to apply migration version 1"):
        runner.apply(conn)

    # Neither the first table nor the schema_migrations record should exist
    tables = {
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    assert "good_table" not in tables
    assert runner.get_applied(conn) == {}


def test_migrations_reject_duplicate_versions() -> None:
    with pytest.raises(MigrationError, match="Duplicate migration version"):
        MigrationRunner(
            [
                MigrationSpec(1, "a", "CREATE TABLE a (id INT);"),
                MigrationSpec(1, "b", "CREATE TABLE b (id INT);"),
            ]
        )


# ---------------------------------------------------------------------------
# 2. AES-256-GCM Secret Sealing + Atomic Rotation
# ---------------------------------------------------------------------------


def test_load_or_create_key_exclusive_and_permissions(tmp_path: Path) -> None:
    key_path = tmp_path / "keys" / "master.key"
    k1 = load_or_create_key(key_path)
    assert len(k1) == KEY_SIZE_BYTES
    mode = stat.S_IMODE(os.stat(key_path).st_mode)
    assert mode == 0o600

    # Must not overwrite existing key
    k2 = SecretBox.load_or_create_key(key_path)
    assert k2 == k1


def test_load_or_create_key_refuses_symlink(tmp_path: Path) -> None:
    real_file = tmp_path / "real.key"
    real_file.write_bytes(os.urandom(KEY_SIZE_BYTES))
    link_path = tmp_path / "link.key"
    os.symlink(real_file, link_path)

    with pytest.raises(OSError):
        load_or_create_key(link_path)


def test_secret_box_seal_open_and_fail_closed() -> None:
    key1 = os.urandom(KEY_SIZE_BYTES)
    key2 = os.urandom(KEY_SIZE_BYTES)
    box1 = SecretBox(key1)
    box2 = SecretBox(key2)

    token_a = box1.seal("super-secret-token", aad="creds.api_key")
    token_b = box1.seal("super-secret-token", aad="creds.api_key")
    assert token_a.startswith("enc:v1:")
    assert token_a != token_b  # Unique random 12-byte nonces
    assert box1.open(token_a, aad="creds.api_key") == "super-secret-token"

    # Cross-column transplant (wrong AAD) fails closed
    with pytest.raises(SecretDecryptionError):
        box1.open(token_a, aad="creds.other_column")

    # Wrong key fails closed
    with pytest.raises(SecretDecryptionError):
        box2.open(token_a, aad="creds.api_key")

    # Invalid prefix / raw plaintext fails closed (never returns ciphertext)
    with pytest.raises(SecretDecryptionError):
        box1.open("plain-text-value", aad="creds.api_key")

    # Tampered tag/ciphertext fails closed
    tampered = token_a[:-4] + ("AAAA" if token_a[-4:] != "AAAA" else "BBBB")
    with pytest.raises(SecretDecryptionError):
        box1.open(tampered, aad="creds.api_key")

    # Malformed base64 fails closed
    with pytest.raises(SecretDecryptionError):
        box1.open("enc:v1:!!!not-base64!!!", aad="creds.api_key")


def test_rotate_sqlite_secrets_atomic_and_version_bump(tmp_path: Path) -> None:
    db_path = tmp_path / "app.db"
    key_path = tmp_path / "master.key"
    old_key = load_or_create_key(key_path)
    old_box = SecretBox(old_key)

    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE credentials (id INTEGER PRIMARY KEY, api_key TEXT, notes TEXT)")
    conn.execute("CREATE TABLE meta (id INTEGER PRIMARY KEY, password_version INTEGER NOT NULL)")
    conn.execute("INSERT INTO meta (id, password_version) VALUES (1, 1)")
    conn.execute(
        "INSERT INTO credentials (api_key, notes) VALUES (?, ?)",
        (old_box.seal("secret-1", aad="credentials.api_key"), "plain-note"),
    )
    conn.execute(
        "INSERT INTO credentials (api_key, notes) VALUES (?, ?)",
        (old_box.seal("secret-2", aad="credentials.api_key"), None),
    )
    conn.commit()
    conn.close()

    result = rotate_sqlite_secrets(
        db_path,
        key_path,
        {"credentials": ["api_key", "notes"]},
        password_version_table="meta",
    )
    assert result.rows_updated == 2
    assert result.cells_rotated == 2
    assert result.password_version == 2

    new_key = load_or_create_key(key_path)
    assert new_key != old_key
    assert stat.S_IMODE(os.stat(key_path).st_mode) == 0o600
    new_box = SecretBox(new_key)

    conn = sqlite3.connect(str(db_path))
    rows = conn.execute("SELECT api_key, notes FROM credentials ORDER BY id").fetchall()
    pv = conn.execute("SELECT password_version FROM meta WHERE id = 1").fetchone()[0]
    conn.close()

    assert pv == 2
    assert new_box.open(rows[0][0], aad="credentials.api_key") == "secret-1"
    assert rows[0][1] == "plain-note"
    assert new_box.open(rows[1][0], aad="credentials.api_key") == "secret-2"
    assert rows[1][1] is None

    # Old key must fail closed on rotated values
    with pytest.raises(SecretDecryptionError):
        old_box.open(rows[0][0], aad="credentials.api_key")


def test_rotate_sqlite_secrets_rolls_back_on_error(tmp_path: Path) -> None:
    db_path = tmp_path / "app.db"
    key_path = tmp_path / "master.key"
    old_key = load_or_create_key(key_path)
    old_box = SecretBox(old_key)

    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE credentials (id INTEGER PRIMARY KEY, api_key TEXT)")
    conn.execute("CREATE TABLE meta (id INTEGER PRIMARY KEY, password_version INTEGER NOT NULL)")
    conn.execute("INSERT INTO meta (id, password_version) VALUES (1, 5)")
    valid_token = old_box.seal("good-secret", aad="credentials.api_key")
    conn.execute("INSERT INTO credentials (api_key) VALUES (?)", (valid_token,))
    conn.execute("INSERT INTO credentials (api_key) VALUES (?)", ("enc:v1:corrupted!!!",))
    conn.commit()
    conn.close()

    with pytest.raises(SecretDecryptionError):
        rotate_sqlite_secrets(
            db_path,
            key_path,
            {"credentials": ["api_key"]},
            password_version_table="meta",
        )

    # Key file unchanged, DB rolled back, no leftover staged key files
    assert load_or_create_key(key_path) == old_key
    staged = list(tmp_path.glob(".master.key.staged.*"))
    assert staged == []

    conn = sqlite3.connect(str(db_path))
    stored = conn.execute("SELECT api_key FROM credentials WHERE id = 1").fetchone()[0]
    pv = conn.execute("SELECT password_version FROM meta WHERE id = 1").fetchone()[0]
    conn.close()
    assert stored == valid_token
    assert pv == 5


# ---------------------------------------------------------------------------
# 3. Asset DSL Compiler
# ---------------------------------------------------------------------------


@pytest.fixture()
def asset_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute(
        """
        CREATE TABLE assets (
            id INTEGER PRIMARY KEY,
            host TEXT,
            domain TEXT,
            ip TEXT,
            title TEXT,
            url TEXT,
            service TEXT,
            technologies TEXT,
            tags TEXT,
            port INTEGER,
            status_code INTEGER
        )
        """
    )
    conn.executemany(
        """
        INSERT INTO assets (
            id, host, domain, ip, title, url, service, technologies, tags, port, status_code
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                1,
                "api.example.com",
                "example.com",
                "10.0.0.1",
                "Admin Panel",
                "https://api.example.com/admin",
                "https",
                json.dumps(["nginx", "fastapi"]),
                json.dumps(["prod", "external"]),
                443,
                200,
            ),
            (
                2,
                "staging.example.com",
                "example.com",
                "10.0.0.2",
                "Staging Login",
                "http://staging.example.com:8080/login",
                "http",
                json.dumps(["apache", "php"]),
                json.dumps(["staging"]),
                8080,
                403,
            ),
            (
                3,
                "db.internal.local",
                "internal.local",
                "192.168.1.5",
                "",
                "",
                "postgres",
                "postgresql,linux",
                "internal,db",
                5432,
                0,
            ),
        ],
    )
    conn.commit()
    return conn


def _query_ids(conn: sqlite3.Connection, dsl: str) -> list[int]:
    compiled = compile_asset_query(dsl)
    rows = conn.execute(
        f"SELECT id FROM assets WHERE {compiled.where_sql} ORDER BY id",
        compiled.params,
    ).fetchall()
    return [int(r[0]) for r in rows]


def test_asset_dsl_queries_and_precedence(asset_db: sqlite3.Connection) -> None:
    assert _query_ids(asset_db, "host=api.example.com") == [1]
    assert _query_ids(asset_db, "host==api.example.com AND port>=443") == [1]
    assert _query_ids(asset_db, "domain=example.com AND status_code<300") == [1]
    assert _query_ids(asset_db, "port>443 AND port<=8080") == [2, 3]
    assert _query_ids(asset_db, 'title="Admin Panel"') == [1]
    assert _query_ids(asset_db, "technologies=nginx") == [1]
    assert _query_ids(asset_db, "technologies!=nginx AND domain=example.com") == [2]
    assert _query_ids(asset_db, "tags=internal") == [3]
    assert _query_ids(asset_db, "postgres") == [3]
    assert _query_ids(asset_db, '"Staging Login" OR service=postgres') == [2, 3]

    # Precedence: AND binds tighter than OR, parentheses override
    assert _query_ids(
        asset_db,
        "service=postgres OR domain=example.com AND status_code=200",
    ) == [1, 3]
    assert _query_ids(
        asset_db,
        "(service=postgres OR domain=example.com) AND port=443",
    ) == [1]

    # Compiler class interface
    compiled = AssetDSLCompiler().compile("ip=10.0.0.1")
    assert compiled.where_sql == "ip = ?"
    assert compiled.params == ["10.0.0.1"]


@pytest.mark.parametrize(
    "bad_query",
    [
        "",
        "   ",
        "password=secret",
        "1=1",
        "host=api.example.com OR 1=1",
        "host=api.example.com; DROP TABLE assets",
        "host=api.example.com -- comment",
        "host=api.example.com /* comment */",
        "host=api.example.com UNION SELECT 1",
        "port=notanumber",
        "host>alpha",
        "technologies>=nginx",
        "(host=api.example.com",
        'title="unterminated',
    ],
)
def test_asset_dsl_rejects_unknown_fields_and_sqli(bad_query: str) -> None:
    with pytest.raises(AssetDSLError):
        compile_asset_query(bad_query)


# ---------------------------------------------------------------------------
# 4. Encrypted Cold Task Archive Storage
# ---------------------------------------------------------------------------


class FakeS3Client:
    """Offline injectable S3 client supporting versioning, SSE, HEAD, and ranged GET."""

    def __init__(
        self,
        *,
        override_head_sse: str | None = None,
        override_head_kms: str | None = None,
        corrupt_readback_byte: bool = False,
        drift_etag_on_get: bool = False,
    ) -> None:
        self.objects: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.latest_version: dict[tuple[str, str], str] = {}
        self.deleted: list[tuple[str, str, str | None]] = []
        self.get_ranges: list[tuple[str, str]] = []
        self._version_counter = 0
        self._override_head_sse = override_head_sse
        self._override_head_kms = override_head_kms
        self._corrupt_readback_byte = corrupt_readback_byte
        self._drift_etag_on_get = drift_etag_on_get

    def put_object(self, **kwargs: Any) -> dict[str, Any]:
        bucket = kwargs["Bucket"]
        key = kwargs["Key"]
        body = bytes(kwargs["Body"])
        self._version_counter += 1
        version_id = f"v{self._version_counter}"
        etag = f'"etag-{version_id}"'
        record = {
            "Body": body,
            "ETag": etag,
            "VersionId": version_id,
            "ServerSideEncryption": kwargs.get("ServerSideEncryption"),
            "SSEKMSKeyId": kwargs.get("SSEKMSKeyId"),
            "ContentLength": len(body),
        }
        self.objects[(bucket, key, version_id)] = record
        self.latest_version[(bucket, key)] = version_id
        return {
            "ETag": etag,
            "VersionId": version_id,
            "ServerSideEncryption": record["ServerSideEncryption"],
            "SSEKMSKeyId": record["SSEKMSKeyId"],
        }

    def _resolve(self, bucket: str, key: str, version_id: str | None) -> dict[str, Any]:
        vid = version_id or self.latest_version[(bucket, key)]
        return self.objects[(bucket, key, vid)]

    def head_object(self, **kwargs: Any) -> dict[str, Any]:
        rec = self._resolve(kwargs["Bucket"], kwargs["Key"], kwargs.get("VersionId"))
        return {
            "ETag": rec["ETag"],
            "VersionId": rec["VersionId"],
            "ContentLength": rec["ContentLength"],
            "ServerSideEncryption": (
                self._override_head_sse
                if self._override_head_sse is not None
                else rec["ServerSideEncryption"]
            ),
            "SSEKMSKeyId": (
                self._override_head_kms
                if self._override_head_kms is not None
                else rec["SSEKMSKeyId"]
            ),
        }

    def get_object(self, **kwargs: Any) -> dict[str, Any]:
        rec = self._resolve(kwargs["Bucket"], kwargs["Key"], kwargs.get("VersionId"))
        if_match = kwargs.get("IfMatch")
        if if_match is not None and if_match != rec["ETag"]:
            raise RuntimeError("PreconditionFailed: ETag mismatch")

        range_header = kwargs["Range"]
        self.get_ranges.append((range_header, str(if_match)))
        prefix = "bytes="
        assert range_header.startswith(prefix)
        start_s, end_s = range_header[len(prefix) :].split("-", 1)
        start, end = int(start_s), int(end_s)
        chunk = bytearray(rec["Body"][start : end + 1])
        if self._corrupt_readback_byte and chunk:
            chunk[0] ^= 0xFF

        etag = '"drifted-etag"' if self._drift_etag_on_get else rec["ETag"]
        return {"Body": io.BytesIO(bytes(chunk)), "ETag": etag}

    def delete_object(self, **kwargs: Any) -> dict[str, Any]:
        bucket = kwargs["Bucket"]
        key = kwargs["Key"]
        vid = kwargs.get("VersionId")
        self.deleted.append((bucket, key, vid))
        if vid is not None:
            self.objects.pop((bucket, key, vid), None)
        return {}


def test_create_tar_zst_deterministic_and_extract_roundtrip(tmp_path: Path) -> None:
    src = tmp_path / "task_data"
    (src / "sub").mkdir(parents=True)
    f1 = src / "report.txt"
    f2 = src / "sub" / "notes.txt"
    f1.write_text("hello archive", encoding="utf-8")
    f2.write_text("nested data", encoding="utf-8")
    os.symlink("report.txt", src / "latest.txt")

    out1 = tmp_path / "a1.tar.zst"
    out2 = tmp_path / "a2.tar.zst"
    sha1, size1 = create_tar_zst(src, out1)

    # Touch mtime to verify deterministic output
    os.utime(f1, (1_700_000_000, 1_700_000_000))
    sha2, size2 = create_tar_zst(src, out2)

    assert sha1 == sha2
    assert size1 == size2
    assert out1.read_bytes() == out2.read_bytes()

    dest = tmp_path / "restored"
    extract_tar_zst(out1, dest)
    assert (dest / "report.txt").read_text(encoding="utf-8") == "hello archive"
    assert (dest / "sub" / "notes.txt").read_text(encoding="utf-8") == "nested data"
    assert (dest / "latest.txt").is_symlink()
    assert os.readlink(dest / "latest.txt") == "report.txt"


def _build_malicious_tar_zst(path: Path, member: tarfile.TarInfo, data: bytes = b"x") -> None:
    compressor = zstd.ZstdCompressor(level=1)
    with path.open("wb") as raw_fh:
        with compressor.stream_writer(raw_fh, closefd=False) as zstream:
            with tarfile.open(fileobj=zstream, mode="w|") as tar:
                if member.isfile():
                    member.size = len(data)
                    tar.addfile(member, io.BytesIO(data))
                else:
                    tar.addfile(member)


def test_extract_tar_zst_rejects_traversal_and_escaping_symlinks(tmp_path: Path) -> None:
    # 1. Parent traversal (..)
    m1 = tarfile.TarInfo(name="../escape.txt")
    p1 = tmp_path / "trav.tar.zst"
    _build_malicious_tar_zst(p1, m1)
    with pytest.raises(ArchiveIntegrityError, match="Path traversal"):
        extract_tar_zst(p1, tmp_path / "d1")

    # 2. Absolute path
    m2 = tarfile.TarInfo(name="/etc/passwd")
    p2 = tmp_path / "abs.tar.zst"
    _build_malicious_tar_zst(p2, m2)
    with pytest.raises(ArchiveIntegrityError, match="Absolute"):
        extract_tar_zst(p2, tmp_path / "d2")

    # 3. Symlink escaping dest_dir
    m3 = tarfile.TarInfo(name="sub/badlink")
    m3.type = tarfile.SYMTYPE
    m3.linkname = "../../outside.txt"
    p3 = tmp_path / "sym.tar.zst"
    _build_malicious_tar_zst(p3, m3)
    with pytest.raises(ArchiveIntegrityError, match="escapes destination"):
        extract_tar_zst(p3, tmp_path / "d3")

    # 4. Absolute symlink target
    m4 = tarfile.TarInfo(name="badabs")
    m4.type = tarfile.SYMTYPE
    m4.linkname = "/etc/shadow"
    p4 = tmp_path / "symabs.tar.zst"
    _build_malicious_tar_zst(p4, m4)
    with pytest.raises(ArchiveIntegrityError, match="Absolute link target"):
        extract_tar_zst(p4, tmp_path / "d4")


def test_s3_backend_refuses_unencrypted_mode() -> None:
    client = FakeS3Client()
    for mode in ("", "none", "NONE", "plaintext"):
        with pytest.raises(ArchiveIntegrityError, match="Unencrypted or unsupported SSE"):
            S3ArchiveBackend(client, "bucket", sse_mode=mode)

    with pytest.raises(ArchiveIntegrityError, match="kms_key_arn"):
        S3ArchiveBackend(client, "bucket", sse_mode="AES256", kms_key_arn="arn:aws:kms:us-east-1:1:key/a")


def test_s3_backend_kms_archive_and_restore_lifecycle(tmp_path: Path) -> None:
    kms_arn = "arn:aws:kms:us-east-1:123456789012:key/test-key"
    client = FakeS3Client()
    backend = S3ArchiveBackend(
        client,
        "cold-archives",
        sse_mode="aws:kms",
        kms_key_arn=kms_arn,
        readback_chunk_size=1024,  # Exercise multi-chunk ranged readback
    )

    task_dir = tmp_path / "task-42"
    task_dir.mkdir()
    (task_dir / "blob.bin").write_bytes(os.urandom(4096))

    committed: list[ArchiveManifest] = []
    manifest = backend.archive_task(
        "task-42",
        task_dir,
        commit_fn=lambda m: committed.append(m),
    )

    assert len(committed) == 1
    assert manifest.sse_mode == "aws:kms"
    assert manifest.kms_key_arn == kms_arn
    assert manifest.storage_backend == "s3"
    assert len(client.get_ranges) >= 2  # Multi-chunk ranged readback with IfMatch
    assert all(etag == manifest.etag for _, etag in client.get_ranges)

    # Local source dir deleted ONLY after commit + .remote marker written
    assert not task_dir.exists()
    marker = backend.remote_marker_path(task_dir)
    assert marker.exists()
    loaded = ArchiveManifest.from_json(marker.read_text(encoding="utf-8"))
    assert loaded == manifest

    # Restore task and confirm journal + .remote marker cleaned up
    restored = backend.restore_task(manifest, task_dir)
    assert restored == task_dir
    assert (task_dir / "blob.bin").exists()
    assert not marker.exists()
    assert not backend.restore_journal_path(task_dir).exists()


def test_s3_backend_deletes_version_on_verification_failure(tmp_path: Path) -> None:
    task_dir = tmp_path / "task-bad"
    task_dir.mkdir()
    (task_dir / "data.txt").write_text("important evidence", encoding="utf-8")

    # 1. Corrupt readback SHA-256 -> deletes exact VersionId, keeps local dir
    corrupt_client = FakeS3Client(corrupt_readback_byte=True)
    backend = S3ArchiveBackend(corrupt_client, "bucket", sse_mode="AES256")
    assert READBACK_CHUNK_SIZE == 8 * 1024 * 1024

    with pytest.raises(ArchiveIntegrityError, match="SHA-256 mismatch"):
        backend.archive_task("task-bad", task_dir)

    assert corrupt_client.deleted == [("bucket", "archives/task-bad.tar.zst", "v1")]
    assert task_dir.exists()
    assert not backend.remote_marker_path(task_dir).exists()

    # 2. KMS key ARN mismatch on HEAD -> deletes exact VersionId, keeps local dir
    wrong_kms_client = FakeS3Client(override_head_kms="arn:aws:kms:us-east-1:1:key/wrong")
    kms_backend = S3ArchiveBackend(
        wrong_kms_client,
        "bucket",
        sse_mode="aws:kms",
        kms_key_arn="arn:aws:kms:us-east-1:1:key/expected",
    )
    with pytest.raises(ArchiveIntegrityError, match="KMS key ARN mismatch"):
        kms_backend.archive_task("task-bad", task_dir)

    assert wrong_kms_client.deleted == [("bucket", "archives/task-bad.tar.zst", "v1")]
    assert task_dir.exists()

    # 3. ETag drift during readback -> deletes exact VersionId
    drift_client = FakeS3Client(drift_etag_on_get=True)
    drift_backend = S3ArchiveBackend(drift_client, "bucket", sse_mode="AES256")
    with pytest.raises(ArchiveIntegrityError, match="ETag drift"):
        drift_backend.archive_task("task-bad", task_dir)

    assert drift_client.deleted == [("bucket", "archives/task-bad.tar.zst", "v1")]
    assert task_dir.exists()


def test_s3_backend_preserves_local_files_if_db_commit_fails(tmp_path: Path) -> None:
    client = FakeS3Client()
    backend = S3ArchiveBackend(client, "bucket", sse_mode="AES256")

    task_dir = tmp_path / "task-db-fail"
    task_dir.mkdir()
    (task_dir / "keep.txt").write_text("must not lose", encoding="utf-8")

    def failing_commit(_manifest: ArchiveManifest) -> None:
        raise RuntimeError("SQLite disk full")

    with pytest.raises(RuntimeError, match="SQLite disk full"):
        backend.archive_task("task-db-fail", task_dir, commit_fn=failing_commit)

    # Local directory MUST remain intact and no .remote marker written
    assert task_dir.exists()
    assert (task_dir / "keep.txt").read_text(encoding="utf-8") == "must not lose"
    assert not backend.remote_marker_path(task_dir).exists()

"""Encrypted cold task archive storage with deterministic tar.zst and S3 verification."""

from __future__ import annotations

import hashlib
import io
import json
import os
import posixpath
import secrets
import shutil
import tarfile
import time
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Protocol

import zstandard as zstd

READBACK_CHUNK_SIZE = 8 * 1024 * 1024  # 8 MiB
ALLOWED_SSE_MODES: frozenset[str] = frozenset({"AES256", "aws:kms"})
_IO_COPY_CHUNK = 64 * 1024


class ArchiveIntegrityError(RuntimeError):
    """Raised when archive creation, extraction, encryption, or readback verification fails."""


@dataclass(frozen=True)
class ArchiveManifest:
    """Metadata describing a verified cold task archive."""

    task_id: str
    created_at: float
    sha256: str
    size_bytes: int
    storage_backend: str
    remote_key: str
    etag: str
    sse_mode: str
    kms_key_arn: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the manifest to a JSON-compatible dict."""
        return asdict(self)

    def to_json(self) -> str:
        """Serialize the manifest to deterministic JSON."""
        return json.dumps(self.to_dict(), sort_keys=True, indent=2)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ArchiveManifest:
        """Deserialize a manifest from a mapping."""
        return cls(
            task_id=str(data["task_id"]),
            created_at=float(data["created_at"]),
            sha256=str(data["sha256"]),
            size_bytes=int(data["size_bytes"]),
            storage_backend=str(data["storage_backend"]),
            remote_key=str(data["remote_key"]),
            etag=str(data["etag"]),
            sse_mode=str(data["sse_mode"]),
            kms_key_arn=(
                None if data.get("kms_key_arn") is None else str(data["kms_key_arn"])
            ),
        )

    @classmethod
    def from_json(cls, payload: str) -> ArchiveManifest:
        """Deserialize a manifest from a JSON string."""
        raw = json.loads(payload)
        if not isinstance(raw, dict):
            raise ArchiveIntegrityError("Archive manifest JSON must be an object")
        return cls.from_dict(raw)


class S3ClientProtocol(Protocol):
    """Minimal injectable S3 client interface compatible with boto3."""

    def put_object(self, **kwargs: Any) -> dict[str, Any]: ...

    def head_object(self, **kwargs: Any) -> dict[str, Any]: ...

    def get_object(self, **kwargs: Any) -> dict[str, Any]: ...

    def delete_object(self, **kwargs: Any) -> dict[str, Any]: ...


def _fsync_directory(directory: Path) -> None:
    try:
        dir_fd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _atomic_write_json(target_path: Path, payload: Mapping[str, Any]) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target_path.parent / (
        f".{target_path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    )
    encoded = json.dumps(payload, sort_keys=True, indent=2).encode("utf-8")
    fd = os.open(
        str(tmp_path),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        view = memoryview(encoded)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    except Exception:
        os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise
    else:
        os.close(fd)

    os.replace(str(tmp_path), str(target_path))
    _fsync_directory(target_path.parent)


def _collect_sorted_entries(source_dir: Path) -> list[tuple[str, Path]]:
    entries: list[tuple[str, Path]] = []
    for root, dirs, files in os.walk(source_dir, followlinks=False):
        dirs.sort()
        files.sort()
        root_path = Path(root)
        for name in dirs:
            full = root_path / name
            rel = full.relative_to(source_dir).as_posix()
            entries.append((rel, full))
        for name in files:
            full = root_path / name
            rel = full.relative_to(source_dir).as_posix()
            entries.append((rel, full))
    entries.sort(key=lambda item: item[0])
    return entries


def _add_deterministic_entry(tar: tarfile.TarFile, arcname: str, full_path: Path) -> None:
    st = os.lstat(full_path)
    info = tarfile.TarInfo(name=arcname)
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    info.mode = st.st_mode & 0o777

    if full_path.is_symlink():
        info.type = tarfile.SYMTYPE
        info.linkname = os.readlink(full_path)
        info.size = 0
        tar.addfile(info)
    elif full_path.is_dir():
        info.type = tarfile.DIRTYPE
        info.size = 0
        tar.addfile(info)
    elif full_path.is_file():
        info.type = tarfile.REGTYPE
        info.size = st.st_size
        with full_path.open("rb") as fh:
            tar.addfile(info, fileobj=fh)
    else:
        raise ArchiveIntegrityError(f"Unsupported file type in archive source: {full_path}")


def _hash_and_size(path: Path) -> tuple[str, int]:
    hasher = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_IO_COPY_CHUNK)
            if not chunk:
                break
            hasher.update(chunk)
            size += len(chunk)
    return hasher.hexdigest(), size


def create_tar_zst(source_dir: Path, output_path: Path) -> tuple[str, int]:
    """Create a deterministic ``.tar.zst`` archive of ``source_dir``.

    Returns:
        ``(sha256_hex, size_bytes)`` of the resulting ``.tar.zst`` file.
    """
    src = Path(source_dir)
    out = Path(output_path)
    if not src.is_dir():
        raise ArchiveIntegrityError(f"Archive source is not a directory: {src}")

    out.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = out.parent / f".{out.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    entries = _collect_sorted_entries(src)

    compressor = zstd.ZstdCompressor(level=3)
    try:
        with tmp_out.open("wb") as raw_fh:
            with compressor.stream_writer(raw_fh, closefd=False) as zstd_stream:
                with tarfile.open(fileobj=zstd_stream, mode="w|") as tar:
                    for arcname, full_path in entries:
                        _add_deterministic_entry(tar, arcname, full_path)
            raw_fh.flush()
            os.fsync(raw_fh.fileno())
        os.replace(str(tmp_out), str(out))
        _fsync_directory(out.parent)
    except Exception:
        tmp_out.unlink(missing_ok=True)
        raise

    return _hash_and_size(out)


def _validate_member_path(name: str, dest_root: Path) -> Path:
    if not name or "\x00" in name:
        raise ArchiveIntegrityError(f"Invalid archive member name: {name!r}")
    if name.startswith("/") or name.startswith("\\"):
        raise ArchiveIntegrityError(f"Absolute archive member path rejected: {name!r}")

    posix = PurePosixPath(name)
    if posix.is_absolute() or ".." in posix.parts:
        raise ArchiveIntegrityError(f"Path traversal archive member rejected: {name!r}")

    target = (dest_root / Path(*posix.parts)).resolve()
    if not target.is_relative_to(dest_root):
        raise ArchiveIntegrityError(f"Archive member escapes destination directory: {name!r}")
    return target


def _validate_link_target(member: tarfile.TarInfo, target_path: Path, dest_root: Path) -> None:
    linkname = member.linkname
    if not linkname or "\x00" in linkname:
        raise ArchiveIntegrityError(f"Invalid link target for {member.name!r}")
    if linkname.startswith("/") or linkname.startswith("\\"):
        raise ArchiveIntegrityError(
            f"Absolute link target rejected for {member.name!r}: {linkname!r}"
        )

    if member.issym():
        parent_rel = target_path.parent.relative_to(dest_root).as_posix()
        joined = posixpath.normpath(posixpath.join(parent_rel, linkname))
    else:
        joined = posixpath.normpath(linkname)

    if joined == ".." or joined.startswith("../") or joined.startswith("/"):
        raise ArchiveIntegrityError(
            f"Link target escapes destination directory for {member.name!r}: {linkname!r}"
        )

    resolved = (dest_root / joined).resolve()
    if not resolved.is_relative_to(dest_root):
        raise ArchiveIntegrityError(
            f"Resolved link target escapes destination directory for {member.name!r}: {linkname!r}"
        )


def _extract_member(
    tar: tarfile.TarFile,
    member: tarfile.TarInfo,
    dest_root: Path,
) -> None:
    if member.ischr() or member.isblk() or member.isfifo():
        raise ArchiveIntegrityError(f"Special device/FIFO member rejected: {member.name!r}")

    target = _validate_member_path(member.name, dest_root)

    if member.isdir():
        target.mkdir(parents=True, exist_ok=True)
        return

    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.parent.resolve().is_relative_to(dest_root):
        raise ArchiveIntegrityError(
            f"Parent directory escapes destination for member {member.name!r}"
        )

    if member.issym():
        _validate_link_target(member, target, dest_root)
        if target.exists() or target.is_symlink():
            target.unlink()
        os.symlink(member.linkname, target)
        return

    if member.islnk():
        _validate_link_target(member, target, dest_root)
        link_src = (dest_root / Path(*PurePosixPath(member.linkname).parts)).resolve()
        if not link_src.is_relative_to(dest_root):
            raise ArchiveIntegrityError(f"Hardlink source escapes destination: {member.name!r}")
        if target.exists() or target.is_symlink():
            target.unlink()
        os.link(link_src, target)
        return

    if member.isfile():
        extracted = tar.extractfile(member)
        if extracted is None:
            raise ArchiveIntegrityError(f"Failed to read file member {member.name!r}")
        with extracted, target.open("wb") as out_fh:
            shutil.copyfileobj(extracted, out_fh, length=_IO_COPY_CHUNK)
        os.chmod(target, member.mode & 0o777)
        return

    raise ArchiveIntegrityError(f"Unsupported tar member type for {member.name!r}")


def extract_tar_zst(archive_path: Path, dest_dir: Path) -> None:
    """Safely extract a ``.tar.zst`` archive into ``dest_dir``.

    Rejects ``..`` traversal, absolute paths, special device files, and symlinks
    or hardlinks escaping ``dest_dir``.
    """
    archive = Path(archive_path)
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    dest_root = dest.resolve()

    decompressor = zstd.ZstdDecompressor()
    try:
        with archive.open("rb") as raw_fh:
            with decompressor.stream_reader(raw_fh) as zstd_stream:
                with tarfile.open(fileobj=zstd_stream, mode="r|") as tar:
                    for member in tar:
                        _extract_member(tar, member, dest_root)
    except ArchiveIntegrityError:
        raise
    except (tarfile.TarError, zstd.ZstdError, OSError) as exc:
        raise ArchiveIntegrityError(f"Failed to extract archive {archive}: {exc}") from exc


def _read_body_bytes(body: Any) -> bytes:
    if isinstance(body, (bytes, bytearray)):
        return bytes(body)
    if hasattr(body, "read"):
        data = body.read()
        if isinstance(data, (bytes, bytearray)):
            return bytes(data)
    raise ArchiveIntegrityError("S3 get_object returned an unreadable Body")


class S3ArchiveBackend:
    """Encrypted S3 cold archive backend with mandatory SSE and ranged readback verification."""

    def __init__(
        self,
        client: S3ClientProtocol,
        bucket: str,
        *,
        prefix: str = "archives/",
        sse_mode: str = "AES256",
        kms_key_arn: str | None = None,
        readback_chunk_size: int = READBACK_CHUNK_SIZE,
    ) -> None:
        if sse_mode not in ALLOWED_SSE_MODES:
            raise ArchiveIntegrityError(
                f"Unencrypted or unsupported SSE mode {sse_mode!r}; "
                f"must be one of {sorted(ALLOWED_SSE_MODES)}"
            )
        if sse_mode == "AES256" and kms_key_arn is not None:
            raise ArchiveIntegrityError("kms_key_arn is only valid when sse_mode is 'aws:kms'")
        if readback_chunk_size <= 0:
            raise ValueError("readback_chunk_size must be > 0")

        self._client = client
        self._bucket = bucket
        self._prefix = prefix.strip("/")
        self._sse_mode = sse_mode
        self._kms_key_arn = kms_key_arn
        self._readback_chunk_size = readback_chunk_size

    def _remote_key_for(self, task_id: str) -> str:
        safe_id = task_id.strip("/")
        if not safe_id or ".." in PurePosixPath(safe_id).parts:
            raise ArchiveIntegrityError(f"Invalid task_id for remote key: {task_id!r}")
        if self._prefix:
            return f"{self._prefix}/{safe_id}.tar.zst"
        return f"{safe_id}.tar.zst"

    def _delete_version_best_effort(self, remote_key: str, version_id: str | None) -> None:
        delete_kwargs: dict[str, Any] = {"Bucket": self._bucket, "Key": remote_key}
        if version_id is not None:
            delete_kwargs["VersionId"] = version_id
        self._client.delete_object(**delete_kwargs)

    def _verify_head_sse(
        self,
        remote_key: str,
        version_id: str | None,
        expected_size: int,
        expected_etag: str,
    ) -> None:
        head_kwargs: dict[str, Any] = {"Bucket": self._bucket, "Key": remote_key}
        if version_id is not None:
            head_kwargs["VersionId"] = version_id
        head = self._client.head_object(**head_kwargs)

        actual_sse = head.get("ServerSideEncryption")
        if actual_sse != self._sse_mode:
            raise ArchiveIntegrityError(
                f"SSE verification failed for {remote_key}: "
                f"expected {self._sse_mode!r}, got {actual_sse!r}"
            )
        if self._sse_mode == "aws:kms" and self._kms_key_arn is not None:
            actual_kms = head.get("SSEKMSKeyId")
            if actual_kms != self._kms_key_arn:
                raise ArchiveIntegrityError(
                    f"KMS key ARN mismatch for {remote_key}: "
                    f"expected {self._kms_key_arn!r}, got {actual_kms!r}"
                )

        actual_size = head.get("ContentLength")
        if actual_size != expected_size:
            raise ArchiveIntegrityError(
                f"HEAD ContentLength mismatch for {remote_key}: "
                f"expected {expected_size}, got {actual_size}"
            )

        head_etag = head.get("ETag")
        if head_etag is not None and head_etag != expected_etag:
            raise ArchiveIntegrityError(
                f"HEAD ETag mismatch for {remote_key}: "
                f"expected {expected_etag!r}, got {head_etag!r}"
            )

    def _ranged_readback_verify(
        self,
        remote_key: str,
        *,
        etag: str,
        expected_size: int,
        expected_sha256: str,
        version_id: str | None = None,
        sink: io.BufferedWriter | None = None,
    ) -> None:
        hasher = hashlib.sha256()
        total_read = 0
        offset = 0

        while offset < expected_size:
            end = min(offset + self._readback_chunk_size - 1, expected_size - 1)
            expected_chunk_len = end - offset + 1
            get_kwargs: dict[str, Any] = {
                "Bucket": self._bucket,
                "Key": remote_key,
                "Range": f"bytes={offset}-{end}",
                "IfMatch": etag,
            }
            if version_id is not None:
                get_kwargs["VersionId"] = version_id

            resp = self._client.get_object(**get_kwargs)
            resp_etag = resp.get("ETag")
            if resp_etag is not None and resp_etag != etag:
                raise ArchiveIntegrityError(
                    f"ETag drift during ranged readback for {remote_key}: "
                    f"expected {etag!r}, got {resp_etag!r}"
                )

            chunk = _read_body_bytes(resp.get("Body"))
            if len(chunk) != expected_chunk_len:
                raise ArchiveIntegrityError(
                    f"Ranged readback length mismatch for {remote_key} "
                    f"at bytes={offset}-{end}: expected {expected_chunk_len}, got {len(chunk)}"
                )
            hasher.update(chunk)
            if sink is not None:
                sink.write(chunk)
            total_read += len(chunk)
            offset += expected_chunk_len

        if total_read != expected_size:
            raise ArchiveIntegrityError(
                f"Readback total size mismatch for {remote_key}: "
                f"expected {expected_size}, got {total_read}"
            )
        actual_sha256 = hasher.hexdigest()
        if actual_sha256 != expected_sha256:
            raise ArchiveIntegrityError(
                f"Readback SHA-256 mismatch for {remote_key}: "
                f"expected {expected_sha256}, got {actual_sha256}"
            )

    def upload_and_verify(
        self,
        task_id: str,
        archive_path: Path,
        expected_sha256: str,
        expected_size: int,
    ) -> ArchiveManifest:
        """Upload ``archive_path`` with mandatory SSE, verify via HEAD + 8 MiB ranged readback.

        Deletes the exact uploaded ``VersionId`` if any verification check fails.
        """
        remote_key = self._remote_key_for(task_id)
        put_kwargs: dict[str, Any] = {
            "Bucket": self._bucket,
            "Key": remote_key,
            "Body": archive_path.read_bytes(),
            "ServerSideEncryption": self._sse_mode,
        }
        if self._kms_key_arn is not None:
            put_kwargs["SSEKMSKeyId"] = self._kms_key_arn

        put_resp = self._client.put_object(**put_kwargs)
        etag = str(put_resp.get("ETag") or "")
        if not etag:
            self._delete_version_best_effort(remote_key, put_resp.get("VersionId"))
            raise ArchiveIntegrityError(f"S3 put_object returned empty ETag for {remote_key}")

        version_id_raw = put_resp.get("VersionId")
        version_id = None if version_id_raw is None else str(version_id_raw)

        try:
            self._verify_head_sse(remote_key, version_id, expected_size, etag)
            self._ranged_readback_verify(
                remote_key,
                etag=etag,
                expected_size=expected_size,
                expected_sha256=expected_sha256,
                version_id=version_id,
            )
        except Exception as exc:
            self._delete_version_best_effort(remote_key, version_id)
            if isinstance(exc, ArchiveIntegrityError):
                raise
            raise ArchiveIntegrityError(
                f"Archive verification failed for {remote_key}: {exc}"
            ) from exc

        return ArchiveManifest(
            task_id=task_id,
            created_at=time.time(),
            sha256=expected_sha256,
            size_bytes=expected_size,
            storage_backend="s3",
            remote_key=remote_key,
            etag=etag,
            sse_mode=self._sse_mode,
            kms_key_arn=self._kms_key_arn,
        )

    @staticmethod
    def remote_marker_path(source_dir: Path) -> Path:
        """Return the ``.remote`` marker file path corresponding to ``source_dir``."""
        return source_dir.parent / f"{source_dir.name}.remote"

    @staticmethod
    def restore_journal_path(dest_dir: Path) -> Path:
        """Return the crash-safe restore journal path corresponding to ``dest_dir``."""
        return dest_dir.parent / f".{dest_dir.name}.restore.journal"

    def archive_task(
        self,
        task_id: str,
        source_dir: Path,
        *,
        commit_fn: Callable[[ArchiveManifest], None] | None = None,
        work_dir: Path | None = None,
    ) -> ArchiveManifest:
        """Pack, upload, verify, commit, write ``.remote`` marker, and delete local files.

        Local files in ``source_dir`` are removed ONLY after verified S3 upload,
        successful ``commit_fn`` (e.g. DB commit), and durable ``.remote`` marker write.
        """
        src = Path(source_dir)
        staging_root = Path(work_dir) if work_dir is not None else src.parent
        staging_root.mkdir(parents=True, exist_ok=True)
        tmp_archive = staging_root / (
            f".{src.name}.archive.{os.getpid()}.{secrets.token_hex(6)}.tar.zst"
        )

        try:
            sha256, size_bytes = create_tar_zst(src, tmp_archive)
            manifest = self.upload_and_verify(task_id, tmp_archive, sha256, size_bytes)
            if commit_fn is not None:
                commit_fn(manifest)
            _atomic_write_json(self.remote_marker_path(src), manifest.to_dict())
            shutil.rmtree(src)
            return manifest
        finally:
            tmp_archive.unlink(missing_ok=True)

    def restore_task(
        self,
        manifest: ArchiveManifest,
        dest_dir: Path,
        *,
        work_dir: Path | None = None,
    ) -> Path:
        """Download, verify, and safely extract a cold archive using a crash-safe restore journal."""
        dest = Path(dest_dir)
        dest.parent.mkdir(parents=True, exist_ok=True)
        staging_root = Path(work_dir) if work_dir is not None else dest.parent
        staging_root.mkdir(parents=True, exist_ok=True)

        journal_path = self.restore_journal_path(dest)
        tmp_archive = staging_root / (
            f".{dest.name}.restore.{os.getpid()}.{secrets.token_hex(6)}.tar.zst"
        )
        tmp_extract = dest.parent / (
            f".{dest.name}.extract.{os.getpid()}.{secrets.token_hex(6)}"
        )

        _atomic_write_json(
            journal_path,
            {
                "state": "downloading",
                "task_id": manifest.task_id,
                "remote_key": manifest.remote_key,
                "etag": manifest.etag,
                "sha256": manifest.sha256,
                "dest_dir": str(dest),
            },
        )

        try:
            with tmp_archive.open("wb") as archive_fh:
                self._ranged_readback_verify(
                    manifest.remote_key,
                    etag=manifest.etag,
                    expected_size=manifest.size_bytes,
                    expected_sha256=manifest.sha256,
                    sink=archive_fh,
                )
                archive_fh.flush()
                os.fsync(archive_fh.fileno())

            _atomic_write_json(
                journal_path,
                {
                    "state": "extracting",
                    "task_id": manifest.task_id,
                    "remote_key": manifest.remote_key,
                    "etag": manifest.etag,
                    "sha256": manifest.sha256,
                    "dest_dir": str(dest),
                },
            )

            extract_tar_zst(tmp_archive, tmp_extract)
            if dest.exists():
                shutil.rmtree(dest)
            os.replace(str(tmp_extract), str(dest))
            _fsync_directory(dest.parent)

            self.remote_marker_path(dest).unlink(missing_ok=True)
            journal_path.unlink(missing_ok=True)
            return dest
        except Exception:
            if tmp_extract.exists():
                shutil.rmtree(tmp_extract, ignore_errors=True)
            raise
        finally:
            tmp_archive.unlink(missing_ok=True)


__all__ = [
    "ALLOWED_SSE_MODES",
    "ArchiveIntegrityError",
    "ArchiveManifest",
    "READBACK_CHUNK_SIZE",
    "S3ArchiveBackend",
    "S3ClientProtocol",
    "create_tar_zst",
    "extract_tar_zst",
]

"""AES-256-GCM secret sealing with AAD binding and fail-closed decryption."""

from __future__ import annotations

import base64
import binascii
import os
import stat
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_SIZE_BYTES = 32
NONCE_SIZE_BYTES = 12
TAG_SIZE_BYTES = 16
TOKEN_PREFIX = "enc:v1:"  # noqa: S105


class SecretDecryptionError(RuntimeError):
    """Raised when a sealed secret cannot be authenticated or decrypted."""


def _open_nofollow_flags(base_flags: int) -> int:
    return base_flags | getattr(os, "O_NOFOLLOW", 0)


def _fsync_directory(directory: Path) -> None:
    try:
        dir_fd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _read_existing_key(key_path: Path) -> bytes:
    flags = _open_nofollow_flags(os.O_RDONLY)
    fd = os.open(str(key_path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecretDecryptionError(f"Key path is not a regular file: {key_path}")
        key = os.read(fd, KEY_SIZE_BYTES + 1)
    finally:
        os.close(fd)

    if len(key) != KEY_SIZE_BYTES:
        raise SecretDecryptionError(
            f"Invalid key length in {key_path}: expected {KEY_SIZE_BYTES} bytes, got {len(key)}"
        )
    return key


def write_key_exclusive(key_path: Path, key: bytes) -> None:
    """Atomically create a new ``0o600`` key file without overwriting any existing file."""
    if len(key) != KEY_SIZE_BYTES:
        raise ValueError(f"Key must be exactly {KEY_SIZE_BYTES} bytes, got {len(key)}")

    key_path.parent.mkdir(parents=True, exist_ok=True)
    flags = _open_nofollow_flags(os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    fd = os.open(str(key_path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(key)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            key_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    else:
        os.close(fd)

    _fsync_directory(key_path.parent)


def load_or_create_key(key_path: Path) -> bytes:
    """Load an existing 32-byte key or create a new ``0o600`` key file exclusively.

    Uses ``O_CREAT | O_EXCL | O_NOFOLLOW`` so an existing key file is never overwritten
    and symlinks are refused.
    """
    path = Path(key_path)
    new_key = os.urandom(KEY_SIZE_BYTES)
    try:
        write_key_exclusive(path, new_key)
        return new_key
    except FileExistsError:
        return _read_existing_key(path)


class SecretBox:
    """AES-256-GCM authenticated encryption box for database column secrets."""

    def __init__(self, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_SIZE_BYTES:
            raise ValueError(f"SecretBox key must be exactly {KEY_SIZE_BYTES} bytes")
        self._key = bytes(key)
        self._aesgcm = AESGCM(self._key)

    @staticmethod
    def load_or_create_key(key_path: Path) -> bytes:
        """Load an existing 32-byte key or create a new ``0o600`` key file exclusively."""
        return load_or_create_key(key_path)

    @classmethod
    def from_key_file(cls, key_path: Path) -> SecretBox:
        """Construct a :class:`SecretBox` by loading or creating the key at ``key_path``."""
        return cls(load_or_create_key(key_path))

    @staticmethod
    def is_sealed(value: object) -> bool:
        """Return True if ``value`` carries the ``enc:v1:`` sealed-secret prefix."""
        return isinstance(value, str) and value.startswith(TOKEN_PREFIX)

    def seal(self, plaintext: str, *, aad: str) -> str:
        """Encrypt ``plaintext`` bound to ``aad`` and return an ``enc:v1:`` token."""
        if not isinstance(plaintext, str):
            raise TypeError("plaintext must be a str")
        if not isinstance(aad, str) or not aad:
            raise ValueError("aad must be a non-empty str")

        nonce = os.urandom(NONCE_SIZE_BYTES)
        ciphertext_and_tag = self._aesgcm.encrypt(
            nonce,
            plaintext.encode("utf-8"),
            aad.encode("utf-8"),
        )
        encoded = base64.b64encode(nonce + ciphertext_and_tag).decode("ascii")
        return f"{TOKEN_PREFIX}{encoded}"

    def open(self, token: str, *, aad: str) -> str:
        """Decrypt and authenticate an ``enc:v1:`` token bound to ``aad``.

        Fails closed with :class:`SecretDecryptionError` on invalid prefix, malformed
        base64, truncated payload, tampered ciphertext/tag, wrong AAD, or wrong key.
        """
        if not isinstance(token, str) or not token.startswith(TOKEN_PREFIX):
            raise SecretDecryptionError("Invalid sealed secret prefix")
        if not isinstance(aad, str) or not aad:
            raise SecretDecryptionError("AAD must be a non-empty string")

        encoded = token[len(TOKEN_PREFIX) :]
        if not encoded:
            raise SecretDecryptionError("Empty sealed secret payload")

        try:
            raw = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise SecretDecryptionError("Malformed base64 in sealed secret") from exc

        if len(raw) < NONCE_SIZE_BYTES + TAG_SIZE_BYTES:
            raise SecretDecryptionError("Truncated sealed secret payload")

        nonce = raw[:NONCE_SIZE_BYTES]
        ciphertext_and_tag = raw[NONCE_SIZE_BYTES:]
        try:
            plaintext_bytes = self._aesgcm.decrypt(
                nonce,
                ciphertext_and_tag,
                aad.encode("utf-8"),
            )
        except InvalidTag as exc:
            raise SecretDecryptionError(
                "Secret authentication failed (wrong key, wrong AAD, or tampered data)"
            ) from exc

        try:
            return plaintext_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SecretDecryptionError("Decrypted secret is not valid UTF-8") from exc


__all__ = [
    "KEY_SIZE_BYTES",
    "NONCE_SIZE_BYTES",
    "SecretBox",
    "SecretDecryptionError",
    "TOKEN_PREFIX",
    "load_or_create_key",
    "write_key_exclusive",
]

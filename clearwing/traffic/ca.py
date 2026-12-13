"""Local certificate authority for on-the-fly TLS leaf minting."""

from __future__ import annotations

import datetime as dt
import ipaddress
import os
import ssl
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class CAError(RuntimeError):
    """Raised when the local CA state is invalid or unsafe."""


@dataclass(frozen=True)
class LeafCertificate:
    """In-memory minted leaf certificate and private key in PEM format."""

    host: str
    cert_pem: bytes
    key_pem: bytes
    not_after: dt.datetime


def _write_file_exclusive_nofollow(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Atomically create a new file without following symlinks."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags, mode)
    try:
        os.fchmod(fd, mode)
        written = 0
        view = memoryview(data)
        while written < len(data):
            written += os.write(fd, view[written:])
    finally:
        os.close(fd)


def _read_file_nofollow(path: Path) -> bytes:
    """Read an existing file while refusing symlinks."""
    if path.is_symlink():
        raise CAError(f"Refusing to read symlinked CA file: {path}")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise CAError(f"Failed to open CA file {path}: {exc}") from exc
    try:
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _generate_root_ca(common_name: str) -> tuple[RSAPrivateKey, x509.Certificate]:
    """Generate a new 2048-bit RSA root CA keypair and self-signed certificate."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.timezone.utc)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Clearwing"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    ski = x509.SubjectKeyIdentifier.from_public_key(private_key.public_key())
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski),
            critical=False,
        )
        .sign(private_key=private_key, algorithm=hashes.SHA256())
    )
    return private_key, cert


def _load_combined_ca(raw: bytes, ca_path: Path) -> tuple[RSAPrivateKey, x509.Certificate]:
    """Load and validate a combined private-key + certificate PEM."""
    try:
        private_key = serialization.load_pem_private_key(raw, password=None)
    except ValueError as exc:
        raise CAError(f"CA file {ca_path} is missing a valid private key") from exc
    if not isinstance(private_key, RSAPrivateKey):
        raise CAError(f"CA file {ca_path} must contain an RSA private key")

    try:
        cert = x509.load_pem_x509_certificate(raw)
    except ValueError as exc:
        raise CAError(f"CA file {ca_path} is missing a valid X.509 certificate") from exc

    cert_pub = cert.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_pub = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if cert_pub != key_pub:
        raise CAError(f"CA file {ca_path} contains a mismatched certificate and private key")

    return private_key, cert


class LocalCA:
    """Manages a local self-signed root CA and in-memory per-host leaf certs."""

    def __init__(
        self,
        ca_dir: Path,
        *,
        ca_filename: str = "mitmproxy-ca.pem",
        cert_filename: str = "mitmproxy-ca-cert.pem",
        common_name: str = "Clearwing Local CA",
    ) -> None:
        self._ca_dir = Path(ca_dir)
        self._ca_path = self._ca_dir / ca_filename
        self._cert_path = self._ca_dir / cert_filename
        self._common_name = common_name
        self._lock = threading.Lock()
        self._leaf_cache: dict[str, LeafCertificate] = {}
        self._key, self._cert = self._ensure_ca()

    @property
    def ca_path(self) -> Path:
        """Path to the combined CA private key and certificate PEM."""
        return self._ca_path

    @property
    def cert_path(self) -> Path:
        """Path to the public CA certificate PEM."""
        return self._cert_path

    @property
    def cert_pem(self) -> bytes:
        """PEM-encoded public root CA certificate."""
        return self._cert.public_bytes(serialization.Encoding.PEM)

    def _ensure_ca(self) -> tuple[RSAPrivateKey, x509.Certificate]:
        if self._ca_dir.is_symlink():
            raise CAError(f"Refusing symlinked CA directory: {self._ca_dir}")
        self._ca_dir.mkdir(parents=True, exist_ok=True)

        if self._ca_path.is_symlink():
            raise CAError(f"Refusing symlinked CA file: {self._ca_path}")
        if self._cert_path.is_symlink():
            raise CAError(f"Refusing symlinked CA cert file: {self._cert_path}")

        ca_exists = self._ca_path.exists()
        cert_exists = self._cert_path.exists()

        if cert_exists and not ca_exists:
            raise CAError(
                f"Mismatched CA state: public cert {self._cert_path} exists without "
                f"private key bundle {self._ca_path}"
            )

        if ca_exists:
            raw = _read_file_nofollow(self._ca_path)
            key, cert = _load_combined_ca(raw, self._ca_path)
            if cert_exists:
                existing_cert_raw = _read_file_nofollow(self._cert_path)
                try:
                    existing_cert = x509.load_pem_x509_certificate(existing_cert_raw)
                except ValueError as exc:
                    raise CAError(f"Invalid public CA cert {self._cert_path}") from exc
                if existing_cert.fingerprint(hashes.SHA256()) != cert.fingerprint(hashes.SHA256()):
                    raise CAError(
                        f"Mismatched CA cert {self._cert_path} does not match {self._ca_path}"
                    )
            return key, cert

        key, cert = _generate_root_ca(self._common_name)
        key_pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        _write_file_exclusive_nofollow(self._ca_path, key_pem + cert_pem, mode=0o600)
        _write_file_exclusive_nofollow(self._cert_path, cert_pem, mode=0o644)
        return key, cert

    def mint_leaf(self, host: str) -> LeafCertificate:
        """Mint or retrieve a cached TLS leaf certificate for *host*."""
        normalized = host.strip().lower().strip("[]")
        if not normalized:
            raise ValueError("Host must not be empty")

        now = dt.datetime.now(dt.timezone.utc)
        with self._lock:
            cached = self._leaf_cache.get(normalized)
            if cached is not None and cached.not_after > now + dt.timedelta(hours=1):
                return cached

            leaf = self._build_leaf(normalized, now)
            self._leaf_cache[normalized] = leaf
            return leaf

    def _build_leaf(self, host: str, now: dt.datetime) -> LeafCertificate:
        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])])

        san_entries: list[x509.GeneralName] = []
        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError:
            san_entries.append(x509.DNSName(host))
        else:
            san_entries.append(x509.IPAddress(ip_obj))

        not_after = now + dt.timedelta(days=365)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self._cert.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .sign(private_key=self._key, algorithm=hashes.SHA256())
        )
        key_pem = leaf_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        return LeafCertificate(host=host, cert_pem=cert_pem, key_pem=key_pem, not_after=not_after)

    def create_server_ssl_context(self, host: str) -> ssl.SSLContext:
        """Build a server-side SSLContext for *host* using a minted leaf cert."""
        leaf = self.mint_leaf(host)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with tempfile.TemporaryDirectory(prefix="cw-leaf-") as tmp_dir:
            cert_file = Path(tmp_dir) / "leaf.pem"
            _write_file_exclusive_nofollow(cert_file, leaf.cert_pem + leaf.key_pem, mode=0o600)
            ctx.load_cert_chain(certfile=str(cert_file))
        return ctx

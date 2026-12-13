"""Loopback-only RFC 1928 SOCKS5 recording proxy (TCP CONNECT + UDP ASSOCIATE)."""

from __future__ import annotations

import asyncio
import socket
import struct
import time
from collections.abc import Callable

from clearwing.traffic.store import PREVIEW_BYTES, TrafficStore

SOCKS_VERSION = 0x05
AUTH_NO_AUTH = 0x00
AUTH_NO_ACCEPTABLE = 0xFF
CMD_CONNECT = 0x01
CMD_UDP_ASSOCIATE = 0x03
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

REP_SUCCEEDED = 0x00
REP_GENERAL_FAILURE = 0x01
REP_NOT_ALLOWED = 0x02
REP_CMD_NOT_SUPPORTED = 0x07
REP_ATYP_NOT_SUPPORTED = 0x08

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})


def parse_socks5_udp_packet(data: bytes) -> tuple[int, str, int, bytes] | None:
    """Parse an RFC 1928 UDP request header into (frag, host, port, payload)."""
    if len(data) < 4:
        return None
    frag = data[2]
    atyp = data[3]
    offset = 4

    if atyp == ATYP_IPV4:
        if len(data) < offset + 6:
            return None
        host = socket.inet_ntoa(data[offset : offset + 4])
        offset += 4
    elif atyp == ATYP_DOMAIN:
        if len(data) < offset + 1:
            return None
        dlen = data[offset]
        offset += 1
        if len(data) < offset + dlen + 2:
            return None
        host = data[offset : offset + dlen].decode("ascii", errors="replace")
        offset += dlen
    elif atyp == ATYP_IPV6:
        if len(data) < offset + 18:
            return None
        host = socket.inet_ntop(socket.AF_INET6, data[offset : offset + 16])
        offset += 16
    else:
        return None

    port = struct.unpack("!H", data[offset : offset + 2])[0]
    payload = data[offset + 2 :]
    return frag, host, int(port), payload


def build_socks5_udp_packet(host: str, port: int, payload: bytes) -> bytes:
    """Build an RFC 1928 UDP datagram wrapper with FRAG=0."""
    try:
        packed_ip = socket.inet_aton(host)
        addr_part = bytes([ATYP_IPV4]) + packed_ip
    except OSError:
        try:
            packed_ip6 = socket.inet_pton(socket.AF_INET6, host)
            addr_part = bytes([ATYP_IPV6]) + packed_ip6
        except OSError:
            raw_host = host.encode("ascii")
            addr_part = bytes([ATYP_DOMAIN, len(raw_host)]) + raw_host
    return b"\x00\x00\x00" + addr_part + struct.pack("!H", port) + payload


def _build_reply(rep: int, bind_host: str = "127.0.0.1", bind_port: int = 0) -> bytes:
    try:
        packed = socket.inet_aton(bind_host)
        addr = bytes([ATYP_IPV4]) + packed
    except OSError:
        packed = socket.inet_pton(socket.AF_INET6, "::1")
        addr = bytes([ATYP_IPV6]) + packed
    return bytes([SOCKS_VERSION, rep, 0x00]) + addr + struct.pack("!H", bind_port)


class _UdpRelayProtocol(asyncio.DatagramProtocol):
    """Per-session UDP relay protocol dropping FRAG != 0 and enforcing target_gate."""

    def __init__(
        self,
        *,
        store: TrafficStore,
        client_label: str,
        target_gate: Callable[[str, int], bool] | None,
    ) -> None:
        self._store = store
        self._client_label = client_label
        self._target_gate = target_gate
        self._transport: asyncio.DatagramTransport | None = None
        self._client_addr: tuple[str, int] | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self._transport is None:
            return
        if self._client_addr is None or addr == self._client_addr:
            self._client_addr = addr
            self._handle_client_datagram(data)
            return
        # Response from remote target back to client
        host, port = addr[0], int(addr[1])
        self._store.record_raw_udp(
            client_addr=self._client_label,
            target_host=host,
            target_port=port,
            direction="recv",
            payload=data,
        )
        wrapped = build_socks5_udp_packet(host, port, data)
        self._transport.sendto(wrapped, self._client_addr)

    def _handle_client_datagram(self, data: bytes) -> None:
        if self._transport is None:
            return
        parsed = parse_socks5_udp_packet(data)
        if parsed is None:
            return
        frag, host, port, payload = parsed
        if frag != 0:
            # RFC 1928: drop fragmented UDP datagrams.
            return
        if self._target_gate is not None and not self._target_gate(host, port):
            return
        self._store.record_raw_udp(
            client_addr=self._client_label,
            target_host=host,
            target_port=port,
            direction="send",
            payload=payload,
        )
        self._transport.sendto(payload, (host, port))


class Socks5RecordingProxy:
    """Loopback-only SOCKS5 proxy recording TCP streams and UDP datagrams."""

    def __init__(
        self,
        store: TrafficStore,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        target_gate: Callable[[str, int], bool] | None = None,
    ) -> None:
        if host.strip().lower() not in _LOOPBACK_HOSTS:
            raise ValueError(
                f"Socks5RecordingProxy must bind to loopback only, got {host!r}"
            )
        self._store = store
        self._host = host
        self._port = port
        self._target_gate = target_gate
        self._server: asyncio.AbstractServer | None = None
        self._bound_port: int = 0
        self._udp_transports: list[asyncio.BaseTransport] = []

    @property
    def address(self) -> tuple[str, int]:
        return self._host, self._bound_port

    async def start(self) -> tuple[str, int]:
        """Start listening on loopback and return (host, port)."""
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self._host,
            port=self._port,
        )
        sock = self._server.sockets[0] if self._server.sockets else None
        if sock is not None:
            self._bound_port = int(sock.getsockname()[1])
        return self._host, self._bound_port

    async def stop(self) -> None:
        """Stop the SOCKS5 server and close active UDP relays."""
        for transport in self._udp_transports:
            transport.close()
        self._udp_transports.clear()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peer = writer.get_extra_info("peername")
        client_label = f"{peer[0]}:{peer[1]}" if peer else "unknown"
        try:
            if not await self._negotiate_auth(reader, writer):
                return
            req = await self._read_request(reader, writer)
            if req is None:
                return
            cmd, host, port = req
            if cmd == CMD_CONNECT:
                await self._handle_connect(reader, writer, client_label, host, port)
            elif cmd == CMD_UDP_ASSOCIATE:
                await self._handle_udp_associate(reader, writer, client_label)
            else:
                writer.write(_build_reply(REP_CMD_NOT_SUPPORTED))
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def _negotiate_auth(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        header = await reader.readexactly(2)
        ver, nmethods = header[0], header[1]
        if ver != SOCKS_VERSION:
            return False
        methods = await reader.readexactly(nmethods)
        if AUTH_NO_AUTH not in methods:
            writer.write(bytes([SOCKS_VERSION, AUTH_NO_ACCEPTABLE]))
            await writer.drain()
            return False
        writer.write(bytes([SOCKS_VERSION, AUTH_NO_AUTH]))
        await writer.drain()
        return True

    async def _read_request(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> tuple[int, str, int] | None:
        head = await reader.readexactly(4)
        ver, cmd, _rsv, atyp = head[0], head[1], head[2], head[3]
        if ver != SOCKS_VERSION:
            return None
        if atyp == ATYP_IPV4:
            host = socket.inet_ntoa(await reader.readexactly(4))
        elif atyp == ATYP_DOMAIN:
            dlen = (await reader.readexactly(1))[0]
            host = (await reader.readexactly(dlen)).decode("ascii", errors="replace")
        elif atyp == ATYP_IPV6:
            host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
        else:
            writer.write(_build_reply(REP_ATYP_NOT_SUPPORTED))
            await writer.drain()
            return None
        port = struct.unpack("!H", await reader.readexactly(2))[0]
        return cmd, host, int(port)

    async def _handle_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        client_label: str,
        host: str,
        port: int,
    ) -> None:
        if self._target_gate is not None and not self._target_gate(host, port):
            writer.write(_build_reply(REP_NOT_ALLOWED))
            await writer.drain()
            return

        started_at = time.time()
        try:
            up_reader, up_writer = await asyncio.open_connection(host, port)
        except OSError:
            writer.write(_build_reply(REP_GENERAL_FAILURE))
            await writer.drain()
            return

        writer.write(_build_reply(REP_SUCCEEDED, "127.0.0.1", 0))
        await writer.drain()

        sent_buf = bytearray()
        recv_buf = bytearray()
        sent_total = 0
        recv_total = 0

        async def _pipe_c2u() -> None:
            nonlocal sent_total
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                sent_total += len(chunk)
                if len(sent_buf) < PREVIEW_BYTES:
                    sent_buf.extend(chunk[: PREVIEW_BYTES - len(sent_buf)])
                up_writer.write(chunk)
                await up_writer.drain()
            try:
                up_writer.write_eof()
            except OSError:
                pass

        async def _pipe_u2c() -> None:
            nonlocal recv_total
            while True:
                chunk = await up_reader.read(65536)
                if not chunk:
                    break
                recv_total += len(chunk)
                if len(recv_buf) < PREVIEW_BYTES:
                    recv_buf.extend(chunk[: PREVIEW_BYTES - len(recv_buf)])
                writer.write(chunk)
                await writer.drain()
            try:
                writer.write_eof()
            except OSError:
                pass

        try:
            await asyncio.gather(_pipe_c2u(), _pipe_u2c(), return_exceptions=True)
        finally:
            up_writer.close()
            try:
                await up_writer.wait_closed()
            except OSError:
                pass
            self._store.record_raw_tcp(
                client_addr=client_label,
                target_host=host,
                target_port=port,
                bytes_sent=sent_total,
                bytes_recv=recv_total,
                started_at=started_at,
                ended_at=time.time(),
                protocol="socks5-tcp",
                preview_sent=bytes(sent_buf),
                preview_recv=bytes(recv_buf),
            )

    async def _handle_udp_associate(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        client_label: str,
    ) -> None:
        loop = asyncio.get_running_loop()
        transport, _protocol = await loop.create_datagram_endpoint(
            lambda: _UdpRelayProtocol(
                store=self._store,
                client_label=client_label,
                target_gate=self._target_gate,
            ),
            local_addr=("127.0.0.1", 0),
        )
        self._udp_transports.append(transport)
        udp_port = int(transport.get_extra_info("sockname")[1])
        writer.write(_build_reply(REP_SUCCEEDED, "127.0.0.1", udp_port))
        await writer.drain()
        try:
            # RFC 1928: UDP association lives until the TCP control connection closes.
            while await reader.read(1024):
                pass
        finally:
            transport.close()
            if transport in self._udp_transports:
                self._udp_transports.remove(transport)

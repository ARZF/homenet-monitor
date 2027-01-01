"""Async UDP receiver for IPFIX datagrams.

Transport only: the receiver receives UDP datagrams and hands the raw bytes plus the
source address to a synchronous handler (the IPFIX adapter's ``feed``). It performs no
parsing, so the parser, adapter and receiver logic can be tested without opening a socket
by calling the handler/``feed`` directly.

A malformed or oversized datagram never terminates the receiver: the handler runs inside
a guard, handler exceptions and socket errors are counted, and no blocking calls are made
in the event loop.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

DatagramHandler = Callable[[bytes, str, int], Any]


class IpfixReceiverError(RuntimeError):
    """Raised when the UDP receiver cannot be started."""


class IpfixUdpReceiver:
    """UDP endpoint bound to an explicitly configured ``host`` and ``port``.

    The bind address has no default: callers must choose it (never implicitly all
    interfaces). Start with ``await start()`` and release with ``await stop()``.
    """

    def __init__(
        self,
        *,
        host: str,
        port: int,
        handler: DatagramHandler,
        max_datagram_bytes: int = 65535,
    ) -> None:
        if not host or not 0 <= port <= 65535:
            raise ValueError("a non-empty host and a valid port are required")
        if max_datagram_bytes < 1:
            raise ValueError("max_datagram_bytes must be positive")
        self._host = host
        self._port = port
        self._handler = handler
        self._max_datagram_bytes = max_datagram_bytes
        self._transport: asyncio.DatagramTransport | None = None
        self._closed: asyncio.Event | None = None
        self.datagrams_received = 0
        self.datagrams_dropped_oversized = 0
        self.handler_errors = 0
        self.transport_errors = 0

    @property
    def running(self) -> bool:
        return self._transport is not None

    @property
    def local_address(self) -> tuple[str, int] | None:
        """The bound (host, port), useful when the receiver was started with port 0."""
        if self._transport is None:
            return None
        sockname = self._transport.get_extra_info("sockname")
        if not sockname:
            return None
        return (str(sockname[0]), int(sockname[1]))

    async def start(self) -> None:
        if self._transport is not None:
            return
        loop = asyncio.get_running_loop()
        closed = asyncio.Event()
        try:
            transport, _protocol = await loop.create_datagram_endpoint(
                lambda: _ReceiverProtocol(self), local_addr=(self._host, self._port)
            )
        except OSError as exc:
            raise IpfixReceiverError(
                f"cannot bind UDP receiver to {self._host}:{self._port}: {exc}"
            ) from exc
        self._closed = closed
        self._transport = transport

    async def stop(self) -> None:
        transport, closed = self._transport, self._closed
        if transport is None:
            return
        self._transport = None
        transport.close()
        if closed is not None:
            try:
                await asyncio.wait_for(closed.wait(), timeout=2.0)
            except TimeoutError:
                pass
        self._closed = None

    # -- datagram intake (protocol callback and offline test entry point) --

    def feed(self, data: bytes, *, host: str, port: int) -> None:
        """Handle one received datagram without needing a socket (the protocol calls this)."""
        self.datagrams_received += 1
        if len(data) > self._max_datagram_bytes:
            self.datagrams_dropped_oversized += 1
            return
        try:
            self._handler(data, host, port)
        except Exception:  # a handler bug or a bad datagram must never kill the receiver
            self.handler_errors += 1

    def _on_connection_lost(self) -> None:
        if self._closed is not None:
            self._closed.set()


class _ReceiverProtocol(asyncio.DatagramProtocol):
    def __init__(self, receiver: IpfixUdpReceiver) -> None:
        self._receiver = receiver

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self._receiver.feed(data, host=str(addr[0]), port=int(addr[1]))

    def error_received(self, exc: Exception) -> None:
        # Socket-level errors (e.g. ICMP port unreachable as ConnectionResetError on Windows)
        # are counted and otherwise ignored; the receiver keeps listening.
        self._receiver.transport_errors += 1

    def connection_lost(self, exc: Exception | None) -> None:
        self._receiver._on_connection_lost()

#!/usr/bin/env python3
"""Forward DNS and inject TCP reset or orderly-close DNS frame faults.

The UDP path is transparent. A fault plan can cut request or response frames
at selected byte offsets across successive TCP connections, then terminate
the connection with RST or FIN. Later connections are relayed unchanged so
the caller's recovery can be observed against a real resolver.
"""

from __future__ import annotations

import argparse
import asyncio
import fnmatch
import socket
import struct
import sys
import time


def parse_fault_plan(value: str, default_action: str) -> list[tuple[str, int, str]]:
    if default_action not in ("rst", "eof"):
        raise ValueError("default action must be rst or eof")
    parsed: list[tuple[str, int, str]] = []
    for item in value.split(","):
        parts = item.split(":")
        if len(parts) not in (2, 3):
            raise ValueError("each fault must be direction:offset[:rst|eof]")
        direction, offset = parts[:2]
        if direction not in ("request", "response"):
            raise ValueError("direction must be request or response")
        try:
            parsed_offset = int(offset)
        except ValueError as exc:
            raise ValueError("offset must be an integer") from exc
        if not 0 <= parsed_offset < 65537:
            raise ValueError("offset must be in [0, 65536]")
        action = parts[2] if len(parts) == 3 else default_action
        if action not in ("rst", "eof"):
            raise ValueError("action must be rst or eof")
        parsed.append((direction, parsed_offset, action))
    return parsed


def parse_fault_qname_patterns(value: str, expected_count: int) -> list[str]:
    patterns = [item.strip().lower() for item in value.split(",")]
    if any(not pattern for pattern in patterns):
        raise ValueError("each fault QNAME pattern must be non-empty")
    if len(patterns) != expected_count:
        raise ValueError(
            f"expected {expected_count} fault QNAME patterns, got {len(patterns)}"
        )
    return patterns


class UdpRelay(asyncio.DatagramProtocol):
    def __init__(self, upstream: tuple[str, int], timeout_seconds: float) -> None:
        self.upstream = upstream
        self.timeout_seconds = timeout_seconds
        self.transport: asyncio.DatagramTransport | None = None
        self.tasks: set[asyncio.Task[None]] = set()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, address: tuple[str, int]) -> None:
        task = asyncio.create_task(self._forward(data, address))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def _forward(self, data: bytes, address: tuple[str, int]) -> None:
        loop = asyncio.get_running_loop()
        qname = query_qname(data, tcp_framed=False) or "<unparsed>"
        request_id, _ = dns_metadata(data, tcp_framed=False)
        upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        upstream.setblocking(False)
        started = time.monotonic()
        try:
            print(
                f"UDP_QUERY qname={qname} id={request_id} client={address} "
                f"upstream={self.upstream}",
                flush=True,
            )
            await loop.sock_sendto(upstream, data, self.upstream)
            response, response_address = await asyncio.wait_for(
                loop.sock_recvfrom(upstream, 65535), self.timeout_seconds
            )
            response_id, response_rcode = dns_metadata(response, tcp_framed=False)
            print(
                f"UDP_RESPONSE qname={qname} id={response_id} request_id={request_id} "
                f"source={response_address} client={address} "
                f"response_bytes={len(response)} "
                f"elapsed_seconds={time.monotonic() - started:.3f} "
                f"rcode={response_rcode if response_rcode is not None else 'short'} "
                f"tc={int(len(response) >= 4 and bool(response[2] & 0x02))}",
                flush=True,
            )
            if self.transport is not None:
                self.transport.sendto(response, address)
        except TimeoutError:
            elapsed = time.monotonic() - started
            print(
                f"UDP_TIMEOUT qname={qname} client={address} "
                f"id={request_id} upstream={self.upstream} elapsed_seconds={elapsed:.3f} "
                f"timeout_seconds={self.timeout_seconds:g}",
                flush=True,
            )
            raise
        finally:
            upstream.close()


class SimultaneousFaultBarrier:
    """Release faults only after every stream of a fixed batch is ready."""

    def __init__(self, faults: list[tuple[str, int, str]]) -> None:
        if len(faults) < 2:
            raise ValueError("simultaneous fault batches require at least two faults")
        self.faults = faults
        self.reserved = 0
        self.arrived = 0
        self.released = asyncio.Event()

    def reserve(self) -> tuple[str, int, str] | None:
        if self.reserved == len(self.faults):
            return None
        index = self.reserved
        self.reserved += 1
        return self.faults[index]

    async def await_ready(self, fault: tuple[str, int, str]) -> None:
        self.arrived += 1
        if self.arrived == len(self.faults):
            self.released.set()
        await asyncio.wait_for(self.released.wait(), timeout=15)

    async def rendezvous(self) -> tuple[str, int, str] | None:
        fault = self.reserve()
        if fault is not None:
            await self.await_ready(fault)
        return fault


async def read_frame(reader: asyncio.StreamReader) -> bytes:
    prefix = await reader.readexactly(2)
    size = struct.unpack("!H", prefix)[0]
    if size < 12:
        raise ValueError(f"invalid DNS-over-TCP frame length {size}")
    return prefix + await reader.readexactly(size)


async def relay_upstream(frame: bytes, address: tuple[str, int]) -> bytes:
    reader, writer = await asyncio.open_connection(*address)
    try:
        writer.write(frame)
        await writer.drain()
        return await read_frame(reader)
    finally:
        writer.close()
        await writer.wait_closed()


def query_qname(frame: bytes, *, tcp_framed: bool = True) -> str | None:
    """Decode a conventional, uncompressed DNS question for fault selection."""
    message = frame[2:] if tcp_framed else frame
    if len(message) < 13:
        return None
    labels: list[str] = []
    offset = 12
    while offset < len(message):
        length = message[offset]
        offset += 1
        if length == 0:
            if offset + 4 > len(message):
                return None
            return ".".join(labels).lower() + "."
        if length & 0xC0 or length > 63 or offset + length > len(message):
            return None
        try:
            labels.append(message[offset : offset + length].decode("ascii"))
        except UnicodeDecodeError:
            return None
        offset += length
        if sum(len(label) + 1 for label in labels) > 254:
            return None
    return None


def dns_metadata(frame: bytes, *, tcp_framed: bool = True) -> tuple[int | None, int | None]:
    """Return DNS message ID and response code when the header is complete."""
    message = frame[2:] if tcp_framed else frame
    if len(message) < 12:
        return None, None
    return struct.unpack("!H", message[:2])[0], message[3] & 0x0F


class FaultProxy:
    def __init__(
        self,
        upstream: tuple[str, int],
        fault_plan: list[tuple[str, int, str]],
        simultaneous_faults: list[tuple[str, int, str]] | None = None,
        fault_delay_ms: int = 0,
        fault_qname_pattern: str | None = None,
        fault_qname_patterns: list[str] | None = None,
        trace_frames: bool = False,
    ) -> None:
        self.upstream = upstream
        self.fault_plan = fault_plan
        self.expected_faults = len(simultaneous_faults or fault_plan)
        self.fault_index = 0
        self.reserved_fault_indexes: set[int] = set()
        self.faults_injected = 0
        self.fault_plan_complete = asyncio.Event()
        if self.expected_faults == 0:
            self.fault_plan_complete.set()
        self.recovered = False
        self.connections = 0
        self.fault_delay_ms = fault_delay_ms
        self.fault_qname_pattern = fault_qname_pattern.lower() if fault_qname_pattern else None
        self.fault_qname_patterns = fault_qname_patterns
        self.simultaneous_faults = (
            SimultaneousFaultBarrier(simultaneous_faults)
            if simultaneous_faults is not None
            else None
        )
        self.trace_frames = trace_frames

    def reserve_fault(self, qname: str | None = None) -> tuple[str, int, str] | None:
        """Assign a matching fault before a concurrent handler can yield."""
        if self.fault_qname_patterns is not None:
            if qname is None:
                return None
            for index, pattern in enumerate(self.fault_qname_patterns):
                if index in self.reserved_fault_indexes:
                    continue
                if not fnmatch.fnmatchcase(qname.lower(), pattern):
                    continue
                self.reserved_fault_indexes.add(index)
                self.fault_index = len(self.reserved_fault_indexes)
                return self.fault_plan[index]
            return None
        if self.fault_index >= len(self.fault_plan):
            return None
        fault = self.fault_plan[self.fault_index]
        self.fault_index += 1
        return fault

    def mark_fault_injected(self) -> None:
        self.faults_injected += 1
        if self.faults_injected == self.expected_faults:
            self.fault_plan_complete.set()

    async def wait_before_fault_close(self) -> None:
        if self.fault_delay_ms:
            await asyncio.sleep(self.fault_delay_ms / 1000)

    @staticmethod
    def reset(writer: asyncio.StreamWriter) -> None:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_LINGER,
                struct.pack("ii", 1, 0),
            )
        writer.transport.abort()

    @staticmethod
    async def close_orderly(writer: asyncio.StreamWriter) -> None:
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionResetError, BrokenPipeError):
            pass

    async def terminate(self, writer: asyncio.StreamWriter, fault_action: str) -> None:
        if fault_action == "rst":
            self.reset(writer)
            try:
                await writer.wait_closed()
            except (ConnectionResetError, BrokenPipeError):
                pass
        else:
            await self.close_orderly(writer)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        connection = self.connections
        try:
            while True:
                frame = await read_frame(reader)
                qname = query_qname(frame)
                request_id, _ = dns_metadata(frame)
                if self.trace_frames:
                    print(
                        f"TCP_QUERY qname={qname or '<unparsed>'} id={request_id} "
                        f"connection={connection} request_frame_bytes={len(frame)}",
                        flush=True,
                    )
                if self.fault_qname_pattern and (
                    qname is None
                    or not fnmatch.fnmatchcase(qname, self.fault_qname_pattern)
                ):
                    response = await relay_upstream(frame, self.upstream)
                    writer.write(response)
                    await writer.drain()
                    continue
                simultaneous_fault = (
                    self.simultaneous_faults.reserve()
                    if self.simultaneous_faults is not None
                    else None
                )
                if simultaneous_fault is not None and simultaneous_fault[0] == "request":
                    await self.simultaneous_faults.await_ready(simultaneous_fault)
                    _, cut_offset, fault_action = simultaneous_fault
                    if cut_offset >= len(frame):
                        raise ValueError(
                            f"cut offset {cut_offset} is not inside request frame "
                            f"of {len(frame)} bytes"
                        )
                    upstream_reader, upstream_writer = await asyncio.open_connection(
                        *self.upstream
                    )
                    del upstream_reader
                    upstream_writer.write(frame[:cut_offset])
                    await upstream_writer.drain()
                    await self.wait_before_fault_close()
                    await self.terminate(upstream_writer, fault_action)
                    await self.terminate(writer, fault_action)
                    self.mark_fault_injected()
                    print(
                        f"INJECTED direction=request cut={cut_offset} "
                        f"action={fault_action} simultaneous=1 "
                        f"qname={qname} "
                        f"sequence={self.faults_injected} frame_bytes={len(frame)} "
                        f"connection={connection}",
                        flush=True,
                    )
                    return
                # Reserve before relay_upstream() yields so concurrent handlers
                # consume distinct plan entries while earlier faults are held.
                next_fault = self.reserve_fault(qname)
                if (
                    simultaneous_fault is None
                    and next_fault is None
                    and self.fault_qname_patterns is None
                    and self.faults_injected < self.expected_faults
                ):
                    # Do not let an already-open clean connection report recovery
                    # before every scheduled fault has actually been injected.
                    await self.fault_plan_complete.wait()
                if next_fault is not None and next_fault[0] == "request":
                    _, cut_offset, fault_action = next_fault
                    if cut_offset >= len(frame):
                        raise ValueError(
                            f"cut offset {cut_offset} is not inside request frame "
                            f"of {len(frame)} bytes"
                        )
                    upstream_reader, upstream_writer = await asyncio.open_connection(
                        *self.upstream
                    )
                    del upstream_reader
                    upstream_writer.write(frame[:cut_offset])
                    await upstream_writer.drain()
                    await self.wait_before_fault_close()
                    await self.terminate(upstream_writer, fault_action)
                    await self.terminate(writer, fault_action)
                    self.mark_fault_injected()
                    print(
                        f"INJECTED direction=request cut={cut_offset} "
                        f"action={fault_action} "
                        f"sequence={self.faults_injected} "
                        f"qname={qname} "
                        f"frame_bytes={len(frame)} connection={connection}",
                        flush=True,
                    )
                    return
                response = await relay_upstream(frame, self.upstream)
                response_id, response_rcode = dns_metadata(response)
                if self.trace_frames:
                    print(
                        f"TCP_RESPONSE qname={query_qname(response) or '<unparsed>'} "
                        f"id={response_id} rcode={response_rcode} request_id={request_id} "
                        f"connection={connection} response_frame_bytes={len(response)}",
                        flush=True,
                    )
                print(
                    f"UPSTREAM_RESPONSE qname={qname or '<unparsed>'} "
                    f"connection={connection} request_frame_bytes={len(frame)} "
                    f"response_frame_bytes={len(response)}",
                    flush=True,
                )
                if simultaneous_fault is not None and simultaneous_fault[0] == "response":
                    await self.simultaneous_faults.await_ready(simultaneous_fault)
                    _, cut_offset, fault_action = simultaneous_fault
                    if cut_offset >= len(response):
                        raise ValueError(
                            f"cut offset {cut_offset} is not inside response frame "
                            f"of {len(response)} bytes"
                        )
                    writer.write(response[:cut_offset])
                    await writer.drain()
                    await self.wait_before_fault_close()
                    await self.terminate(writer, fault_action)
                    self.mark_fault_injected()
                    print(
                        f"INJECTED direction=response cut={cut_offset} "
                        f"action={fault_action} simultaneous=1 "
                        f"qname={qname} "
                        f"sequence={self.faults_injected} frame_bytes={len(response)} "
                        f"connection={connection}",
                        flush=True,
                    )
                    return
                if next_fault is not None and next_fault[0] == "response":
                    _, cut_offset, fault_action = next_fault
                    if cut_offset >= len(response):
                        raise ValueError(
                            f"cut offset {cut_offset} is not inside response frame "
                            f"of {len(response)} bytes"
                        )
                    writer.write(response[:cut_offset])
                    await writer.drain()
                    await self.wait_before_fault_close()
                    await self.terminate(writer, fault_action)
                    self.mark_fault_injected()
                    print(
                        f"INJECTED direction=response cut={cut_offset} "
                        f"action={fault_action} "
                        f"sequence={self.faults_injected} "
                        f"qname={qname} "
                        f"frame_bytes={len(response)} "
                        f"connection={connection}",
                        flush=True,
                    )
                    return
                writer.write(response)
                await writer.drain()
                if (
                    self.expected_faults > 0
                    and self.faults_injected == self.expected_faults
                    and not self.recovered
                ):
                    self.recovered = True
                    print(
                        f"RECOVERED after_faults={self.faults_injected} "
                        f"connection={connection}",
                        flush=True,
                    )
        except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
            return
        except TimeoutError as exc:
            print(f"FAULT_PROXY_ERROR simultaneous fault barrier timed out: {exc}", file=sys.stderr, flush=True)
            return
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionResetError, BrokenPipeError):
                pass


async def run(args: argparse.Namespace) -> None:
    simultaneous_faults = args.simultaneous_fault_plan or None
    if args.transparent and (args.fault_plan or simultaneous_faults is not None):
        raise ValueError("--transparent cannot be combined with a fault plan")
    if simultaneous_faults is not None and args.fault_plan:
        raise ValueError("--simultaneous-fault-plan cannot be combined with --fault-plan")
    fault_plan = [] if args.transparent or simultaneous_faults is not None else (
        args.fault_plan or [(args.fault_direction, args.cut_offset, args.fault_action)]
    )
    proxy = FaultProxy(
        ("127.0.0.1", args.upstream_port),
        fault_plan,
        simultaneous_faults,
        args.fault_delay_ms,
        args.fault_qname_pattern,
        args.fault_qname_patterns,
        args.trace_frames,
    )
    loop = asyncio.get_running_loop()
    udp_transport, _ = await loop.create_datagram_endpoint(
        lambda: UdpRelay(proxy.upstream, args.udp_timeout_seconds),
        local_addr=("127.0.0.1", args.listen_port),
    )
    tcp_server = await asyncio.start_server(proxy.handle, "127.0.0.1", args.listen_port)
    print(
        f"READY listen=127.0.0.1:{args.listen_port} "
        f"upstream=127.0.0.1:{args.upstream_port} "
        f"fault_action={args.fault_action} "
        f"fault_delay_ms={args.fault_delay_ms} "
        f"udp_timeout_seconds={args.udp_timeout_seconds:g} "
        f"fault_qname_pattern={args.fault_qname_pattern or '*'} "
        f"fault_qname_patterns={','.join(args.fault_qname_patterns or []) or '*'} "
        f"fault_plan={','.join(f'{direction}:{offset}:{action}' for direction, offset, action in fault_plan)} "
        f"simultaneous_fault_plan={','.join(f'{direction}:{offset}:{action}' for direction, offset, action in simultaneous_faults or [])}",
        flush=True,
    )
    try:
        async with tcp_server:
            await tcp_server.serve_forever()
    finally:
        udp_transport.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen-port", type=int, required=True)
    parser.add_argument("--upstream-port", type=int, required=True)
    parser.add_argument(
        "--transparent", action="store_true",
        help="relay both UDP and TCP without injecting faults",
    )
    parser.add_argument(
        "--udp-timeout-seconds",
        type=float,
        default=10.0,
        help="maximum wait for an upstream UDP response before failing the relay",
    )
    parser.add_argument(
        "--trace-frames",
        action="store_true",
        help="log every complete TCP DNS frame's name, ID, and response code",
    )
    parser.add_argument("--cut-offset", type=int)
    parser.add_argument(
        "--fault-direction", choices=("request", "response"), default="response"
    )
    parser.add_argument(
        "--fault-action",
        choices=("rst", "eof"),
        default="rst",
        help="terminate each truncated TCP stream with reset or orderly FIN",
    )
    parser.add_argument(
        "--fault-delay-ms",
        type=int,
        default=0,
        help="hold each truncated TCP stream open for this many milliseconds before RST or FIN",
    )
    parser.add_argument(
        "--fault-plan",
        help="comma-separated direction:offset[:rst|eof] sequence; action defaults to --fault-action",
    )
    parser.add_argument(
        "--simultaneous-fault-plan",
        help="barrier-synchronized comma-separated faults on separate connections",
    )
    parser.add_argument(
        "--fault-qname-pattern",
        help="only consume fault-plan entries for matching uncompressed question names (case-insensitive glob)",
    )
    parser.add_argument(
        "--fault-qname-patterns",
        help="comma-separated case-insensitive QNAME globs aligned with --fault-plan entries; each fault triggers when its name arrives",
    )
    args = parser.parse_args()
    if not 0 <= args.fault_delay_ms <= 5000:
        parser.error("--fault-delay-ms must be in [0, 5000]")
    if not 0 < args.udp_timeout_seconds <= 300:
        parser.error("--udp-timeout-seconds must be in (0, 300]")
    if args.fault_plan:
        if args.cut_offset is not None:
            parser.error("--cut-offset cannot be combined with --fault-plan")
        try:
            args.fault_plan = parse_fault_plan(args.fault_plan, args.fault_action)
        except ValueError as exc:
            parser.error(f"invalid --fault-plan: {exc}")
    if args.simultaneous_fault_plan:
        if args.cut_offset is not None or args.fault_plan or args.fault_qname_patterns:
            parser.error("--simultaneous-fault-plan cannot be combined with --cut-offset, --fault-plan, or --fault-qname-patterns")
        try:
            args.simultaneous_fault_plan = parse_fault_plan(
                args.simultaneous_fault_plan, args.fault_action
            )
            if len(args.simultaneous_fault_plan) < 2:
                raise ValueError("simultaneous fault batches require at least two faults")
        except ValueError as exc:
            parser.error(f"invalid --simultaneous-fault-plan: {exc}")
    elif args.fault_plan:
        if args.fault_qname_pattern and args.fault_qname_patterns:
            parser.error("--fault-qname-pattern cannot be combined with --fault-qname-patterns")
        if args.fault_qname_patterns:
            try:
                args.fault_qname_patterns = parse_fault_qname_patterns(
                    args.fault_qname_patterns, len(args.fault_plan)
                )
            except ValueError as exc:
                parser.error(f"invalid --fault-qname-patterns: {exc}")
    elif args.cut_offset is None and not args.transparent:
        parser.error("--cut-offset is required unless --fault-plan is used")
    elif args.cut_offset is not None and not 0 <= args.cut_offset < 65537:
        parser.error("--cut-offset must be in [0, 65536]")
    elif args.fault_qname_patterns:
        parser.error("--fault-qname-patterns requires --fault-plan")
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        pass
    except Exception as exc:  # make startup/runtime failures visible to the harness
        print(f"FAULT_PROXY_ERROR {exc}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

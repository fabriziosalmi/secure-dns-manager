#!/usr/bin/env python3
"""Pipeline several DNS-over-TCP queries and validate every full response."""

from __future__ import annotations

import argparse
import socket
import struct
import threading
import time


def encode_name(name: str) -> bytes:
    labels = name.rstrip(".").split(".")
    return b"".join(bytes((len(label),)) + label.encode("ascii") for label in labels) + b"\0"


def decode_name(message: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    while True:
        if offset >= len(message):
            raise ValueError("truncated DNS name")
        length = message[offset]
        offset += 1
        if length == 0:
            return ".".join(labels).lower() + ".", offset
        if length & 0xC0 or length > 63 or offset + length > len(message):
            raise ValueError("unsupported or truncated DNS name")
        labels.append(message[offset : offset + length].decode("ascii"))
        offset += length


def read_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise ValueError(f"TCP closed after {len(chunks)} of {size} expected bytes")
        chunks.extend(chunk)
    return bytes(chunks)


def build_query(name: str, ident: int) -> bytes:
    question = encode_name(name) + struct.pack("!HH", 16, 1)
    # Match Knot's upstream questions: CD set, no RD, EDNS 1232 with DO set.
    opt = b"\0" + struct.pack("!HHIH", 41, 1232, 0x00008000, 0)
    message = struct.pack("!6H", ident, 0x0010, 1, 0, 0, 1) + question + opt
    return struct.pack("!H", len(message)) + message


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--expected-answers", type=int, default=245)
    parser.add_argument(
        "--send-delays-ms",
        help="optional comma-separated delay before each query frame; enables staggered full-duplex pipeline replay",
    )
    parser.add_argument(
        "--read-while-sending",
        action="store_true",
        help="start collecting responses before sending the pipelined query frames",
    )
    parser.add_argument("names", nargs="+", help="2 to 16 distinct DNS names")
    args = parser.parse_args()
    if not 2 <= len(args.names) <= 16:
        parser.error("provide between 2 and 16 DNS names")
    names = [name.rstrip(".") + "." for name in args.names]
    canonical_names = [name.lower() for name in names]
    if len(set(canonical_names)) != len(names):
        parser.error("DNS names must be distinct")
    delays = None
    if args.send_delays_ms is not None:
        try:
            delays = [float(value) for value in args.send_delays_ms.split(",")]
        except ValueError:
            parser.error("--send-delays-ms must be a comma-separated list of non-negative numbers")
        if len(delays) != len(names) or any(delay < 0 for delay in delays):
            parser.error("--send-delays-ms must contain one non-negative delay per query")
    identifiers = {0x7100 + index: name for index, name in enumerate(names)}
    responses: list[bytes] = []
    reader_errors: list[BaseException] = []

    def receive_responses(sock: socket.socket) -> None:
        try:
            for _ in identifiers:
                frame_size = struct.unpack("!H", read_exact(sock, 2))[0]
                responses.append(read_exact(sock, frame_size))
        except BaseException as exc:
            reader_errors.append(exc)

    with socket.create_connection((args.server, args.port), timeout=args.timeout) as sock:
        sock.settimeout(args.timeout)
        reader = None
        if args.read_while_sending:
            reader = threading.Thread(target=receive_responses, args=(sock,), daemon=True)
            reader.start()
        if delays is None:
            sock.sendall(b"".join(build_query(name, ident) for ident, name in identifiers.items()))
        else:
            for (ident, name), delay_ms in zip(identifiers.items(), delays, strict=True):
                if delay_ms:
                    time.sleep(delay_ms / 1000)
                sock.sendall(build_query(name, ident))
        if reader is not None:
            reader.join(args.timeout)
            if reader.is_alive():
                raise TimeoutError("timed out collecting pipelined responses while sending")
            if reader_errors:
                raise reader_errors[0]
        else:
            receive_responses(sock)

    received: set[int] = set()
    for message in responses:
        if len(message) < 12:
            raise ValueError("DNS response shorter than its header")
        ident, flags, questions, answers = struct.unpack_from("!4H", message)
        expected_name = identifiers.get(ident)
        if expected_name is None or ident in received:
            raise ValueError(f"unexpected or duplicate response ID 0x{ident:04x}")
        if flags & 0x8000 == 0 or flags & 0x0200 or flags & 0x000F:
            raise ValueError(f"response ID 0x{ident:04x} has invalid QR/TC/RCODE flags 0x{flags:04x}")
        if questions != 1 or answers != args.expected_answers:
            raise ValueError(
                f"{expected_name}: expected one question and {args.expected_answers} answers, "
                f"got {questions} and {answers}"
            )
        actual_name, _ = decode_name(message, 12)
        if actual_name != expected_name.lower():
            raise ValueError(f"response ID 0x{ident:04x}: expected {expected_name}, got {actual_name}")
        received.add(ident)
        print(
            f"PASS qname={expected_name} id=0x{ident:04x} "
            f"message_bytes={len(message)} answers={answers}"
        )
    if received != set(identifiers):
        raise ValueError("not all pipelined responses were received")
    print(f"PASS pipelined {len(names)} DNS/TCP queries recovered and correlated")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

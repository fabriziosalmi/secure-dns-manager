#!/usr/bin/env python3
"""Validate deterministic benchmark DNS responses without third-party modules."""

from __future__ import annotations

import argparse
import concurrent.futures
import socket
import struct
import time
from pathlib import Path


EXPECTED_A = socket.inet_aton("192.0.2.80")


def encode_name(name: str) -> bytes:
    labels = name.rstrip(".").split(".") if name != "." else []
    wire = bytearray()
    for label in labels:
        encoded = label.encode("ascii")
        if not encoded or len(encoded) > 63:
            raise ValueError(f"invalid label in {name!r}")
        wire.append(len(encoded))
        wire.extend(encoded)
    wire.append(0)
    return bytes(wire)


def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[bytes] = []
    cursor = offset
    resume: int | None = None
    seen: set[int] = set()
    while True:
        if cursor >= len(packet):
            raise ValueError("truncated DNS name")
        length = packet[cursor]
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(packet):
                raise ValueError("truncated compression pointer")
            target = ((length & 0x3F) << 8) | packet[cursor + 1]
            if target in seen:
                raise ValueError("cyclic compression pointer")
            seen.add(target)
            if resume is None:
                resume = cursor + 2
            cursor = target
            continue
        if length & 0xC0:
            raise ValueError("reserved label encoding")
        cursor += 1
        if length == 0:
            return (".".join(part.decode("ascii") for part in labels) + ".", resume or cursor)
        if cursor + length > len(packet):
            raise ValueError("truncated DNS label")
        labels.append(packet[cursor : cursor + length])
        cursor += length


def make_query(name: str, query_id: int) -> bytes:
    return struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + encode_name(name) + struct.pack("!HH", 1, 1)


def exchange(server: str, port: int, transport: str, name: str, query_id: int) -> bytes:
    query = make_query(name, query_id)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM if transport == "tcp" else socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.connect((server, port))
        if transport == "tcp":
            sock.sendall(struct.pack("!H", len(query)) + query)
            prefix = b""
            while len(prefix) < 2:
                chunk = sock.recv(2 - len(prefix))
                if not chunk:
                    raise ValueError("TCP peer closed inside DNS length prefix")
                prefix += chunk
            length = struct.unpack("!H", prefix)[0]
            response = bytearray()
            while len(response) < length:
                chunk = sock.recv(length - len(response))
                if not chunk:
                    raise ValueError("TCP peer closed inside DNS response")
                response.extend(chunk)
            return bytes(response)
        sock.sendall(query)
        return sock.recv(65535)


def validate_response(packet: bytes, name: str, query_id: int, authoritative: bool) -> None:
    if len(packet) < 12:
        raise ValueError("DNS response shorter than header")
    ident, flags, qdcount, ancount, nscount, arcount = struct.unpack_from("!HHHHHH", packet)
    if ident != query_id or not flags & 0x8000:
        raise ValueError("DNS response ID/QR mismatch")
    if flags & 0x000F != 0:
        raise ValueError(f"DNS response RCODE={flags & 0x000F}")
    if qdcount != 1 or ancount < 1:
        raise ValueError(f"unexpected section counts QD={qdcount} AN={ancount}")
    if authoritative and not flags & 0x0400:
        raise ValueError("authoritative response lacks AA")
    if not authoritative and not flags & 0x0080:
        raise ValueError("recursive response lacks RA")

    cursor = 12
    question, cursor = decode_name(packet, cursor)
    if question.lower() != name.lower():
        raise ValueError(f"question mismatch: {question!r} != {name!r}")
    if cursor + 4 > len(packet):
        raise ValueError("truncated question fields")
    qtype, qclass = struct.unpack_from("!HH", packet, cursor)
    cursor += 4
    if (qtype, qclass) != (1, 1):
        raise ValueError("response question is not IN/A")

    found_a = False
    for section, count in (("answer", ancount), ("authority", nscount), ("additional", arcount)):
        for _ in range(count):
            _owner, cursor = decode_name(packet, cursor)
            if cursor + 10 > len(packet):
                raise ValueError(f"truncated {section} RR header")
            rrtype, rrclass, _ttl, rdlength = struct.unpack_from("!HHIH", packet, cursor)
            cursor += 10
            if cursor + rdlength > len(packet):
                raise ValueError(f"truncated {section} RDATA")
            rdata = packet[cursor : cursor + rdlength]
            if section == "answer" and (rrtype, rrclass, rdata) == (1, 1, EXPECTED_A):
                found_a = True
            cursor += rdlength
    if cursor != len(packet):
        raise ValueError("undeclared trailing DNS response bytes")
    if not found_a:
        raise ValueError("expected A 192.0.2.80 missing from answer")


def validate_one(args: tuple[str, int, str, str, int, bool]) -> None:
    server, port, transport, name, query_id, authoritative = args
    packet = exchange(server, port, transport, name, query_id)
    validate_response(packet, name, query_id, authoritative)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True)
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--transport", choices=("udp", "tcp", "both"), default="both")
    parser.add_argument("--names", type=Path, required=True)
    parser.add_argument("--count", type=int, default=128)
    parser.add_argument("--recursive", action="store_true")
    args = parser.parse_args()

    names = [line.split()[0] for line in args.names.read_text().splitlines() if line.strip()]
    if not names or args.count < 1:
        parser.error("name file and validation count must be non-empty")
    names = names[: args.count]
    transports = ("udp", "tcp") if args.transport == "both" else (args.transport,)
    checks = [
        (args.server, args.port, transport, name, (index + 1) & 0xFFFF, not args.recursive)
        for index, (transport, name) in enumerate(
            (pair for transport in transports for pair in ((transport, n) for n in names))
        )
    ]
    started = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, len(checks))) as pool:
        futures = [pool.submit(validate_one, check) for check in checks]
        for future in concurrent.futures.as_completed(futures):
            future.result()
    elapsed = time.monotonic() - started
    print(f"validated={len(checks)} server={args.server}:{args.port} elapsed_seconds={elapsed:.6f}")
    print(f"semantic_check=IN/A owner-question AA/RA RCODE=NOERROR answer=192.0.2.80")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

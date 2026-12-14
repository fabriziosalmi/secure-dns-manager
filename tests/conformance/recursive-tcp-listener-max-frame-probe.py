#!/usr/bin/env python3
"""Probe a DNS listener's maximum-size response over UDP or TCP."""
import argparse
import socket
import struct


def encode_name(name):
    labels = name.rstrip(".").split(".")
    return b"".join(bytes((len(label),)) + label.encode("ascii") for label in labels) + b"\0"


def decode_name(wire, offset):
    labels = []
    cursor = offset
    resume = None
    seen = set()
    total = 0
    while True:
        if cursor >= len(wire):
            raise ValueError("truncated DNS name")
        length = wire[cursor]
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(wire):
                raise ValueError("truncated compression pointer")
            target = ((length & 0x3F) << 8) | wire[cursor + 1]
            if target in seen or target >= len(wire):
                raise ValueError("invalid or cyclic compression pointer")
            seen.add(target)
            if resume is None:
                resume = cursor + 2
            cursor = target
            continue
        if length & 0xC0:
            raise ValueError("reserved DNS label encoding")
        cursor += 1
        if length == 0:
            return b".".join(labels).decode("ascii").lower() + ".", resume or cursor
        if length > 63 or cursor + length > len(wire):
            raise ValueError("truncated or oversized DNS label")
        total += length + 1
        if total > 255:
            raise ValueError("DNS name exceeds 255 octets")
        labels.append(wire[cursor:cursor + length])
        cursor += length


def validate_question(wire, name, qtype):
    if len(wire) < 12:
        raise ValueError("DNS response is shorter than its header")
    ident, flags, qdcount, ancount, nscount, arcount = struct.unpack_from("!6H", wire)
    if flags & 0x8000 == 0:
        raise ValueError("QR is clear")
    if flags & 0x000F:
        raise ValueError(f"unexpected RCODE {flags & 0x000F}")
    if qdcount != 1:
        raise ValueError(f"expected one question, got {qdcount}")
    actual_name, offset = decode_name(wire, 12)
    if actual_name != name.rstrip(".").lower() + ".":
        raise ValueError(f"question name mismatch: {actual_name}")
    if offset + 4 > len(wire):
        raise ValueError("truncated question type/class")
    actual_type, actual_class = struct.unpack_from("!HH", wire, offset)
    if actual_type != qtype or actual_class != 1:
        raise ValueError("question type/class mismatch")
    offset += 4
    answer_count = 0
    answer_sizes = []
    answer_txt = []
    additional_types = []
    for section, count in enumerate((ancount, nscount, arcount)):
        for _ in range(count):
            owner, offset = decode_name(wire, offset)
            if offset + 10 > len(wire):
                raise ValueError("truncated RR header")
            rrtype, rrclass, ttl, rdlength = struct.unpack_from("!HHIH", wire, offset)
            offset += 10
            if offset + rdlength > len(wire):
                raise ValueError("truncated RR RDATA")
            rdata = wire[offset:offset + rdlength]
            if section == 2:
                additional_types.append((rrtype, rdlength))
            if section == 0:
                if rrtype != 16 or rrclass != 1 or owner != name.rstrip(".").lower() + ".":
                    raise ValueError("answer RR owner/type/class mismatch")
                cursor = 0
                strings = []
                while cursor < len(rdata):
                    text_length = rdata[cursor]
                    cursor += 1
                    if cursor + text_length > len(rdata):
                        raise ValueError("truncated TXT character-string")
                    strings.append(rdata[cursor:cursor + text_length])
                    cursor += text_length
                answer_count += 1
                answer_sizes.append(rdlength)
                answer_txt.append(strings)
            offset += rdlength
    if offset != len(wire):
        raise ValueError(f"unparsed trailing DNS bytes: {len(wire) - offset}")
    return flags, ancount, nscount, answer_count, answer_sizes, answer_txt, additional_types


def query(
    server,
    port,
    name,
    transport,
    timeout,
    expected_frame_bytes,
    final_txt_bytes,
    txt_bytes,
    expected_aa,
    expected_answer_count,
    expected_tc,
    allow_short_tcp_frame,
):
    ident = 0x5A71
    question = encode_name(name) + struct.pack("!HH", 16, 1)
    opt = b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0)
    packet = struct.pack("!6H", ident, 0x0100, 1, 0, 0, 1) + question + opt
    if transport == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (server, port))
            wire, _ = sock.recvfrom(65535)
    else:
        with socket.create_connection((server, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            prefix = b""
            while len(prefix) < 2:
                part = sock.recv(2 - len(prefix))
                if not part:
                    raise ValueError("TCP closed before complete DNS length prefix")
                prefix += part
            size = struct.unpack("!H", prefix)[0]
            chunks = bytearray()
            while len(chunks) < size:
                part = sock.recv(size - len(chunks))
                if not part:
                    raise ValueError("TCP closed before complete DNS response frame")
                chunks.extend(part)
            wire = bytes(chunks)
            if len(wire) != size:
                raise ValueError("TCP frame length mismatch")
    if struct.unpack_from("!H", wire)[0] != ident:
        raise ValueError("transaction ID mismatch")
    try:
        flags, ancount, authority_count, parsed_answer_count, answer_sizes, txt_values, additional_types = validate_question(wire, name, 16)
    except ValueError as error:
        raise ValueError(
            f"{error}; response_bytes={len(wire)} "
            f"response_prefix={wire[:48].hex()}"
        ) from error
    tc = bool(flags & 0x0200)
    if parsed_answer_count != ancount:
        raise ValueError(f"answer count mismatch: header={ancount}, parsed={parsed_answer_count}")
    if expected_aa is not None and bool(flags & 0x0400) != (expected_aa == "set"):
        raise ValueError(f"expected AA {expected_aa}, got {int(bool(flags & 0x0400))}")
    if expected_tc is not None and tc != (expected_tc == "set"):
        raise ValueError(f"expected TC {expected_tc}, got {int(tc)}")
    if transport == "udp":
        if not tc or len(wire) > 1232:
            raise ValueError(f"expected UDP TC response <=1232 bytes, got {len(wire)} bytes, TC={tc}")
    else:
        if tc and expected_tc != "set":
            raise ValueError(
                f"TCP response retained TC: bytes={len(wire)} answers={ancount} "
                f"flags=0x{flags:04x}"
            )
        expected_rdata_lengths = [txt_bytes + 1] * expected_answer_count
        if expected_answer_count == 245:
            expected_rdata_lengths[-1] = final_txt_bytes + 1
        frame_matches = (
            len(wire) <= expected_frame_bytes
            if allow_short_tcp_frame
            else len(wire) == expected_frame_bytes
        )
        if not frame_matches or ancount != expected_answer_count or sorted(answer_sizes) != sorted(expected_rdata_lengths):
            raise ValueError(f"expected {'at most ' if allow_short_tcp_frame else ''}{expected_frame_bytes}-byte / {expected_answer_count}-answer response with full TXT RDATA, got {len(wire)} bytes / {ancount} answers / RDLENGTH histogram { {size: answer_sizes.count(size) for size in sorted(set(answer_sizes))} }")
        expected_txt = {
            (
                f"{index:03d}"
                + "x" * ((final_txt_bytes if expected_answer_count == 245 and index == 244 else txt_bytes) - 3)
            ).encode("ascii")
            for index in range(expected_answer_count)
        }
        actual_txt = [strings[0] for strings in txt_values if len(strings) == 1]
        if len(actual_txt) != expected_answer_count or set(actual_txt) != expected_txt:
            raise ValueError("TCP answer TXT strings differ from the expected fixture prefix")
    return len(wire), ancount, authority_count, tc, additional_types


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--name", required=True)
    parser.add_argument("--transport", choices=("udp", "tcp"), required=True)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--expected-frame-bytes", type=int, default=65535)
    parser.add_argument("--final-txt-bytes", type=int, default=87)
    parser.add_argument("--txt-bytes", type=int, default=255)
    parser.add_argument("--expect-aa", choices=("set", "clear"))
    parser.add_argument("--expected-answer-count", type=int, default=245)
    parser.add_argument("--expect-tc", choices=("set", "clear"))
    parser.add_argument("--allow-short-tcp-frame", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.final_txt_bytes <= 255:
        parser.error("--final-txt-bytes must be in [1, 255]")
    if not 1 <= args.txt_bytes <= 255:
        parser.error("--txt-bytes must be in [1, 255]")
    if not 12 <= args.expected_frame_bytes <= 65535:
        parser.error("--expected-frame-bytes must be in [12, 65535]")
    size, answers, authority_count, tc, additional_types = query(
        args.server, args.port, args.name, args.transport, args.timeout,
        args.expected_frame_bytes, args.final_txt_bytes, args.txt_bytes, args.expect_aa,
        args.expected_answer_count, args.expect_tc, args.allow_short_tcp_frame,
    )
    print(
        f"PASS {args.name} {args.transport}: bytes={size} answers={answers} "
        f"authority={authority_count} "
        f"tc={int(tc)} additional_rrs={additional_types}"
    )


if __name__ == "__main__":
    main()

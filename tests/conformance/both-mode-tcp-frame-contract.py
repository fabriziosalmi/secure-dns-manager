#!/usr/bin/env python3
"""Exercise malformed DNS/TCP frames and listener timeouts on a real listener."""

import select
import socket
import struct
import sys
import time


HOST = "127.0.0.1"
PORT = int(sys.argv[1])
UDP_PORT = int(sys.argv[6]) if len(sys.argv) > 6 else PORT
ROLE = sys.argv[2] if len(sys.argv) > 2 else "both"
QNAME = sys.argv[3] if len(sys.argv) > 3 else "local.auth.test"
QTYPE = int(sys.argv[4]) if len(sys.argv) > 4 else 1
TRANSPORT = sys.argv[5] if len(sys.argv) > 5 else "tcp"
EXPECTED_AA = ROLE in ("both", "authoritative")
EXPECTED_RA = ROLE in ("both", "resolver")


def encode_name(name):
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.rstrip(".").split(".")) + b"\x00"


def decode_name(packet, offset):
    cursor = offset
    resume = None
    seen = set()
    total = 0
    while True:
        assert cursor < len(packet), "truncated DNS name"
        length = packet[cursor]
        if length & 0xC0 == 0xC0:
            assert cursor + 1 < len(packet), "truncated compression pointer"
            target = ((length & 0x3F) << 8) | packet[cursor + 1]
            assert target not in seen and target < len(packet), "invalid compression pointer"
            seen.add(target)
            if resume is None:
                resume = cursor + 2
            cursor = target
            continue
        assert length & 0xC0 == 0, "reserved DNS label encoding"
        cursor += 1
        if length == 0:
            return resume or cursor
        assert length <= 63 and cursor + length <= len(packet), "invalid DNS label length"
        total += length + 1
        assert total <= 255, "DNS name exceeds 255 octets"
        cursor += length


def validate_dns_response(packet):
    assert len(packet) >= 12, "response shorter than DNS header"
    ident, flags, qd, an, ns, ar = struct.unpack_from("!6H", packet)
    assert flags & 0x8000, f"response QR is clear: {flags:#06x}"
    assert flags & 0x000F <= 5, f"unexpected RCODE: {flags & 0x000F}"
    offset = 12
    for _ in range(qd):
        offset = decode_name(packet, offset)
        assert offset + 4 <= len(packet), "truncated question"
        offset += 4
    for count in (an, ns, ar):
        for _ in range(count):
            offset = decode_name(packet, offset)
            assert offset + 10 <= len(packet), "truncated RR header"
            rdlength = struct.unpack_from("!H", packet, offset + 8)[0]
            offset += 10
            assert offset + rdlength <= len(packet), "truncated RR data"
            offset += rdlength
    assert offset == len(packet), f"unparsed response bytes: {len(packet) - offset}"
    return ident


def connect(timeout=3):
    return socket.create_connection((HOST, PORT), timeout=timeout)


def read_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        block = sock.recv(size - len(result))
        if not block:
            raise AssertionError(f"stream closed after {len(result)} of {size} bytes")
        result.extend(block)
    return bytes(result)


def read_frame(sock):
    size = struct.unpack("!H", read_exact(sock, 2))[0]
    return read_exact(sock, size)


def write_frame(sock, message):
    sock.sendall(struct.pack("!H", len(message)) + message)


def test_short_frames_recover_on_same_connection():
    with connect() as sock:
        for payload_size in range(1, 12):
            ident = 0x5100 + payload_size
            payload = bytearray(payload_size)
            payload[0] = ident >> 8
            if payload_size > 1:
                payload[1] = ident & 0xFF
            write_frame(sock, payload)
            response = read_frame(sock)
            actual_id, flags, qd, answers, authority, additional = struct.unpack_from(
                "!6H", response
            )
            # A one-octet payload does not contain a complete 16-bit DNS ID.
            expected_id = ident if payload_size > 1 else 0
            assert actual_id == expected_id, (payload_size, actual_id, expected_id)
            assert flags & 0x8000 and flags & 0x000F == 1, (payload_size, flags)
            assert (qd, answers, authority, additional) == (0, 0, 0, 0)
            assert len(response) == 12

        query = (struct.pack("!6H", 0x6201, 0x0100, 1, 0, 0, 0)
                 + encode_name(QNAME) + struct.pack("!HH", QTYPE, 1))
        write_frame(sock, query)
        response = read_frame(sock)
        ident, flags, qd, an, _ns, _ar = struct.unpack_from("!6H", response)
        assert ident == 0x6201
        assert flags & 0x8000 and not flags & 0x000F, hex(flags)
        assert bool(flags & 0x0400) == EXPECTED_AA, hex(flags)
        assert bool(flags & 0x0080) == EXPECTED_RA, hex(flags)
        assert qd == 1 and an > 0, (qd, an, ROLE, QNAME)
    print(f"PASS {ROLE} TCP short frames 1..11 return FORMERR; same connection recovers with expected AA/RA flags")


def test_fragmented_tcp_frames_pipeline():
    with connect(timeout=5) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(5)
        expected_ids = {0x6202, 0x6203}
        for ident in sorted(expected_ids):
            query = (struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0)
                     + encode_name(QNAME) + struct.pack("!HH", QTYPE, 1))
            frame = struct.pack("!H", len(query)) + query
            # Force application-level write boundaries inside the length
            # prefix, DNS header, QNAME and question trailer.
            chunks = (frame[:1], frame[1:2], frame[2:5], frame[5:12],
                      frame[12:17], frame[17:21], frame[21:])
            for chunk in chunks:
                if chunk:
                    sock.sendall(chunk)
                    time.sleep(0.01)

        # Do not read either response until both frames have been submitted.
        observed_ids = set()
        for _ in expected_ids:
            response = read_frame(sock)
            actual_id = validate_dns_response(response)
            response_id, flags, qd, answers, _authority, _additional = struct.unpack_from(
                "!6H", response
            )
            assert actual_id == response_id
            assert flags & 0x000F == 0 and bool(flags & 0x0400) == EXPECTED_AA
            assert bool(flags & 0x0080) == EXPECTED_RA and qd == 1 and answers > 0
            observed_ids.add(actual_id)
        assert observed_ids == expected_ids, (observed_ids, expected_ids)
    print(f"PASS {ROLE} TCP pipeline: two correlated frames fragmented across prefix and DNS fields")


def test_zero_length_closes():
    with connect() as sock:
        sock.settimeout(2)
        sock.sendall(b"\x00\x00")
        assert sock.recv(1) == b"", "zero-length DNS frame must close the stream"
    print(f"PASS {ROLE} TCP zero-length frame closes the stream")


def test_idle_prefix_and_payload_timeouts():
    cases = {}
    started = {}
    for label in ("idle", "partial_prefix", "partial_payload"):
        sock = connect()
        sock.setblocking(False)
        started[sock] = (label, time.monotonic())
        if label == "partial_prefix":
            sock.sendall(b"\x00")
        elif label == "partial_payload":
            sock.sendall(struct.pack("!H", 12) + b"\x00" * 5)
        cases[sock] = label

    deadlines = {
        sock: started[sock][1] + (7 if label == "partial_payload" else 12)
        for sock, label in cases.items()
    }
    while cases:
        now = time.monotonic()
        nearest = min(deadlines[sock] for sock in cases)
        ready, _, _ = select.select(list(cases), [], [], max(0, nearest - now))
        if not ready:
            expired = [label for sock, label in cases.items() if deadlines[sock] <= time.monotonic()]
            raise AssertionError(f"listener did not close timed-out streams: {expired}")
        for sock in ready:
            label = cases[sock]
            data = sock.recv(1)
            assert data == b"", f"{label} stream returned unexpected bytes: {data!r}"
            elapsed = time.monotonic() - started[sock][1]
            minimum = 4.5 if label == "partial_payload" else 9.0
            assert elapsed >= minimum, f"{label} closed too early after {elapsed:.3f}s"
            sock.close()
            del deadlines[sock]
            del cases[sock]
    print(f"PASS {ROLE} TCP idle/partial-prefix timeout is 10 s; partial-payload timeout is 5 s")


def test_short_udp_datagrams():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        for size in range(12):
            ident = 0x7300 + size
            payload = bytearray(size)
            if size >= 2:
                payload[:2] = struct.pack("!H", ident)
            sock.sendto(payload, (HOST, PORT))
            response, _ = sock.recvfrom(65535)
            actual_id, flags, qd, an, ns, ar = struct.unpack_from("!6H", response)
            expected_id = ident if size >= 2 else 0
            assert actual_id == expected_id, (size, actual_id, expected_id)
            assert flags & 0x8000 and flags & 0x000F == 1, (size, flags)
            # A malformed packet has no usable question to classify as
            # authoritative or recursive; role flags are checked below on a
            # valid response.
            assert (qd, an, ns, ar) == (0, 0, 0, 0), (size, qd, an, ns, ar)

        query = (struct.pack("!6H", 0x7401, 0x0100, 1, 0, 0, 0)
                 + encode_name(QNAME) + struct.pack("!HH", QTYPE, 1))
        sock.sendto(query, (HOST, PORT))
        response, _ = sock.recvfrom(65535)
        ident, flags, qd, an, _ns, _ar = struct.unpack_from("!6H", response)
        assert ident == 0x7401 and flags & 0x8000 and not flags & 0x000F
        assert bool(flags & 0x0400) == EXPECTED_AA and bool(flags & 0x0080) == EXPECTED_RA
        # RFC 2181 §9 / WIRE-A-7: an oversized RRset on 512-byte UDP sets TC=1 with ANCOUNT=0.
        assert qd == 1 and (an > 0 or bool(flags & 0x0200)), (qd, an, flags, ROLE, QNAME)
    print(f"PASS {ROLE} UDP datagrams 0..11 return FORMERR; valid query recovers")


def build_structural_corpus():
    seed = bytearray.fromhex("123401000001000000000000")
    seed.extend(encode_name("a.test") + struct.pack("!HH", 1, 1))
    edns_seed = bytearray(seed)
    edns_seed[:2] = struct.pack("!H", 0x5678)
    edns_seed[10:12] = struct.pack("!H", 1)
    # Root owner, OPT type, UDP payload 1232, zero TTL, COOKIE option.
    edns_seed.extend(bytes.fromhex("00002904d000000000000c000a00080102030405060708"))

    corpus = [seed[:end] for end in range(len(seed) + 1)]
    corpus += [edns_seed[:end] for end in range(len(edns_seed) + 1)]
    for source in (seed, edns_seed):
        for index in range(len(source)):
            for bit in range(8):
                mutated = bytearray(source)
                mutated[index] ^= 1 << bit
                corpus.append(mutated)

    for qdcount in (0, 2, 65535):
        packet = bytearray(12)
        packet[:2] = struct.pack("!H", 0x3100 + len(corpus))
        packet[4:6] = struct.pack("!H", qdcount)
        corpus.append(packet)
    for suffix in (bytes.fromhex("c0c800010001"), bytes.fromhex("c00c00010001"),
                   bytes.fromhex("017800")):
        packet = bytearray(12)
        packet[:2] = struct.pack("!H", 0x4200 + len(corpus))
        packet[4:6] = b"\x00\x01"
        corpus.append(packet + suffix)

    unknown_qtype = bytearray(seed)
    unknown_qtype[-4:-2] = b"\xff\xff"
    corpus.append(unknown_qtype)
    unknown_qclass = bytearray(seed)
    unknown_qclass[-2:] = b"\x00\x2a"
    corpus.append(unknown_qclass)
    duplicate_opt = bytearray(edns_seed)
    duplicate_opt[10:12] = b"\x00\x02"
    duplicate_opt.extend(edns_seed[-23:])
    corpus.append(duplicate_opt)
    trailing_after_opt = bytearray(edns_seed)
    trailing_after_opt.extend(b"\xde\xad")
    corpus.append(trailing_after_opt)
    malformed_cookie = bytearray(edns_seed)
    opt_start = len(malformed_cookie) - 23
    malformed_cookie[opt_start + 13:opt_start + 15] = b"\x00\x09"
    corpus.append(malformed_cookie)

    state = 0xDEADBEEFCAFEBABE
    for _ in range(100):
        payload = bytearray()
        state = (state * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
        length = (state >> 33) % 4093 + 4
        while len(payload) < length:
            state = (state * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
            payload.extend(struct.pack("<I", (state >> 33) & 0xFFFFFFFF))
        corpus.append(payload[:length])

    assert len(corpus) == 752, f"unexpected structural corpus size: {len(corpus)}"
    return corpus


def test_udp_structural_corpus():
    corpus = build_structural_corpus()
    qr1_dropped = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        for index, payload in enumerate(corpus):
            # Keep a small gap between request/response transactions so the
            # local UDP harness does not turn OS scheduling jitter into a
            # false listener failure under the preceding TCP corpus load.
            time.sleep(0.002)
            # Distinct transaction IDs let this serial datagram harness detect
            # late responses instead of accidentally attributing a prior
            # packet's reply to the next corpus entry.
            payload = bytearray(payload)
            expected_id = (index & 0xFFFF) if len(payload) >= 2 else 0
            if len(payload) >= 2:
                payload[:2] = struct.pack("!H", expected_id)
            sock.sendto(payload, (HOST, PORT))
            # RFC 1035 §4.1.1 / WIRE-A-9: messages with QR=1 are responses and
            # must be silently dropped without sending any reply.
            if len(payload) >= 3 and (payload[2] & 0x80) != 0:
                qr1_dropped += 1
                continue
            try:
                response, _ = sock.recvfrom(65535)
            except TimeoutError as error:
                raise AssertionError(
                    f"UDP corpus case {index} timed out: length={len(payload)} "
                    f"payload={payload.hex()}"
                ) from error
            actual_id = validate_dns_response(response)
            assert actual_id == expected_id, (index, len(payload), actual_id, expected_id)
        # Control query verifies no delayed reply was emitted for any QR=1 case.
        control_id = 0x74F1
        query = (struct.pack("!6H", control_id, 0x0100, 1, 0, 0, 0)
                 + encode_name(QNAME) + struct.pack("!HH", QTYPE, 1))
        sock.sendto(query, (HOST, PORT))
        control_response, _ = sock.recvfrom(65535)
        assert validate_dns_response(control_response) == control_id
    print(f"PASS {ROLE} UDP structural corpus: {len(corpus)} cases ({qr1_dropped} QR=1 silently dropped per WIRE-A-9)")


def test_tcp_structural_corpus():
    corpus = build_structural_corpus()
    exercised = 0
    qr1_dropped = 0
    with connect(timeout=5) as sock:
        sock.settimeout(5)
        for index, payload in enumerate(corpus):
            # A zero-length DNS/TCP frame is a stream-level close condition,
            # already checked independently by test_zero_length_closes().
            if not payload:
                continue
            expected_id = struct.unpack_from("!H", payload)[0] if len(payload) >= 2 else 0
            write_frame(sock, payload)
            # RFC 1035 §4.1.1 / WIRE-A-9: QR=1 frames are silently dropped; any
            # spurious reply would immediately desynchronize the next read_frame.
            if len(payload) >= 3 and (payload[2] & 0x80) != 0:
                qr1_dropped += 1
                exercised += 1
                continue
            actual_id = validate_dns_response(read_frame(sock))
            assert actual_id == expected_id, (index, len(payload), actual_id, expected_id)
            exercised += 1

        query = (struct.pack("!6H", 0x7501, 0x0100, 1, 0, 0, 0)
                 + encode_name(QNAME) + struct.pack("!HH", QTYPE, 1))
        write_frame(sock, query)
        response = read_frame(sock)
        ident, flags, qd, an, _ns, _ar = struct.unpack_from("!6H", response)
        validate_dns_response(response)
        assert ident == 0x7501 and flags & 0x8000 and not flags & 0x000F
        assert bool(flags & 0x0400) == EXPECTED_AA and bool(flags & 0x0080) == EXPECTED_RA
        assert qd == 1 and an > 0, (qd, an, ROLE, QNAME)
    print(f"PASS {ROLE} TCP structural corpus: {exercised} framed cases ({qr1_dropped} QR=1 silently dropped per WIRE-A-9); same stream recovered a valid query")


def test_concurrent_client_resets_recover_both_transports():
    query = (struct.pack("!6H", 0x7601, 0x0100, 1, 0, 0, 0)
             + encode_name(QNAME) + struct.pack("!HH", QTYPE, 1))
    frame = struct.pack("!H", len(query)) + query
    cuts = sorted({0, 1, 2, 3, 12, len(frame) - 1})
    peers = []
    try:
        for cut in cuts:
            sock = connect()
            peers.append(sock)
            if cut:
                sock.sendall(frame[:cut])
        for sock in peers:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            sock.close()
        peers.clear()
    finally:
        for sock in peers:
            sock.close()

    time.sleep(0.05)
    for transport, port, ident in (("tcp", PORT, 0x7610), ("udp", UDP_PORT, 0x7611)):
        request = (struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0)
                   + encode_name(QNAME) + struct.pack("!HH", QTYPE, 1))
        if transport == "tcp":
            with connect() as sock:
                write_frame(sock, request)
                response = read_frame(sock)
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(5)
                sock.sendto(request, (HOST, port))
                response, _ = sock.recvfrom(65535)
        actual_id = validate_dns_response(response)
        _ident, flags, qd, answers, _authority, _additional = struct.unpack_from("!6H", response)
        assert actual_id == ident, (transport, actual_id, ident)
        assert flags & 0x000F == 0, (transport, flags)
        assert bool(flags & 0x0400) == EXPECTED_AA, (transport, flags, ROLE)
        assert bool(flags & 0x0080) == EXPECTED_RA, (transport, flags, ROLE)
        if transport == "udp":
            assert qd == 1 and (answers > 0 or bool(flags & 0x0200)), (transport, qd, answers, flags, QNAME, QTYPE)
        else:
            assert qd == 1 and answers > 0, (transport, qd, answers, QNAME, QTYPE)
    print(f"PASS {ROLE} TCP client resets at cuts {cuts} on concurrent connections; TCP and UDP queries recover")


if TRANSPORT == "udp":
    test_short_udp_datagrams()
elif TRANSPORT == "udp-corpus":
    test_udp_structural_corpus()
elif TRANSPORT == "tcp-corpus":
    test_tcp_structural_corpus()
elif TRANSPORT == "tcp-fragmented":
    test_fragmented_tcp_frames_pipeline()
elif TRANSPORT == "tcp-reset-matrix":
    test_concurrent_client_resets_recover_both_transports()
else:
    test_short_frames_recover_on_same_connection()
    test_zero_length_closes()
    test_idle_prefix_and_payload_timeouts()

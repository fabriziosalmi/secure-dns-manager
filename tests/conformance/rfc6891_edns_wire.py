#!/usr/bin/env python3
"""RFC 6891: send the same EDNS requests to rDNS and to BIND and compare them.

Usage: rfc6891_edns_wire.py RDNS_UDP_PORT RDNS_TCP_PORT BIND_UDP_PORT BIND_TCP_PORT

BIND answers a malformed OPT with a FORMERR that has no OPT. Section 7 wants
one, so those requests have a fixed expectation for rDNS.
"""

import socket
import struct
import sys

UDP, TCP = "udp", "tcp"
OPT, SOA, A, TXT, AXFR = 41, 6, 1, 16, 252
QUERY, NOTIFY, UPDATE = 0, 4, 5
ZONE = "edns.test"


def name(text):
    labels = [label.encode() for label in text.split(".") if label]
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\0"


def record(owner, rtype, rclass, ttl, rdata):
    return owner + struct.pack("!HHIH", rtype, rclass, ttl, len(rdata)) + rdata


def opt(size=1232, version=0, flags=0, rdata=b"", owner=b"\0"):
    return record(owner, OPT, size, version << 16 | flags, rdata)


def option(code, data=b""):
    return struct.pack("!HH", code, len(data)) + data


ADDRESS = record(name("extra.example"), A, 1, 0, bytes(4))


def message(opcode=QUERY, qname=name("www." + ZONE), qtype=A, answer=(), authority=(), additional=(), tail=b""):
    header = struct.pack("!6H", 0x6891, opcode << 11, 1, len(answer), len(authority), len(additional))
    question = qname + struct.pack("!HH", qtype, 1)
    return header + question + b"".join((*answer, *authority, *additional)) + tail


def exchange(ports, transport, wire):
    """The first response message, or None without one."""
    kind = socket.SOCK_DGRAM if transport == UDP else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.settimeout(1)
        try:
            sock.connect(("127.0.0.1", ports[transport]))
            if transport == UDP:
                sock.send(wire)
                return sock.recv(65535)
            sock.sendall(struct.pack("!H", len(wire)) + wire)
            stream = sock.makefile("rb")
            size = stream.read(2)
            return stream.read(struct.unpack("!H", size)[0]) if len(size) == 2 else None
        except OSError:
            return None


def skip_name(wire, at):
    while wire[at]:
        if wire[at] >= 0xC0:
            return at + 2
        at += 1 + wire[at]
    return at + 1


def describe(wire):
    """What RFC 6891 says about a response, without its data."""
    if wire is None:
        return "no response"
    _, flags, *counts = struct.unpack("!6H", wire[:12])
    at = 12
    for _ in range(counts[0]):
        at = skip_name(wire, at) + 4
    found, sections = [], [0, 0, 0]
    for section, count in enumerate(counts[1:]):
        for _ in range(count):
            root = wire[at] == 0
            at = skip_name(wire, at)
            rtype, size, ttl, length = struct.unpack("!HHIH", wire[at:at + 10])
            if rtype == OPT:
                assert root and section == 2, "OPT has an owner name or is not in the additional section"
                assert size >= 512, f"advertised size {size}"
                rdata, codes = wire[at + 10:at + 10 + length], set()
                while rdata:
                    code, size = struct.unpack("!HH", rdata[:4])
                    codes.add(code)
                    rdata = rdata[4 + size:]
                found.append((ttl, codes))
            else:
                sections[section] += 1
            at += 10 + length
    assert at == len(wire), "octets after the last record"
    assert len(found) <= 1, "more than one OPT"
    rcode, text = flags & 15, "no OPT"
    if found:
        ttl, codes = found[0]
        rcode |= ttl >> 24 << 4
        text = f"OPT v{ttl >> 16 & 255} DO={ttl >> 15 & 1}"
        assert ttl & 0x7FFF == 0, "a Z flag is set"
        assert not codes & {65001, 65535, 0}, f"an unknown option came back: {codes}"
    return f"rcode {rcode}, question {counts[0]}, answers {min(sections[0], 1)}, TC={flags >> 9 & 1}, {text}"


DO = 0x8000
MALFORMED = {
    "two OPT": dict(additional=[opt(), opt()]),
    "two OPT around another record": dict(additional=[opt(flags=DO), ADDRESS, opt()]),
    "OPT with an owner name": dict(additional=[opt(owner=name("a"))]),
    "OPT in the answer section": dict(answer=[opt()]),
    "OPT in the authority section": dict(authority=[opt(flags=DO)]),
    "option longer than RDATA": dict(additional=[opt(rdata=struct.pack("!HH", 65001, 9) + b"x")]),
    "half an option header": dict(additional=[opt(rdata=b"\xfd\xe9\0")]),
    "malformed COOKIE": dict(additional=[opt(flags=DO, rdata=option(10, b"short"))]),
}
VALID = {
    "no OPT": {},
    "plain OPT": dict(additional=[opt()]),
    "DO": dict(additional=[opt(flags=DO)]),
    "all Z flags": dict(additional=[opt(flags=0x7FFF)]),
    "version 1": dict(additional=[opt(version=1)]),
    "version 255 with DO": dict(additional=[opt(version=255, flags=DO)]),
    "version 1 with an unknown option": dict(additional=[opt(version=1, rdata=option(65001, b"x"))]),
    "unknown options": dict(
        additional=[opt(rdata=option(65001, b"abc") + option(65535) + option(0, b"z") + option(65001))]
    ),
    "OPT before another record": dict(additional=[opt(), ADDRESS]),
    "OPT after another record": dict(additional=[ADDRESS, opt()]),
    "size 0": dict(additional=[opt(size=0)]),
    "size 65535": dict(additional=[opt(size=65535)]),
}
OPERATIONS = {
    "A": {},
    "missing name": dict(qname=name("missing." + ZONE)),
    "other zone": dict(qname=name("www.other.test")),
    "QTYPE OPT": dict(qtype=OPT),
    "binary label": dict(qname=b"\x41\x08\xaa" + name(ZONE)),
    "AXFR": dict(qname=name(ZONE), qtype=AXFR),
    "NOTIFY": dict(opcode=NOTIFY, qname=name(ZONE), qtype=SOA),
    "UPDATE": dict(opcode=UPDATE, qname=name(ZONE), qtype=SOA),
}
# The largest UDP response of both servers.
SERVER_SIZE = 1232


def main():
    ports = [int(port) for port in sys.argv[1:5]]
    rdns, bind = ({UDP: ports[at], TCP: ports[at + 1]} for at in (0, 2))
    failures = []

    def check(what, actual, expected):
        if actual != expected:
            failures.append(f"{what}:\n  rDNS     {actual}\n  expected {expected}")

    compared = malformed = 0
    for transport in (UDP, TCP):
        for operation, base in OPERATIONS.items():
            if (operation, transport) == ("AXFR", UDP):
                continue  # Not defined (RFC 5936 section 4.2).
            for case, change in VALID.items():
                wire = message(**base, **change)
                ours, theirs = (describe(exchange(server, transport, wire)) for server in (rdns, bind))
                check(f"{transport} {operation}, {case}", ours, theirs)
                compared += 1
            if operation == "binary label":
                continue  # The question cannot be repeated.
            for case, change in MALFORMED.items():
                wire = message(**base, **change)
                has_do = int(any(DO & struct.unpack("!H", rr[7:9])[0] for rr in sum(change.values(), []) if rr[:3] == b"\0\0\x29"))
                expected = f"rcode 1, question 1, answers 0, TC=0, OPT v0 DO={has_do}"
                check(f"{transport} {operation}, {case}", describe(exchange(rdns, transport, wire)), expected)
                theirs = describe(exchange(bind, transport, wire))
                if not theirs.startswith("rcode 1,"):
                    failures.append(f"{transport} {operation}, {case}: BIND did not answer FORMERR: {theirs}")
                malformed += 1

    # Section 6.2.3: a size below 512 counts as 512.
    sizes = (None, 0, 511, 512, 513, 900, 1231, 1232, 4096, 65535)
    for owner in ("small", "medium", "big"):
        for size in sizes:
            additional = [] if size is None else [opt(size=size)]
            wire = message(qname=name(f"{owner}.{ZONE}"), qtype=TXT, additional=additional)
            ours, theirs = (exchange(server, UDP, wire) for server in (rdns, bind))
            truncated = [bool(reply[2] & 2) for reply in (ours, theirs)]
            check(f"{owner} TXT, size {size}, truncated", truncated[0], truncated[1])
            limit = min(max(size or 0, 512), SERVER_SIZE)
            for reply in (ours, theirs):
                check(f"{owner} TXT, size {size}, fits", len(reply) <= limit, True)
                check(f"{owner} TXT, size {size}, OPT", "no OPT" in describe(reply), size is None)

    if failures:
        sys.exit("\n".join([*failures, f"{len(failures)} differences"]))
    print(f"PASS {compared} requests: responses equal to BIND")
    print(f"PASS {malformed} requests with a malformed OPT: FORMERR with an OPT")
    print(f"PASS {3 * len(sizes)} UDP payload sizes: truncation equal to BIND")


main()

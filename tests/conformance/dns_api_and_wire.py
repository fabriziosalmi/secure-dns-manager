#!/usr/bin/env python3
"""Local API and DNS-wire conformance smoke suite (stdlib + BIND dig)."""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


API_URL = os.environ.get("RDNS_TEST_API_URL", "http://127.0.0.1:8080").rstrip("/")
DNS_HOST = os.environ.get("RDNS_TEST_DNS_HOST", "127.0.0.1")
DNS_PORT = os.environ.get("RDNS_TEST_DNS_PORT", "53")
TOKEN = os.environ.get("RDNS_API_TOKEN", "")
ETAGS: dict[str, str] = {}


class ConformanceFailure(RuntimeError):
    pass


def zone_path_for(path: str) -> str | None:
    parts = path.strip("/").split("/")
    if len(parts) >= 2 and parts[0] == "zones" and parts[1] != "records":
        return f"/zones/{parts[1]}"
    return None


def api(method: str, path: str, body: dict | None = None, expected: int = 200,
        *, headers: dict[str, str] | None = None, auto_precondition: bool = True):
    request_headers = {"Accept": "application/json"}
    if TOKEN:
        request_headers["Authorization"] = f"Bearer {TOKEN}"
    if headers:
        request_headers.update(headers)
    zone_path = zone_path_for(path)
    if method in {"PATCH", "PUT", "DELETE", "POST"} and zone_path and auto_precondition:
        etag = ETAGS.get(zone_path)
        if etag is None:
            api("GET", zone_path)
            etag = ETAGS.get(zone_path)
        if etag:
            request_headers["If-Match"] = etag
    data = None if body is None else json.dumps(body).encode()
    if data is not None:
        request_headers["Content-Type"] = "application/json"
    request = Request(f"{API_URL}/api/v1{path}", data=data, headers=request_headers, method=method)
    try:
        with urlopen(request, timeout=8) as response:
            status, raw = response.status, response.read()
            etag = response.headers.get("ETag")
    except HTTPError as error:
        status, raw, etag = error.code, error.read(), None
    except URLError as error:
        raise ConformanceFailure(f"API unavailable: {error.reason}") from None
    if status != expected:
        detail = raw.decode(errors="replace")[:240]
        raise ConformanceFailure(f"{method} {path}: expected HTTP {expected}, got {status}: {detail}")
    result = json.loads(raw) if raw else None
    if etag and zone_path:
        ETAGS[zone_path] = etag
    if method == "GET" and path == "/zones" and isinstance(result, list):
        for zone in result:
            ETAGS[f"/zones/{zone['name'].rstrip('.')}"] = zone["etag"]
    return result


def expect_rejected(label: str, path: str, body: dict, status: int = 400) -> None:
    api("POST", path, body, expected=status)
    print(f"PASS {label} (HTTP {status})")


def expect_accepted(label: str, path: str, body: dict, status: int = 201) -> None:
    api("POST", path, body, expected=status)
    print(f"PASS {label} (HTTP {status})")


def dig(name: str, qtype: str, *flags: str) -> str:
    command = [
        "dig", "+time=2", "+tries=1", "+noall", "+comments", "+answer", "+authority",
        *flags, f"@{DNS_HOST}", "-p", DNS_PORT, name, qtype,
    ]
    result = subprocess.run(command, capture_output=True, text=True, timeout=8, check=True)
    return result.stdout


def expect_wire(label: str, name: str, qtype: str, expected: tuple[str, ...], *flags: str) -> None:
    output = dig(name, qtype, *flags)
    missing = [value for value in expected if value.casefold() not in output.casefold()]
    if missing:
        raise ConformanceFailure(f"{label}: missing {missing}; dig output:\n{output}")
    print(f"PASS {label}")


def expect_edns_extensions_are_ignored(name: str) -> None:
    output = dig(
        name,
        "A",
        "+ednsflags=0x0020",
        "+ednsopt=65000:CAFE",
        "+bufsize=1232",
    )
    if "OPT PSEUDOSECTION" not in output:
        raise ConformanceFailure(f"EDNS extensions: response omitted OPT; dig output:\n{output}")
    flags = re.search(r"flags:\s*([^;]*);", output, flags=re.IGNORECASE)
    if flags is None:
        raise ConformanceFailure(f"EDNS extensions: dig did not report response flags:\n{output}")
    if "mbz" in flags.group(1).casefold() or "65000" in output:
        raise ConformanceFailure(
            f"EDNS extensions: server reflected unsupported Z bits or option:\n{output}"
        )
    print("PASS EDNS unknown option and reserved flag are ignored")


def main() -> int:
    if not TOKEN:
        print("Set RDNS_API_TOKEN in the environment.", file=sys.stderr)
        return 2
    if shutil.which("dig") is None:
        print("Install BIND utilities (dig) to run DNS-wire checks.", file=sys.stderr)
        return 2

    zone = f"rfc-check-{secrets.token_hex(4)}.test."
    zone_path = f"/zones/{zone.rstrip('.')}"
    zone_created = False
    try:
        api(
            "POST",
            "/zones",
            {
                "name": f"active-create-{secrets.token_hex(4)}.test.",
                "soa_mname": "ns1.example.test.",
                "soa_rname": "hostmaster.example.test.",
                "active": True,
            },
            expected=409,
        )
        print("PASS zone creation requires an inactive draft")
        api(
            "POST",
            "/zones",
            {
                "name": zone,
                "soa_mname": f"ns1.{zone}",
                "soa_rname": f"hostmaster.{zone}",
                "soa_serial": 2**32 - 1,
                "active": False,
            },
            expected=201,
        )
        zone_created = True
        print("PASS zone create and SOA defaults")
        api("GET", f"{zone_path}/records")
        if not ETAGS.get(zone_path, "").endswith("-revision-1\""):
            raise ConformanceFailure("zone collection did not expose its initial ETag")
        records_etag = ETAGS[zone_path]
        zone_list = api("GET", "/zones")
        listed_zone = next(item for item in zone_list if item["name"] == zone)
        if listed_zone["etag"] != records_etag:
            raise ConformanceFailure("zone list ETag does not match the strong response ETag")
        print("PASS zone and record reads expose revision metadata")
        api("PATCH", zone_path, {"active": True}, expected=428, auto_precondition=False)
        print("PASS existing-zone writes require If-Match")
        api("PATCH", zone_path, {"active": True}, expected=409)
        print("PASS zone cannot activate without apex NS")

        records = [
            ("A", "host", "192.0.2.10", "IN"),
            ("AAAA", "v6", "2001:db8::10", "IN"),
            ("NS", "@", "ns1.example.net.", "IN"),
            ("MX", "@", "10 mail.example.net.", "IN"),
            ("TXT", "@", "verification=value", "IN"),
            ("CAA", "@", '0 issue "letsencrypt.org"', "IN"),
            ("SRV", "_sip._tcp", "10 5 5060 sip.example.net.", "IN"),
            ("PTR", "ptr", f"host.{zone}", "IN"),
            ("CNAME", "alias", f"host.{zone}", "IN"),
            ("SVCB", "bindings", "1 . alpn=h2,h3 port=443", "IN"),
            ("HTTPS", "web", "1 . alpn=h2,h3 port=443", "IN"),
            ("HINFO", "hostinfo", '"x86_64" "Linux"', "IN"),
            ("SSHFP", "sshfp", f"4 2 {'ab' * 32}", "IN"),
            ("TLSA", "_443._tcp", f"3 1 1 {'cd' * 32}", "IN"),
            ("SMIMEA", "smimea", f"3 1 2 {'ef' * 64}", "IN"),
        ]
        ids: dict[str, int] = {}
        for rtype, owner, rdata, rclass in records:
            name = zone if owner == "@" else f"{owner}.{zone}"
            row = api(
                "POST",
                f"{zone_path}/records",
                {"name": name, "rtype": rtype, "rclass": rclass, "ttl": 300, "rdata": rdata},
                expected=201,
            )
            ids[f"{rtype}:{owner}:{rclass}"] = row["id"]
            if len(ids) == 1:
                zone_state = api("GET", zone_path)
                if zone_state["soa_serial"] != 0:
                    raise ConformanceFailure(
                        f"RFC 1982 wrap: expected SOA serial 0 after first record, got {zone_state['soa_serial']}"
                    )
                print("PASS SOA serial wraps from 2^32-1 to 0")
                no_op_record = api(
                    "PUT",
                    f"{zone_path}/records/{row['id']}",
                    {"ttl": 300},
                )
                if no_op_record["id"] != row["id"] or api("GET", zone_path)["soa_serial"] != 0:
                    raise ConformanceFailure("record no-op changed the SOA serial")
                if not ETAGS[zone_path].endswith("-revision-2\""):
                    raise ConformanceFailure("record no-op changed the management revision")
                print("PASS record no-op leaves SOA serial unchanged")
                stale_etag = ETAGS[zone_path]
                updated_zone = api(
                    "PATCH", zone_path, {"soa_mname": f"ns2.{zone}"}
                )
                if updated_zone["soa_serial"] != 1:
                    raise ConformanceFailure("SOA field update did not advance serial exactly once")
                if updated_zone["revision"] != 3:
                    raise ConformanceFailure("SOA update did not advance management revision exactly once")
                api(
                    "PATCH", zone_path, {"soa_refresh": 7200},
                    expected=412,
                    headers={"If-Match": stale_etag},
                    auto_precondition=False,
                )
                fresh_zone = api("GET", zone_path)
                if fresh_zone["soa_refresh"] != 3600 or fresh_zone["soa_serial"] != 1:
                    raise ConformanceFailure("stale zone write changed persisted state")
                if fresh_zone["revision"] != 3:
                    raise ConformanceFailure("stale zone write changed management revision")
                print("PASS stale If-Match is rejected without mutation")
                no_op_zone = api(
                    "PATCH", zone_path, {"soa_mname": f"ns2.{zone}"}
                )
                if no_op_zone["soa_serial"] != 1:
                    raise ConformanceFailure("SOA no-op unexpectedly advanced serial")
                api(
                    "PATCH",
                    zone_path,
                    {"soa_serial": 1 + 2**31},
                    expected=400,
                )
                serial_after_rejection = api("GET", zone_path)["soa_serial"]
                if serial_after_rejection != 1:
                    raise ConformanceFailure("rejected half-range serial changed persisted state")
                print("PASS SOA updates are serial-aware and no-op safe")
        print("PASS supported IN record writes")
        for unsupported_class in ("CH", "HS"):
            api(
                "POST",
                f"{zone_path}/records",
                {
                    "name": f"class-check.{zone}",
                    "rtype": "TXT",
                    "rclass": unsupported_class,
                    "ttl": 300,
                    "rdata": "class-check",
                },
                expected=400,
            )
        print("PASS non-IN classes rejected for the B0 zone profile")

        expect_rejected(
            "invalid IPv4 RDATA",
            f"{zone_path}/records",
            {"name": f"bad.{zone}", "rtype": "A", "rdata": "not-an-ip"},
        )
        expect_rejected(
            "relative MX exchange",
            f"{zone_path}/records",
            {"name": zone, "rtype": "MX", "rdata": "10 mail"},
        )
        expect_rejected(
            "record owner outside selected zone",
            f"{zone_path}/records",
            {"name": "outside.example.net.", "rtype": "A", "rdata": "192.0.2.1"},
        )
        expect_rejected(
            "negative TTL",
            f"{zone_path}/records",
            {"name": f"bad-ttl.{zone}", "rtype": "A", "rdata": "192.0.2.1", "ttl": -1},
        )
        expect_rejected(
            "RRset rejects an inconsistent TTL",
            f"{zone_path}/records",
            {
                "name": f"host.{zone}",
                "rtype": "A",
                "rdata": "192.0.2.11",
                "ttl": 301,
            },
            409,
        )
        expect_rejected(
            "duplicate detection compares canonical wire RDATA",
            f"{zone_path}/records",
            {
                "name": f"v6.{zone}",
                "rtype": "AAAA",
                "rdata": "2001:0db8:0:0::10",
                "ttl": 300,
            },
            409,
        )

        conflict = {"name": f"alias.{zone}", "rtype": "A", "rdata": "192.0.2.11"}
        expect_rejected("CNAME excludes active A at the same owner", f"{zone_path}/records", conflict, 409)
        expect_rejected(
            "one active CNAME target per owner",
            f"{zone_path}/records",
            {"name": f"alias.{zone}", "rtype": "CNAME", "rdata": f"other.{zone}"},
            409,
        )
        expect_accepted(
            "non-CNAME RRsets coexist at the same owner (NS + MX)",
            f"{zone_path}/records",
            {"name": zone, "rtype": "MX", "rdata": "20 backup.example.net.", "ttl": 300},
        )

        zone_state = api("PATCH", zone_path, {"active": True})
        if not zone_state["active"]:
            raise ConformanceFailure("complete zone did not become active")
        print("PASS complete zone activation")

        ns_records = [row for key, row in ids.items() if key.startswith("NS:@:")]
        if len(ns_records) != 1:
            raise ConformanceFailure("fixture must contain exactly one apex NS record")
        api("DELETE", f"{zone_path}/records/{ns_records[0]}", expected=409)
        print("PASS active zone retains its last active apex NS")

        expect_wire("authoritative A over UDP", f"host.{zone}", "A", ("aa", "192.0.2.10"))
        expect_wire("authoritative A over TCP", f"host.{zone}", "A", ("aa", "192.0.2.10"), "+tcp")
        expect_wire("CNAME answer", f"alias.{zone}", "CNAME", ("aa", f"host.{zone}"))
        expect_wire("TXT character-string answer", zone, "TXT", ("verification=value",))
        expect_wire("SRV target and port answer", f"_sip._tcp.{zone}", "SRV", ("5060", f"sip.example.net."))
        expect_wire("CAA issuer answer", zone, "CAA", ("issue", "letsencrypt.org"))
        expect_wire("SVCB service binding answer", f"bindings.{zone}", "SVCB", ("1 .", "alpn=", "port=443"))
        expect_wire("HTTPS service binding answer", f"web.{zone}", "HTTPS", ("1 .", "alpn=", "port=443"))
        expect_wire("HINFO host information answer", f"hostinfo.{zone}", "HINFO", ("x86_64", "Linux"))
        expect_wire("SSHFP host key fingerprint answer", f"sshfp.{zone}", "SSHFP", ("4 2", "ab" * 32))
        expect_wire("TLSA certificate association answer", f"_443._tcp.{zone}", "TLSA", ("3 1 1", "cd" * 32))
        expect_wire("SMIMEA certificate association answer", f"smimea.{zone}", "SMIMEA", ("3 1 2", "ef" * 64))
        expect_wire("NXDOMAIN includes authoritative SOA", f"absent.{zone}", "A", ("NXDOMAIN", "SOA"))
        expect_wire("NODATA includes authoritative SOA", f"host.{zone}", "AAAA", ("NOERROR", "SOA"))
        expect_wire("ANY returns RFC 8482 minimal HINFO", f"host.{zone}", "ANY", ("HINFO", "RFC8482"))
        expect_wire(
            "EDNS(0) with DO bit is accepted",
            f"host.{zone}",
            "A",
            ("OPT PSEUDOSECTION", "192.0.2.10"),
            "+dnssec",
            "+bufsize=1232",
        )
        expect_edns_extensions_are_ignored(f"host.{zone}")
        expect_wire("unsupported EDNS version returns BADVERS", f"host.{zone}", "A", ("BADVERS",), "+edns=1")
    except (ConformanceFailure, subprocess.SubprocessError, OSError) as error:
        print(f"FAIL {error}", file=sys.stderr)
        return 1
    finally:
        if zone_created:
            try:
                api("DELETE", zone_path, expected=204)
                print("CLEANUP temporary zone removed")
            except Exception as error:  # preserve the original test failure
                print(f"CLEANUP failed: {error}", file=sys.stderr)
    print("DNS API and wire conformance smoke suite: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

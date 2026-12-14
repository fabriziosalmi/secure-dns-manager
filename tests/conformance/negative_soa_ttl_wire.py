#!/usr/bin/env python3
"""Verify authoritative RFC 2308 negative SOA TTLs over DNS wire."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


API_URL = os.environ.get("RDNS_TEST_API_URL", "http://127.0.0.1:8080").rstrip("/")
DNS_HOST = os.environ.get("RDNS_TEST_DNS_HOST", "127.0.0.1")
DNS_PORT = os.environ.get("RDNS_TEST_DNS_PORT", "53")
TOKEN = os.environ.get("RDNS_API_TOKEN", "")


class CheckFailure(RuntimeError):
    pass


def api(method: str, path: str, body: dict | None = None, *, etag: str | None = None,
        expected: int = 200):
    headers = {"Accept": "application/json", "Authorization": f"Bearer {TOKEN}"}
    if etag is not None:
        headers["If-Match"] = etag
    data = None if body is None else json.dumps(body).encode()
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = Request(f"{API_URL}/api/v1{path}", data=data, headers=headers, method=method)
    try:
        with urlopen(request, timeout=8) as response:
            status, raw, response_etag = response.status, response.read(), response.headers.get("ETag")
    except HTTPError as error:
        status, raw, response_etag = error.code, error.read(), None
    except URLError as error:
        raise CheckFailure(f"management API unavailable: {error.reason}") from None
    if status != expected:
        raise CheckFailure(f"{method} {path}: expected HTTP {expected}, got {status}")
    return (json.loads(raw) if raw else None), response_etag


def dig(name: str, qtype: str, *flags: str) -> str:
    command = ["dig", "+time=2", "+tries=1", "+noall", "+comments", "+answer", "+authority",
               *flags, f"@{DNS_HOST}", "-p", DNS_PORT, name, qtype]
    result = subprocess.run(command, capture_output=True, text=True, timeout=8, check=True)
    return result.stdout


def check_response(label: str, output: str, *, rcode: str, section: str, ttl: int) -> None:
    if f"status: {rcode}" not in output:
        raise CheckFailure(f"{label}: expected {rcode}; dig output:\n{output}")
    flags = next((line for line in output.splitlines() if "flags:" in line), "")
    if " aa " not in f" {flags} ":
        raise CheckFailure(f"{label}: response is not authoritative; dig output:\n{output}")
    marker = f";; {section} SECTION:"
    if marker not in output:
        raise CheckFailure(f"{label}: missing {section} section; dig output:\n{output}")
    records = output.split(marker, 1)[1].split(";;", 1)[0].splitlines()
    soa_rows = [fields for line in records if (fields := line.split()) and len(fields) > 3
                and fields[3] == "SOA"]
    if len(soa_rows) != 1:
        raise CheckFailure(f"{label}: expected exactly one SOA in {section}; got {len(soa_rows)}; output:\n{output}")
    actual_ttl = int(soa_rows[0][1])
    if actual_ttl != ttl:
        raise CheckFailure(f"{label}: expected SOA TTL {ttl}, got {actual_ttl}; output:\n{output}")
    print(f"PASS {label}: {rcode}, AA, {section} SOA TTL {ttl}")


def check_soa_signature(label: str, output: str, *, section: str, ttl: int) -> None:
    marker = f";; {section} SECTION:"
    if marker not in output:
        raise CheckFailure(f"{label}: missing {section} section; dig output:\n{output}")
    records = output.split(marker, 1)[1].split(";;", 1)[0].splitlines()
    signatures = [fields for line in records if (fields := line.split()) and len(fields) > 4
                  and fields[3] == "RRSIG" and fields[4] == "SOA"]
    if len(signatures) != 1:
        raise CheckFailure(f"{label}: expected exactly one SOA RRSIG in {section}; got {len(signatures)}; output:\n{output}")
    actual_ttl = int(signatures[0][1])
    if actual_ttl != ttl:
        raise CheckFailure(f"{label}: expected SOA RRSIG TTL {ttl}, got {actual_ttl}; output:\n{output}")
    print(f"PASS {label}: {section} SOA RRSIG TTL {ttl}")


def main() -> int:
    if not TOKEN:
        print("Set RDNS_API_TOKEN in the environment.", file=sys.stderr)
        return 2
    if shutil.which("dig") is None:
        print("Install BIND utilities (dig) to run DNS-wire checks.", file=sys.stderr)
        return 2

    zone = f"negative-ttl-{secrets.token_hex(5)}.test."
    path = f"/zones/{zone.rstrip('.') }"
    created = False
    active = False
    etag = None
    try:
        row, etag = api("POST", "/zones", {
            "name": zone,
            "soa_mname": f"ns1.{zone}",
            "soa_rname": f"hostmaster.{zone}",
            "soa_serial": 1,
            "soa_refresh": 3600,
            "soa_retry": 900,
            "soa_expire": 604800,
            "soa_minimum": 300,
            "soa_ttl": 3600,
            "active": False,
        }, expected=201)
        if row["soa_minimum"] != 300 or row["soa_ttl"] != 3600:
            raise CheckFailure("API did not persist the deliberately mismatched SOA TTL/MINIMUM")
        created = True
        _, etag = api("POST", f"{path}/records", {
            "name": zone, "rtype": "NS", "rclass": "IN", "ttl": 3600,
            "rdata": f"ns1.{zone}", "active": True,
        }, etag=etag, expected=201)
        _, etag = api("POST", f"{path}/records", {
            "name": zone, "rtype": "RRSIG", "rclass": "IN", "ttl": 3600,
            "rdata": f"SOA 15 2 3600 20271028000000 20261028000000 12345 {zone} AQID",
            "active": True,
        }, etag=etag, expected=201)
        state, etag = api("PATCH", path, {"active": True}, etag=etag)
        active = state["active"]
        expected_serial = state["soa_serial"]

        deadline = time.monotonic() + 9
        while True:
            output = dig(zone, "SOA", "+norecurse")
            answer = output.split(";; ANSWER SECTION:", 1)[-1].split(";;", 1)[0]
            serial_ok = any((fields := line.split()) and len(fields) > 6
                            and fields[3] == "SOA" and fields[6] == str(expected_serial)
                            for line in answer.splitlines())
            if serial_ok and " aa " in f" {next((line for line in output.splitlines() if 'flags:' in line), '')} ":
                break
            if time.monotonic() >= deadline:
                raise CheckFailure(f"authoritative catalog did not publish SOA serial {expected_serial}; output:\n{output}")
            time.sleep(0.1)
        print(f"PASS authoritative catalog published SOA serial {expected_serial}")

        check_response("NXDOMAIN over UDP", dig(f"absent.{zone}", "A", "+norecurse"),
                       rcode="NXDOMAIN", section="AUTHORITY", ttl=300)
        check_response("NODATA over UDP", dig(zone, "AAAA", "+norecurse"),
                       rcode="NOERROR", section="AUTHORITY", ttl=300)
        check_response("NODATA over TCP", dig(zone, "AAAA", "+norecurse", "+tcp"),
                       rcode="NOERROR", section="AUTHORITY", ttl=300)
        signed_nxdomain = dig(f"absent.{zone}", "A", "+norecurse", "+dnssec")
        check_response("signed NXDOMAIN over UDP", signed_nxdomain,
                       rcode="NXDOMAIN", section="AUTHORITY", ttl=300)
        check_soa_signature("signed NXDOMAIN over UDP", signed_nxdomain,
                            section="AUTHORITY", ttl=300)
        signed_nodata = dig(zone, "AAAA", "+norecurse", "+dnssec")
        check_response("signed NODATA over UDP", signed_nodata,
                       rcode="NOERROR", section="AUTHORITY", ttl=300)
        check_soa_signature("signed NODATA over UDP", signed_nodata,
                            section="AUTHORITY", ttl=300)
        check_response("positive apex SOA over UDP", dig(zone, "SOA", "+norecurse"),
                       rcode="NOERROR", section="ANSWER", ttl=3600)
        signed_soa = dig(zone, "SOA", "+norecurse", "+dnssec")
        check_response("positive apex SOA with DO over UDP", signed_soa,
                       rcode="NOERROR", section="ANSWER", ttl=3600)
        check_soa_signature("positive apex SOA with DO over UDP", signed_soa,
                            section="ANSWER", ttl=3600)
    except (CheckFailure, subprocess.SubprocessError, OSError, ValueError, KeyError) as error:
        print(f"FAIL {error}", file=sys.stderr)
        return 1
    finally:
        if created:
            try:
                if active and etag:
                    _, etag = api("PATCH", path, {"active": False}, etag=etag)
                if etag:
                    api("DELETE", f"{path}?confirm={zone.rstrip('.')}", etag=etag, expected=204)
                print("CLEANUP temporary zone removed")
            except Exception as error:  # preserve the original gate result
                print(f"CLEANUP failed: {error}", file=sys.stderr)
    print("RFC 2308 negative SOA TTL wire gate: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

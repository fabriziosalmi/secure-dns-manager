#!/usr/bin/env python3
"""Generate/check the compact, pinned IANA data used by RFC 1035 WKS parsing."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "spec/iana/wks-registry.tsv"
MANIFEST = ROOT / "spec/iana/wks-manifest.json"
NS = "{http://www.iana.org/assignments}"
PROTOCOLS_URI = "https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xml"
SERVICES_URI = "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xml"
SAFE_SERVICE_NAME = re.compile(r"[A-Za-z0-9._+*/-]+\Z")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalized_snapshot(protocols_raw: bytes, services_raw: bytes) -> tuple[str, dict]:
    protocols_root = ET.fromstring(protocols_raw)
    services_root = ET.fromstring(services_raw)
    protocol_numbers: dict[str, set[int]] = defaultdict(set)
    protocol_names: dict[int, str] = {}

    protocol_registry = protocols_root.find(f"{NS}registry[@id='protocol-numbers-1']")
    if protocol_registry is None:
        raise ValueError("IANA Protocol Numbers registry not found")
    for item in protocol_registry.findall(f"{NS}record"):
        value = item.findtext(f"{NS}value", "").strip()
        name = item.findtext(f"{NS}name", "").strip()
        if not value.isdecimal() or not name:
            continue
        number = int(value)
        if not 0 <= number <= 255:
            raise ValueError(f"protocol number out of range: {value}")
        key = name.casefold()
        protocol_numbers[key].add(number)
        protocol_names[number] = name.casefold()

    protocols_updated = protocols_root.findtext(f"{NS}updated", "").strip()
    services_updated = services_root.findtext(f"{NS}updated", "").strip()
    if not protocols_updated or not services_updated:
        raise ValueError("IANA registry update date is missing")

    service_ports: dict[tuple[int, str], set[int]] = defaultdict(set)
    for item in services_root.iter(f"{NS}record"):
        name = item.findtext(f"{NS}name", "").strip()
        transport = item.findtext(f"{NS}protocol", "").strip().casefold()
        number_text = item.findtext(f"{NS}number", "").strip()
        if not name or transport not in {"tcp", "udp"} or not number_text.isdecimal():
            continue
        if not SAFE_SERVICE_NAME.fullmatch(name):
            raise ValueError(f"service name cannot be represented safely in a master file: {name!r}")
        number = int(number_text)
        if not 0 <= number <= 65535:
            raise ValueError(f"service port out of range: {number_text}")
        ip_protocols = protocol_numbers.get(transport, set())
        if len(ip_protocols) != 1:
            raise ValueError(f"IANA protocol name {transport!r} is missing or ambiguous")
        ip_protocol = next(iter(ip_protocols))
        service_ports[(ip_protocol, name.casefold())].add(number)

    rows = [f"P\t{code}\t{name}" for code, name in sorted(protocol_names.items())]
    for (ip_protocol, name), ports in sorted(service_ports.items()):
        # Duplicate IANA names for different ports are kept explicitly
        # ambiguous; the runtime must reject them rather than select silently.
        port = str(next(iter(ports))) if len(ports) == 1 else "!"
        rows.append(f"S\t{ip_protocol}\t{name}\t{port}")
    snapshot = "".join(row + "\n" for row in rows)
    manifest = {
        "protocol_numbers": {
            "source_uri": PROTOCOLS_URI,
            "registry_last_updated": protocols_updated,
            "source_sha256": sha256(protocols_raw),
            "record_count": len(protocol_names),
        },
        "service_names_port_numbers": {
            "source_uri": SERVICES_URI,
            "registry_last_updated": services_updated,
            "source_sha256": sha256(services_raw),
            "record_count": len(service_ports),
            "ambiguous_name_count": sum(len(ports) > 1 for ports in service_ports.values()),
        },
        "snapshot_file": REGISTRY.name,
        "snapshot_sha256": sha256(snapshot.encode()),
        "generator": "scripts/generate_wks_registry.py",
    }
    return snapshot, manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="write generated snapshots")
    parser.add_argument("--protocols-xml", type=Path, help="downloaded IANA Protocol Numbers XML")
    parser.add_argument("--services-xml", type=Path, help="downloaded IANA service/port XML")
    args = parser.parse_args()
    try:
        if args.write:
            if args.protocols_xml is None or args.services_xml is None:
                raise ValueError("--write requires --protocols-xml and --services-xml")
            snapshot, manifest = normalized_snapshot(
                args.protocols_xml.read_bytes(), args.services_xml.read_bytes()
            )
            REGISTRY.write_text(snapshot, encoding="utf-8")
            MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            print(
                "WKS IANA snapshots written "
                f"(protocols {manifest['protocol_numbers']['record_count']}, "
                f"service names {manifest['service_names_port_numbers']['record_count']}, "
                f"ambiguous {manifest['service_names_port_numbers']['ambiguous_name_count']}, "
                f"sha256 {manifest['snapshot_sha256']})"
            )
            return 0

        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        snapshot = REGISTRY.read_bytes()
        actual = sha256(snapshot)
        if manifest.get("snapshot_file") != REGISTRY.name or manifest.get("snapshot_sha256") != actual:
            raise ValueError("normalized WKS registry snapshot does not match its manifest")
        if not snapshot.endswith(b"\n"):
            raise ValueError("normalized WKS registry snapshot lacks a final newline")
        print(
            "WKS IANA snapshots: PASS "
            f"(protocols {manifest['protocol_numbers']['record_count']}, "
            f"service names {manifest['service_names_port_numbers']['record_count']}, "
            f"ambiguous {manifest['service_names_port_numbers']['ambiguous_name_count']}, "
            f"sha256 {actual})"
        )
        return 0
    except (OSError, KeyError, ValueError, ET.ParseError) as error:
        print(f"WKS IANA snapshot: ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

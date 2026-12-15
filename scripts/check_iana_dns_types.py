#!/usr/bin/env python3
"""Validate or regenerate the normalized RR TYPE view from the pinned IANA XML."""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
XML_PATH = ROOT / "spec/iana/dns-parameters.xml"
MANIFEST_PATH = ROOT / "spec/iana/manifest.json"
JSON_PATH = ROOT / "spec/iana/dns-rrtypes.json"
UI_TYPES_PATH = ROOT / "ui/src/lib/recordTypes.ts"
API_TYPES_PATH = ROOT / "src/auth/database.rs"
ZONE_TYPES_PATH = ROOT / "src/auth/zone_parser.rs"
WIRE_TYPES_PATH = ROOT / "src/protocol/record.rs"
WIRE_RDATA_PATH = ROOT / "src/protocol/rdata.rs"
CLI_TYPES_PATH = ROOT / "src/bin/rdns_admin.rs"
MCP_TYPES_PATH = ROOT / "mcp/rdns_mcp.py"
NS = "{http://www.iana.org/assignments}"
REGISTRY_ID = "dns-parameters-4"


def registry_document(xml_path: Path, manifest: dict) -> dict:
    raw = xml_path.read_bytes()
    actual_hash = hashlib.sha256(raw).hexdigest()
    if actual_hash != manifest["snapshot_sha256"]:
        raise ValueError(
            "pinned XML SHA-256 differs from manifest: "
            f"expected {manifest['snapshot_sha256']}, got {actual_hash}"
        )

    root = ET.fromstring(raw)
    updated = root.findtext(f"{NS}updated")
    if updated != manifest["registry_last_updated"]:
        raise ValueError(
            "registry updated date differs from manifest: "
            f"expected {manifest['registry_last_updated']}, got {updated}"
        )

    registry = root.find(f"{NS}registry[@id='{REGISTRY_ID}']")
    if registry is None:
        raise ValueError(f"IANA registry {REGISTRY_ID!r} not found")

    ranges = []
    for item in registry.findall(f"{NS}range"):
        ranges.append(
            {
                "value": item.findtext(f"{NS}value", "").strip(),
                "hex": item.findtext(f"{NS}hex", "").strip(),
                "registration_rule": " ".join(
                    item.findtext(f"{NS}registration_rule", "").split()
                ),
                "notes": [
                    " ".join(note.itertext()).strip()
                    for note in item.findall(f"{NS}note")
                ],
            }
        )

    records = []
    for item in registry.findall(f"{NS}record"):
        record = {
            "type": item.findtext(f"{NS}type", "").strip(),
            "value": item.findtext(f"{NS}value", "").strip(),
            "description": " ".join(
                "".join(item.find(f"{NS}description").itertext()).split()
            )
            if item.find(f"{NS}description") is not None
            else "",
            "references": sorted(
                xref.attrib.get("data", "")
                for xref in item.findall(f"{NS}xref")
                if xref.attrib.get("data")
            ),
            "registered": item.attrib.get("date", ""),
        }
        record["category"] = classify_category(record)
        record["lifecycle"] = classify_lifecycle(record)
        records.append(record)

    return {
        "source_uri": manifest["source_uri"],
        "retrieved_at": manifest["retrieved_at"],
        "registry_last_updated": updated,
        "source_sha256": actual_hash,
        "registry_id": REGISTRY_ID,
        "ranges": ranges,
        "records": records,
    }


def classify_category(record: dict) -> str:
    """Classify the protocol/code-space role without inferring product support."""
    name = record["type"].upper()
    value = record["value"]
    if "-" in value:
        if "UNASSIGNED" in name:
            return "unassigned"
        if "PRIVATE USE" in name:
            return "private_use"
        raise ValueError(f"unrecognized IANA range row: {record}")
    if not value.isdigit():
        raise ValueError(f"unrecognized IANA type code: {record}")
    code = int(value)
    if code in (0, 65535):
        return "reserved"
    if code == 41:
        return "pseudo_type"
    if code == 128 or name in {"TKEY", "TSIG"}:
        return "meta_type"
    if 251 <= code <= 255:
        return "query_type"
    if 128 <= code <= 255:
        return "query_or_meta_type"
    if 61440 <= code <= 65279:
        return "reserved_future_use"
    if 65280 <= code <= 65534:
        return "private_use"
    return "assigned_data_type"


def classify_lifecycle(record: dict) -> str:
    """Extract lifecycle status explicitly stated in IANA/RFC metadata."""
    name = record["type"].upper()
    description = record["description"].upper()
    if name == "SPF":
        return "not_recommended"
    if "OBSOLETE" in description:
        return "obsolete"
    if "DEPRECATED" in description:
        return "deprecated"
    if "TEMPORARY" in description:
        return "temporary"
    if "EXPERIMENTAL" in description:
        return "experimental"
    return "no_lifecycle_flag"


def validate_registry_classification(document: dict) -> tuple[dict[str, int], dict[str, int]]:
    """Require complete, reproducible categories and pin exceptional rows."""
    category_counts: dict[str, int] = {}
    lifecycle_counts: dict[str, int] = {}
    codes: dict[int, str] = {}
    for record in document["records"]:
        expected_category = classify_category(record)
        expected_lifecycle = classify_lifecycle(record)
        if record.get("category") != expected_category:
            raise ValueError(
                f"IANA category mismatch for {record['type']} ({record['value']}): "
                f"{record.get('category')!r} != {expected_category!r}"
            )
        if record.get("lifecycle") != expected_lifecycle:
            raise ValueError(
                f"IANA lifecycle mismatch for {record['type']} ({record['value']}): "
                f"{record.get('lifecycle')!r} != {expected_lifecycle!r}"
            )
        if record["value"].isdigit():
            code = int(record["value"])
            if code in codes:
                raise ValueError(
                    f"duplicate IANA type code {code}: {codes[code]} and {record['type']}"
                )
            codes[code] = record["type"]
        category_counts[expected_category] = category_counts.get(expected_category, 0) + 1
        lifecycle_counts[expected_lifecycle] = lifecycle_counts.get(expected_lifecycle, 0) + 1

    required = {
        ("MD", "lifecycle"): "obsolete",
        ("NSAP", "lifecycle"): "deprecated",
        ("DELEGPARAM", "lifecycle"): "temporary",
        ("DELEG", "lifecycle"): "temporary",
        ("SPF", "lifecycle"): "not_recommended",
        ("MAILA", "category"): "query_type",
        ("NXNAME", "category"): "meta_type",
        ("TKEY", "category"): "meta_type",
        ("TSIG", "category"): "meta_type",
        ("AXFR", "category"): "query_type",
        ("OPT", "category"): "pseudo_type",
        ("DLV", "lifecycle"): "obsolete",
        ("65280-65534", "category"): "private_use",
        ("71-98", "category"): "unassigned",
        ("61441-65279", "category"): "unassigned",
    }
    for (name, field), expected in required.items():
        record = next(
            (
                item
                for item in document["records"]
                if item["type"] == name or item["value"] == name
            ),
            None,
        )
        actual = record[field] if record else None
        if actual != expected:
            raise ValueError(
                f"IANA {field} sentinel {name} must be {expected}, "
                f"got {actual!r}"
            )
    return category_counts, lifecycle_counts


def serialized(document: dict) -> str:
    return json.dumps(document, ensure_ascii=False, indent=2) + "\n"


def validate_implemented_type_mappings(document: dict) -> int:
    """Check advertised types across each statically inspectable source path.

    Runtime parity remains the responsibility of tests/parity/run.sh; this
    source check catches accidental name/code mapping drift before those tests.
    """
    ui_source = UI_TYPES_PATH.read_text(encoding="utf-8")
    api_source = API_TYPES_PATH.read_text(encoding="utf-8")
    zone_source = ZONE_TYPES_PATH.read_text(encoding="utf-8")
    wire_source = WIRE_TYPES_PATH.read_text(encoding="utf-8")
    rdata_source = WIRE_RDATA_PATH.read_text(encoding="utf-8")
    cli_source = CLI_TYPES_PATH.read_text(encoding="utf-8")
    mcp_source = MCP_TYPES_PATH.read_text(encoding="utf-8")
    type_list = re.search(
        r"const\s+RECORD_TYPES\s*=\s*\[(.*?)\]\s*as const",
        ui_source,
        re.DOTALL,
    )
    type_codes = re.search(
        r"const\s+dnssecTypeCodes\s*:\s*Record<string,\s*number>\s*=\s*\{(.*?)\};",
        ui_source,
        re.DOTALL,
    )
    if type_list is None or type_codes is None:
        raise ValueError("UI record-type list or numeric code map was not found")
    ui_types = re.findall(r"'([A-Z][A-Z0-9-]*)'", type_list.group(1))
    ui_codes = {
        name: int(code)
        for name, code in re.findall(r"\b([A-Z][A-Z0-9-]*)\s*:\s*(\d+)", type_codes.group(1))
    }
    db_mappings = _named_record_type_mappings(api_source, "Ok")
    master_mappings = _named_record_type_mappings(zone_source, "Some")
    type_from_code = _rust_item(wire_source, "impl From<u16> for RecordType")
    type_to_code = _rust_item(wire_source, "impl From<RecordType> for u16")
    variant_to_code = {
        variant: int(code)
        for variant, code in re.findall(
            r"RecordType::([A-Z][A-Z0-9_]*)\s*=>\s*(\d+)", type_to_code
        )
    }
    code_to_variant = {
        int(code): variant
        for code, variant in re.findall(
            r"(\d+)\s*=>\s*Self::([A-Z][A-Z0-9_]*)", type_from_code
        )
    }
    iana_by_name = {
        record["type"]: int(record["value"])
        for record in document["records"]
        if record["type"] and record["value"].isdigit()
    }
    errors = []
    if len(ui_types) != len(set(ui_types)):
        errors.append("UI record-type list contains duplicate names")
    for name in ui_types:
        if name not in ui_codes:
            errors.append(f"UI type {name} has no numeric code mapping")
        if name not in iana_by_name:
            errors.append(f"UI type {name} is absent from the pinned IANA registry")
        elif ui_codes.get(name) != iana_by_name[name]:
            errors.append(
                f"{name} code mismatch: UI={ui_codes.get(name)}, IANA={iana_by_name[name]}"
            )

        expected_code = ui_codes.get(name)
        for layer, mappings in (("PostgreSQL loader", db_mappings), ("master-file parser", master_mappings)):
            mapping = mappings.get(name)
            if mapping is None:
                errors.append(f"UI type {name} has no {layer} mnemonic mapping")
                continue
            variant, opaque_code = mapping
            actual_code = opaque_code if opaque_code is not None else variant_to_code.get(variant)
            if actual_code is None:
                errors.append(f"{layer} mapping for {name} has no wire type-code mapping")
            elif expected_code is not None and actual_code != expected_code:
                errors.append(
                    f"{layer} code mismatch for {name}: {actual_code} != UI/IANA {expected_code}"
                )

        db_mapping = db_mappings.get(name)
        if db_mapping is not None:
            variant, opaque_code = db_mapping
            if opaque_code is None and expected_code is not None:
                if code_to_variant.get(expected_code) != variant:
                    errors.append(
                        f"wire decoder does not map IANA code {expected_code} to {variant} ({name})"
                    )
                if variant_to_code.get(variant) != expected_code:
                    errors.append(
                        f"wire encoder does not map {variant} ({name}) to IANA code {expected_code}"
                    )

    input_specs = re.search(r"export const RECORD_INPUTS[^=]*=\s*\{(.*?)\n\};", ui_source, re.DOTALL)
    input_types = set(re.findall(r"^\s{2}([A-Z][A-Z0-9]*):\s*\{", input_specs.group(1), re.MULTILINE)) if input_specs else set()
    if input_specs is None:
        errors.append("UI per-type input specification map was not found")
    for name in ui_types:
        if name not in input_types:
            errors.append(f"UI type {name} has no type-specific input specification")
    for name in sorted(input_types - set(ui_types)):
        errors.append(f"UI input specification exists for unadvertised type {name}")

    if 'strip_prefix("TYPE")' not in zone_source or 'starts_with("TYPE")' not in api_source:
        errors.append("master-file/API parsers do not expose RFC 3597 TYPE#### handling")
    if "type_code: u16::from(rtype)" not in rdata_source or "Self::Raw { type_code, data }" not in rdata_source:
        errors.append("wire RDATA codec does not expose the opaque RFC 3597 path")
    for body in ("RecordCreateBody", "RecordUpdateBody"):
        if not re.search(rf"struct {body}\s*\{{[^}}]*rtype:[^}}]*rdata:", cli_source, re.DOTALL):
            errors.append(f"CLI {body} does not carry both rtype and rdata")
    if not re.search(r"parse_rtype\(&row\.rtype\).*?parse_rdata_str\(rtype, &row\.rdata\)", api_source, re.DOTALL):
        errors.append("PostgreSQL row loader does not parse both type and RDATA")
    for tool in ("dns_create_record", "dns_update_record"):
        line = next((line for line in mcp_source.splitlines() if f'"name": "{tool}"' in line), "")
        if '"rtype": STRING' not in line or '"rdata": STRING' not in line:
            errors.append(f"MCP {tool} schema does not carry both rtype and rdata")
    if errors:
        raise ValueError("UI/API/IANA mapping mismatch:\n- " + "\n- ".join(errors))
    return len(ui_types)


def _named_record_type_mappings(source: str, result_wrapper: str) -> dict[str, tuple[str, int | None]]:
    """Extract `"NAME" => Ok/Some(RecordType::VARIANT|Unknown(code))` arms."""
    pattern = (
        rf'"([A-Z][A-Z0-9-]*)"\s*=>\s*{result_wrapper}'
        r'\(RecordType::([A-Z][A-Z0-9_]*|Unknown\((\d+)\))\)'
    )
    mappings = {}
    for name, target, opaque_code in re.findall(pattern, source):
        if target.startswith("Unknown("):
            mappings[name] = ("Unknown", int(opaque_code))
        else:
            mappings[name] = (target, None)
    return mappings


def _rust_item(source: str, signature: str) -> str:
    """Return one balanced-brace Rust item by its unique signature."""
    start = source.find(signature)
    if start < 0:
        raise ValueError(f"Rust mapping item not found: {signature}")
    opening = source.find("{", start)
    if opening < 0:
        raise ValueError(f"Rust mapping item has no body: {signature}")
    depth = 0
    for index in range(opening, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[start : index + 1]
    raise ValueError(f"Rust mapping item has unbalanced braces: {signature}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write",
        action="store_true",
        help="regenerate dns-rrtypes.json from the local pinned XML",
    )
    args = parser.parse_args()
    try:
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        generated = serialized(registry_document(XML_PATH, manifest))
    except (OSError, KeyError, ValueError, ET.ParseError) as error:
        print(f"IANA DNS TYPE inventory: ERROR: {error}", file=sys.stderr)
        return 1

    if args.write:
        JSON_PATH.write_text(generated, encoding="utf-8")
        print(f"wrote {JSON_PATH.relative_to(ROOT)}")
        return 0

    actual = JSON_PATH.read_text(encoding="utf-8") if JSON_PATH.exists() else ""
    if actual != generated:
        diff = difflib.unified_diff(
            actual.splitlines(keepends=True),
            generated.splitlines(keepends=True),
            fromfile=str(JSON_PATH.relative_to(ROOT)),
            tofile="generated-from-pinned-IANA-XML",
        )
        sys.stderr.writelines(diff)
        print(
            "IANA DNS TYPE inventory: STALE; review the diff and regenerate with --write",
            file=sys.stderr,
        )
        return 1

    document = json.loads(generated)
    try:
        category_counts, lifecycle_counts = validate_registry_classification(document)
        ui_type_count = validate_implemented_type_mappings(document)
    except (OSError, ValueError) as error:
        print(f"IANA DNS TYPE inventory: ERROR: {error}", file=sys.stderr)
        return 1
    print(
        "IANA DNS TYPE inventory: PASS "
        f"(registry updated {document['registry_last_updated']}, "
        f"{len(document['records'])} entries; {ui_type_count} advertised types match UI inputs, "
        "API/PostgreSQL, Rust wire maps, master-file parser, CLI and MCP payload paths; "
        f"code categories {category_counts}; lifecycles {lifecycle_counts}; "
        f"SHA-256 {document['source_sha256']})"
    )
    print(
        "PASS RR-001 pinned IANA DNS RRTYPE snapshot matches manifest SHA-256 and all product surfaces"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

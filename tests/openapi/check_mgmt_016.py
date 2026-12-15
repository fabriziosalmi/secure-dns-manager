#!/usr/bin/env python3
"""Check the MGMT-016 OpenAPI fragment against the Rust and UI contracts."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
contract = json.loads((ROOT / "spec/openapi/mgmt-016-zone-export.openapi.json").read_text())
api_source = (ROOT / "src/api.rs").read_text()
zones_source = (ROOT / "src/api/zones.rs").read_text()
models_source = (ROOT / "src/api/models.rs").read_text()
ui_export_source = (ROOT / "ui/src/lib/zoneExport.ts").read_text()
mcp_source = (ROOT / "mcp/rdns_mcp.py").read_text()

path = "/api/v1/zones/{zone}/export"
assert contract["openapi"] == "3.1.0"
assert "not the complete API-001 document" in contract["info"]["description"]
operation = contract["paths"][path]["get"]
assert operation["operationId"] == "exportZone"
assert operation["x-catalog-id"] == "MGMT-016"
assert operation["security"] == [{"bearerAuth": []}]
assert operation["x-idempotency"] == "safe-read"
assert {"200", "400", "401", "404", "413", "503"} == set(operation["responses"])
assert operation["responses"]["200"]["headers"]["ETag"]["required"] is True
assert "1 MiB" in operation["x-resource-limit"]
assert f'"{path}"' in api_source and "get(zones::export_zone)" in api_source
assert "auth::authorize" in api_source
assert re.search(r"MAX_ZONE_EXPORT_BYTES:\s+usize\s*=\s*1024\s*\*\s*1024", zones_source)
assert "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY" in zones_source
assert "ORDER BY lower(name) COLLATE \"C\", name COLLATE \"C\"" in zones_source
assert "serde_json::to_vec(&document)" in zones_source and "bytes.len() > MAX_ZONE_EXPORT_BYTES" in zones_source
assert "dns_export_zone" in mcp_source

expected = {
    "ZoneExportDocument": {"format", "version", "exported_at", "zone", "records"},
    "ZoneMetadata": {"name", "active", "soa"},
    "Soa": {"mname", "rname", "serial", "refresh", "retry", "expire", "minimum", "ttl"},
    "ZoneRecord": {"name", "rtype", "rtype_code", "rclass", "ttl", "rdata", "active"},
}
for schema_name, required in expected.items():
    schema = contract["components"]["schemas"][schema_name]
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == required

for type_name, fields in {
    "ZoneExportDocument": expected["ZoneExportDocument"],
    "ZoneExportMetadata": expected["ZoneMetadata"],
    "ZoneExportSoa": expected["Soa"],
    "ZoneExportRecord": expected["ZoneRecord"],
}.items():
    match = re.search(rf"struct {type_name}\s*\{{([^}}]+)\}}", models_source)
    assert match is not None, type_name
    source_fields = set(re.findall(r"pub\(super\)\s+(\w+)\s*:", match.group(1)))
    assert source_fields == fields, (type_name, source_fields)

for marker in ('format: \'secure-dns-manager.zone-export\'', "version: 1", "exported_at: string", "records:"):
    assert marker in ui_export_source, marker

print("PASS MGMT-016 OpenAPI, JSON v1 shape, authentication route, snapshot transaction, order and size bound")

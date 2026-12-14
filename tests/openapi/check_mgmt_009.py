#!/usr/bin/env python3
"""Check the reviewed MGMT-009 OpenAPI fragment against its Rust route."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
contract = json.loads((ROOT / "spec/openapi/mgmt-009-record-read.openapi.json").read_text())
api_source = (ROOT / "src/api.rs").read_text()
record_source = (ROOT / "src/api/records.rs").read_text()
models_source = (ROOT / "src/api/models.rs").read_text()

path = "/api/v1/zones/{zone}/records/{record_id}"
assert contract["openapi"] == "3.1.0"
assert "not the complete API-001 document" in contract["info"]["description"]
route = contract["paths"][path]
operation = route["get"]
assert operation["operationId"] == "getZoneRecord"
assert operation["x-catalog-id"] == "MGMT-009"
assert operation["security"] == [{"bearerAuth": []}]
assert operation["x-idempotency"] == "safe-read"
assert "64" in operation["x-resource-limit"]
assert {item["name"] for item in route["parameters"]} == {"zone", "record_id"}
assert route["parameters"][1]["schema"]["minimum"] == 1
assert set(operation["responses"]) == {"200", "400", "401", "404", "503"}
assert operation["responses"]["200"]["headers"]["ETag"]["required"] is True
overloaded = contract["components"]["responses"]["Overloaded"]
assert overloaded["headers"]["Retry-After"]["required"] is True
assert "content" not in overloaded
record = contract["components"]["schemas"]["Record"]
assert set(record["required"]) == {
    "id", "zone_id", "name", "rtype", "rclass", "ttl", "rdata", "active"
}
record_dto = re.search(r"struct RecordDto\s*\{([^}]+)\}", models_source)
assert record_dto is not None
source_fields = set(re.findall(r"pub\(super\)\s+(\w+)\s*:", record_dto.group(1)))
assert set(record["required"]) == source_fields
assert record["properties"]["rclass"]["const"] == "IN"
assert record["properties"]["ttl"]["maximum"] == 2**31 - 1
assert "requestBody" not in operation
assert re.search(r'MAX_API_INFLIGHT_REQUESTS:\s+usize\s*=\s*64', api_source)
assert f'"{path}"' in api_source and "get(records::get_record)" in api_source
assert "auth::authorize" in api_source
assert 'HeaderValue::from_static("1")' in api_source
assert "FOR SHARE" in record_source

print("PASS MGMT-009 OpenAPI schema, auth/errors/limits and Rust route compatibility")

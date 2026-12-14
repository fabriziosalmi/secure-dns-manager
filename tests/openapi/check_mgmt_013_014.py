#!/usr/bin/env python3
"""Static contract checks for canonical JSON import preview/apply surfaces."""

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SPEC = json.loads((ROOT / "spec/openapi/mgmt-013-014-import.openapi.json").read_text())
API = (ROOT / "src/api.rs").read_text()
IMPORTS = (ROOT / "src/api/imports.rs").read_text()
CLI = (ROOT / "src/bin/rdns_admin.rs").read_text()
MCP = (ROOT / "mcp/rdns_mcp.py").read_text()
UI = (ROOT / "ui/src/pages/Import.tsx").read_text()
ROUTES = SPEC["paths"]
SCHEMAS = SPEC["components"]["schemas"]

assert set(ROUTES) == {"/imports/validate", "/imports"}
assert ROUTES["/imports/validate"]["post"]["operationId"] == "validateZoneImport"
assert ROUTES["/imports"]["post"]["operationId"] == "applyZoneImport"
assert "additionalProperties" in SCHEMAS["ZoneImportDocument"] and SCHEMAS["ZoneImportDocument"]["additionalProperties"] is False
assert SCHEMAS["ZoneImportDocument"]["properties"]["records"]["maxItems"] == 10000
assert {"create", "replace"} == set(SPEC["components"]["parameters"]["ImportMode"]["schema"]["enum"])
assert '"/api/v1/imports/validate"' in API and '"/api/v1/imports"' in API
assert "REPEATABLE READ, READ ONLY" in IMPORTS
assert "FOR UPDATE" in IMPORTS and 'get("x-import-plan")' in IMPORTS
assert "IF_NONE_MATCH" in IMPORTS and "require_match(headers" in IMPORTS
assert "MAX_IMPORT_RECORDS: usize = 10_000" in IMPORTS
assert "ZoneCommand::Import" in CLI and '"x-import-plan"' in CLI
assert '"dns_validate_import"' in MCP and '"dns_start_import"' in MCP
assert "/imports/validate?mode=" in UI and "X-Import-Plan" in UI and "If-Match" in UI
assert "validate.mutate()" in UI and "apply.mutate()" in UI
print("PASS MGMT-013/014 OpenAPI, JSON v1 cap, preview/apply routes, ETag and all adapters")

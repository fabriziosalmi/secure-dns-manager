#!/usr/bin/env python3
"""Check the MGMT-001 capabilities contract against its Rust route and adapters."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
contract = json.loads((ROOT / "spec/openapi/mgmt-001-capabilities.openapi.json").read_text())
api_source = (ROOT / "src/api.rs").read_text()
capabilities_source = (ROOT / "src/api/capabilities.rs").read_text()
cli_source = (ROOT / "src/bin/rdns_admin.rs").read_text()
mcp_source = (ROOT / "mcp/rdns_mcp.py").read_text()

path = "/api/v1/capabilities"
operation = contract["paths"][path]["get"]
assert contract["openapi"] == "3.1.0"
assert operation["operationId"] == "getCapabilities"
assert operation["x-catalog-id"] == "MGMT-001"
assert operation["security"] == [{"bearerAuth": []}]
assert operation["x-idempotency"] == "safe-read"
assert set(operation["responses"]) == {"200", "401", "503"}
capabilities = contract["components"]["schemas"]["Capabilities"]
assert set(capabilities["required"]) == {"schema_version", "server_version", "api_schema_version", "mode", "transports"}
assert set(capabilities["properties"]["transports"]["required"]) == {"udp", "tcp", "dot", "doh", "doq"}
direction = contract["components"]["schemas"]["Direction"]
assert set(direction["required"]) == {"implementation", "state"}
assert set(direction["properties"]["implementation"]["enum"]) == {"implemented", "partially_supported", "unsupported"}
assert set(direction["properties"]["state"]["enum"]) == {"enabled", "disabled"}
assert f'"{path}"' in api_source and "get(capabilities::get)" in api_source
reported = set(re.findall(r'\b(?:listener|upstream)\(\s*"(\w+)"', capabilities_source))
assert "implemented" in reported
assert reported <= set(direction["properties"]["implementation"]["enum"])
assert "server_version" in capabilities_source
assert "Capabilities" in cli_source and path in cli_source
assert '"dns_capabilities"' in mcp_source and path in mcp_source

print("PASS MGMT-001 OpenAPI schema, authenticated route, transport state and REST/CLI/MCP adapters")

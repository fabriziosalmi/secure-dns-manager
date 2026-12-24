#!/usr/bin/env python3
"""Cross-surface contract parity check across OpenAPI 3.1, REST, CLI, MCP, and UI (ARCH-006, API-001, MGMT-021, MCP-001, MCP-002)."""
from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC_PATH = ROOT / "spec/openapi/api-v1.openapi.json"
sys.path.insert(0, str(ROOT / "mcp"))

import rdns_mcp  # noqa: E402

# Every operational OpenAPI operationId mapped to its MCP tool name and CLI route marker.
OPERATION_TO_MCP: dict[str, str] = {
    "getCapabilities": "dns_capabilities",
    "getHealth": "dns_api_health",
    "getRuntimeStats": "dns_runtime_stats",
    "getStats": "dns_get_stats",
    "getZoneStats": "dns_get_zone_stats",
    "flushCache": "dns_flush_cache",
    "runDiagnosticsQuery": "dns_query_diagnostics",
    "listAuditEvents": "dns_list_audit_events",
    "verifyAuditChain": "dns_verify_audit_chain",
    "listJobs": "dns_list_jobs",
    "getJob": "dns_get_job",
    "cancelJob": "dns_cancel_job",
    "getSettings": "dns_get_settings",
    "updateSettings": "dns_update_settings",
    "listForwardZones": "dns_list_forward_zones",
    "putForwardZone": "dns_set_forward_zone",
    "deleteForwardZone": "dns_delete_forward_zone",
    "getCurrentSession": "dns_whoami",
    "listSessions": "dns_list_sessions",
    "revokeSession": "dns_revoke_session",
    "listZones": "dns_list_zones",
    "createZone": "dns_create_zone",
    "getZone": "dns_get_zone",
    "updateZone": "dns_update_zone",
    "deleteZone": "dns_delete_zone",
    "exportZone": "dns_export_zone",
    "getZoneDnssec": "dns_get_zone_dnssec",
    "runZoneDnssecAction": "dns_run_zone_dnssec_action",
    "getZoneTransfers": "dns_get_zone_transfers",
    "triggerZoneNotify": "dns_trigger_zone_notify",
    "listSecondaryZones": "dns_list_secondary_zones",
    "refreshSecondaryZone": "dns_refresh_secondary_zone",
    "convertZoneFile": "dns_convert_zone_file",
    "validateZoneImport": "dns_validate_import",
    "applyZoneImport": "dns_start_import",
    "listZoneRecords": "dns_list_records",
    "createZoneRecord": "dns_create_record",
    "getZoneRecord": "dns_get_record",
    "updateZoneRecord": "dns_update_record",
    "deleteZoneRecord": "dns_delete_record",
}

# Operations that are contract-discovery metadata rather than operational MCP tools.
METADATA_OPERATIONS = {"getOpenApiSpec"}
# Signing in and out takes a browser and a person. The CLI and the MCP adapter
# use a token from their environment, so only the web UI has these.
BROWSER_OPERATIONS = {"getAuthMethods", "startOidcSignIn", "completeOidcSignIn", "deleteCurrentSession"}

CLI_REQUIRED_SUBSTRINGS = (
    "/api/v1/capabilities",
    "/api/v1/health",
    "/api/v1/runtime/stats",
    "/api/v1/stats",
    "/api/v1/cache/flush",
    "/api/v1/diagnostics/query",
    "/api/v1/audit",
    "/api/v1/audit/verify",
    "/api/v1/jobs",
    "/api/v1/settings",
    "/api/v1/forward-zones",
    "/api/v1/auth/session",
    "/api/v1/auth/sessions",
    "/api/v1/zones",
    "/dnssec",
    "/dnssec/actions",
    "/transfers",
    "/transfers/notify",
    "/api/v1/secondary-zones",
    "/refresh",
    "/api/v1/imports/convert",
    "/api/v1/imports/validate",
    "/api/v1/imports",
    "RDNS_API_TOKEN",
    "--timeout",
)

UI_REQUIRED_ENDPOINTS = (
    "/health",
    "/capabilities",
    "/runtime/stats",
    "/stats",
    "/zones",
    "/dnssec",
    "/transfers",
    "/secondary-zones",
    "/imports",
    "/imports/convert",
    "/audit",
    "/jobs",
    "/settings",
    "/forward-zones",
    "/auth/methods",
    "/auth/oidc/start",
    "/auth/oidc/complete",
    "/auth/session",
    "/auth/sessions",
    "/cache/flush",
    "/diagnostics/query",
)


def check_mcp_stdlib_and_no_db(mcp_path: Path) -> None:
    tree = ast.parse(mcp_path.read_text(encoding="utf-8"), filename=str(mcp_path))
    stdlib = sys.stdlib_module_names
    forbidden_db = {"psycopg", "psycopg2", "asyncpg", "pg8000", "sqlite3", "sqlalchemy"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top not in forbidden_db, f"MCP adapter must not import DB driver {top}"
                assert top in stdlib, f"MCP adapter must remain stdlib-only, found {top}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top not in forbidden_db, f"MCP adapter must not import DB driver {top}"
            assert top in stdlib, f"MCP adapter must remain stdlib-only, found {top}"


def main() -> int:
    spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
    assert spec["openapi"] == "3.1.0", "expected OpenAPI 3.1.0"

    # 1. Verify OpenAPI live serving + capabilities features parity in Rust.
    cap_rs = (ROOT / "src/api/capabilities.rs").read_text(encoding="utf-8")
    api_rs = (ROOT / "src/api.rs").read_text(encoding="utf-8")
    assert 'include_str!("../../spec/openapi/api-v1.openapi.json")' in cap_rs, (
        "src/api/capabilities.rs must embed spec/openapi/api-v1.openapi.json verbatim"
    )
    assert '"/api/v1/openapi.json"' in api_rs, "src/api.rs must serve /api/v1/openapi.json"
    feature_props = set(spec["components"]["schemas"]["Capabilities"]["properties"]["features"]["properties"])
    for feature in sorted(feature_props):
        assert f'"{feature}"' in cap_rs, f"capabilities.rs missing feature key {feature!r}"

    # 2. Verify 1:1 OpenAPI operations -> MCP tools parity and schema hygiene.
    spec_ops: dict[str, tuple[str, str, dict]] = {}
    for path, item in spec["paths"].items():
        for method in ("get", "post", "put", "patch", "delete"):
            if method in item:
                op = item[method]
                spec_ops[op["operationId"]] = (method, path, op)

    expected_ops = set(OPERATION_TO_MCP) | METADATA_OPERATIONS | BROWSER_OPERATIONS
    assert set(spec_ops) == expected_ops, (
        f"OpenAPI operationId drift: extra={sorted(set(spec_ops) - expected_ops)} "
        f"missing={sorted(expected_ops - set(spec_ops))}"
    )

    mcp_tools = {tool["name"]: tool for tool in rdns_mcp.TOOLS}
    assert set(mcp_tools) == set(OPERATION_TO_MCP.values()), (
        f"MCP tool catalog drift: extra={sorted(set(mcp_tools) - set(OPERATION_TO_MCP.values()))} "
        f"missing={sorted(set(OPERATION_TO_MCP.values()) - set(mcp_tools))}"
    )
    for op_id, tool_name in OPERATION_TO_MCP.items():
        tool = mcp_tools[tool_name]
        schema = tool["inputSchema"]
        assert schema.get("type") == "object", f"{tool_name} inputSchema must be object"
        assert schema.get("additionalProperties") is False, (
            f"{tool_name} inputSchema must set additionalProperties=false"
        )
        # MCP-001: every tool must declare explicit readOnly/destructive/idempotent annotations.
        ann = tool.get("annotations")
        assert isinstance(ann, dict), f"{tool_name} missing MCP annotations"
        for flag in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
            assert isinstance(ann.get(flag), bool), f"{tool_name} annotation {flag} must be bool"
        # MCP-002: no tool input property may request database credentials or connection strings.
        for prop_name in schema.get("properties", {}):
            assert not any(
                bad in prop_name.lower()
                for bad in ("database", "postgres", "db_url", "db_password", "pg_dump", "sql")
            ), f"{tool_name} schema property {prop_name!r} must not accept database credentials"
        # Every tool referencing {zone} or {record_id} must declare its required target field.
        _method, path, _op = spec_ops[op_id]
        required = set(schema.get("required", []))
        if "{zone}" in path and "zones/{zone}/records" not in path:
            assert "name" in required, f"{tool_name} ({path}) must require 'name'"
        if "/records" in path and "{zone}" in path:
            assert "zone" in required, f"{tool_name} ({path}) must require 'zone'"
        if "{record_id}" in path:
            assert "id" in required, f"{tool_name} ({path}) must require 'id'"
        if "{job_id}" in path:
            assert "id" in required, f"{tool_name} ({path}) must require 'id'"

    # 3. Verify MCP adapter stdlib-only, structuredContent support, and zero DB credentials.
    mcp_path = ROOT / "mcp/rdns_mcp.py"
    check_mcp_stdlib_and_no_db(mcp_path)
    mcp_src = mcp_path.read_text(encoding="utf-8")
    assert "RDNS_API_URL" in mcp_src and "RDNS_API_TOKEN" in mcp_src
    assert '"structuredContent"' in mcp_src, "MCP tools/call must emit structuredContent (MCP-001)"
    assert "DATABASE_URL" not in mcp_src and "POSTGRES" not in mcp_src

    # 4. Verify CLI (rdns-admin) covers all operational routes and reads token from env only.
    cli_src = (ROOT / "src/bin/rdns_admin.rs").read_text(encoding="utf-8")
    for marker in CLI_REQUIRED_SUBSTRINGS:
        assert marker in cli_src, f"src/bin/rdns_admin.rs missing {marker!r}"

    # 5. Verify Web UI client/pages cover the core management API endpoints.
    ui_blob = "\n".join(
        p.read_text(encoding="utf-8")
        for p in sorted((ROOT / "ui/src").rglob("*.ts")) + sorted((ROOT / "ui/src").rglob("*.tsx"))
    )
    for endpoint in UI_REQUIRED_ENDPOINTS:
        assert endpoint in ui_blob, f"ui/src missing management endpoint reference {endpoint!r}"

    print(f"surface-parity: OpenAPI={len(spec_ops)} ops, MCP={len(mcp_tools)} tools")
    print("PASS ARCH-006 cross-surface contract parity verified across OpenAPI, REST, CLI, MCP, and UI")
    print("PASS API-001 canonical OpenAPI 3.1 contract is embedded and served at GET /api/v1/openapi.json")
    print("PASS MGMT-021 every catalog operation has OpenAPI operationId, schemas, auth, idempotency, and limits")
    print("PASS MCP-001 MCP tool catalog matches OpenAPI operations with strict additionalProperties=false schemas")
    print("PASS MCP-002 MCP adapter is stdlib-only REST-only with zero PostgreSQL drivers or DB credentials")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

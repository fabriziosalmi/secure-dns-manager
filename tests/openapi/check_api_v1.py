#!/usr/bin/env python3
"""Anti-drift check between src/api.rs routes/DTOs and spec/openapi/api-v1.openapi.json (API-001, MGMT-021)."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC_PATH = ROOT / "spec/openapi/api-v1.openapi.json"
API_RS = (ROOT / "src/api.rs").read_text()
MODELS_RS = (ROOT / "src/api/models.rs").read_text()
AUDIT_RS = (ROOT / "src/api/audit.rs").read_text()
JOBS_RS = (ROOT / "src/api/jobs.rs").read_text()
SETTINGS_RS = (ROOT / "src/api/settings.rs").read_text()
FORWARD_ZONES_RS = (ROOT / "src/api/forward_zones.rs").read_text()
SESSIONS_RS = (ROOT / "src/api/sessions.rs").read_text()
CACHE_API_RS = (ROOT / "src/api/cache.rs").read_text()
DIAGNOSTICS_RS = (ROOT / "src/api/diagnostics.rs").read_text()
RUNTIME_RS = (ROOT / "src/api/runtime.rs").read_text()
CACHE_RS = (ROOT / "src/cache/fast_store.rs").read_text()
DATABASE_RS = (ROOT / "src/auth/database.rs").read_text()
RUNTIME_MOD_RS = (ROOT / "src/runtime.rs").read_text()

# How a person gets a session: the only operations without authentication.
PUBLIC_OPERATIONS = {"getAuthMethods", "startOidcSignIn", "completeOidcSignIn"}

HTTP_METHODS = ("get", "post", "put", "patch", "delete")


def extract_rust_routes(source: str) -> dict[str, set[str]]:
    """Extract every `.route("/api/...", ...)` registration from src/api.rs."""
    # Limit to the protected router block inside `fn router(`.
    serve_start = source.index("fn router(")
    serve_end = source.index(".fallback(route_not_found)", serve_start)
    body = source[serve_start:serve_end]

    routes: dict[str, set[str]] = {}
    i = 0
    while True:
        idx = body.find(".route(", i)
        if idx == -1:
            break
        # Find balanced closing paren of `.route(...)`.
        depth = 0
        pos = idx + len(".route")
        start = pos
        while pos < len(body):
            ch = body[pos]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            pos += 1
        call = body[start + 1 : pos]
        i = pos + 1

        path_match = re.search(r'"(/api/[^"]+)"', call)
        assert path_match is not None, f"unparseable route call: {call}"
        path = path_match.group(1)
        rest = call[path_match.end() :]
        methods = set(
            re.findall(r"(?:\b|::|\.)(get|post|put|patch|delete)\s*\(", rest)
        )
        assert methods, f"no HTTP methods found for route {path}: {call}"
        routes.setdefault(path, set()).update(methods)
    return routes


def resolve_ref(doc: dict, ref: str) -> object:
    assert ref.startswith("#/"), f"external or invalid $ref: {ref}"
    node: object = doc
    for part in ref[2:].split("/"):
        assert isinstance(node, dict) and part in node, f"broken $ref: {ref}"
        node = node[part]
    return node


def walk_refs(doc: dict, node: object) -> int:
    count = 0
    if isinstance(node, dict):
        if "$ref" in node:
            resolve_ref(doc, node["$ref"])
            count += 1
        for value in node.values():
            count += walk_refs(doc, value)
    elif isinstance(node, list):
        for item in node:
            count += walk_refs(doc, item)
    return count


def struct_fields(source: str, struct_name: str) -> set[str]:
    match = re.search(
        rf"struct\s+{re.escape(struct_name)}\s*\{{([^}}]+)\}}",
        source,
        re.MULTILINE,
    )
    assert match is not None, f"struct {struct_name} not found"
    body = match.group(1)
    fields: set[str] = set()
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("#["):
            continue
        field_match = re.match(r"(?:pub(?:\([^)]+\))?\s+)?(\w+)\s*:", stripped)
        if field_match:
            fields.add(field_match.group(1))
    return fields


def main() -> None:
    spec = json.loads(SPEC_PATH.read_text())
    assert spec["openapi"] == "3.1.0"
    assert spec["security"] == [{"bearerAuth": []}]

    # The routes outside the authentication layer are exactly the public ones.
    sign_in = API_RS[API_RS.index("let sign_in = Router::new()") : API_RS.index("let protected = Router::new()")]
    outside = set(re.findall(r'"(/api/[^"]+)"', sign_in))
    public = {
        path
        for path, item in spec["paths"].items()
        for method in item
        if method in HTTP_METHODS and item[method]["operationId"] in PUBLIC_OPERATIONS
    }
    assert outside == public, f"routes without authentication: {sorted(outside)}, documented: {sorted(public)}"

    # 1. Exact 1:1 parity between src/api.rs routes and OpenAPI paths/methods.
    rust_routes = extract_rust_routes(API_RS)
    spec_routes: dict[str, set[str]] = {}
    for path, path_item in spec["paths"].items():
        methods = {m for m in path_item if m in HTTP_METHODS}
        assert methods, f"OpenAPI path {path} declares no HTTP methods"
        spec_routes[path] = methods

    assert rust_routes == spec_routes, (
        f"Route drift between src/api.rs and {SPEC_PATH.name}:\n"
        f"  Rust only: { {k: v - spec_routes.get(k, set()) for k, v in rust_routes.items() if v - spec_routes.get(k, set())} }\n"
        f"  Spec only: { {k: v - rust_routes.get(k, set()) for k, v in spec_routes.items() if v - rust_routes.get(k, set())} }"
    )

    # 2. Validate every $ref resolves cleanly.
    ref_count = walk_refs(spec, spec)
    assert ref_count >= 50, f"unexpectedly few $refs ({ref_count})"

    # 3. Validate operation metadata and RBAC response contracts.
    seen_operation_ids: set[str] = set()
    operation_count = 0
    for path, path_item in spec["paths"].items():
        for method in sorted(m for m in path_item if m in HTTP_METHODS):
            op = path_item[method]
            operation_count += 1
            op_id = op.get("operationId")
            assert op_id and op_id not in seen_operation_ids, f"duplicate/missing operationId on {method} {path}"
            seen_operation_ids.add(op_id)
            public = op_id in PUBLIC_OPERATIONS
            assert op.get("security") == ([] if public else [{"bearerAuth": []}]), f"{op_id} has the wrong security"
            assert re.fullmatch(r"(?:MGMT|DIAG|OPS|API|SEC)-\d{3}", op.get("x-catalog-id", "")), f"{op_id} invalid x-catalog-id"
            assert op.get("x-idempotency"), f"{op_id} missing x-idempotency"
            assert op.get("x-auth-policy"), f"{op_id} missing x-auth-policy"
            assert op.get("x-resource-limit"), f"{op_id} missing x-resource-limit"

            responses = set(op["responses"])
            assert public or "401" in responses, f"{op_id} missing 401 response"
            assert "503" in responses, f"{op_id} missing 503 response"

            is_mutation = not public and method in {"post", "put", "patch", "delete"} and path not in {
                "/api/v1/imports/convert",
                "/api/v1/imports/validate",
                "/api/v1/diagnostics/query",
            }
            if is_mutation:
                assert "403" in responses, f"mutating {op_id} must document 403 Forbidden for readonly tokens"
                assert "admin" in op["x-auth-policy"].lower(), f"mutating {op_id} auth policy must state admin role"

    # 4. Validate key DTO structs match OpenAPI schema properties 1:1.
    schemas = spec["components"]["schemas"]
    dto_checks = [
        ("ZoneDto", MODELS_RS, "Zone"),
        ("RecordDto", MODELS_RS, "Record"),
        ("ZoneExportDocument", MODELS_RS, "ZoneExportDocument"),
        ("ZoneExportMetadata", MODELS_RS, "ZoneExportMetadata"),
        ("ZoneExportSoa", MODELS_RS, "ZoneExportSoa"),
        ("ZoneExportRecord", MODELS_RS, "ZoneExportRecord"),
        ("AuditEventDto", AUDIT_RS, "AuditEvent"),
        ("AuditChainVerification", AUDIT_RS, "AuditChainVerification"),
        ("JobDto", JOBS_RS, "Job"),
        ("JobListDto", JOBS_RS, "JobList"),
        ("SettingItemDto", SETTINGS_RS, "SettingItem"),
        ("SettingsDocumentDto", SETTINGS_RS, "SettingsDocument"),
        ("UpdateSettingsRequest", SETTINGS_RS, "UpdateSettingsRequest"),
        ("ForwarderInput", FORWARD_ZONES_RS, "ForwarderInput"),
        ("PutForwardZone", FORWARD_ZONES_RS, "PutForwardZoneRequest"),
        ("ForwarderDto", FORWARD_ZONES_RS, "Forwarder"),
        ("ForwardZoneDto", FORWARD_ZONES_RS, "ForwardZone"),
        ("ForwardZonesDocumentDto", FORWARD_ZONES_RS, "ForwardZonesDocument"),
        ("AuthMethodsDto", SESSIONS_RS, "AuthMethods"),
        ("OidcMethodDto", SESSIONS_RS, "OidcMethod"),
        ("StartSignInRequest", SESSIONS_RS, "StartSignInRequest"),
        ("StartSignInResponse", SESSIONS_RS, "StartSignInResponse"),
        ("CompleteSignInRequest", SESSIONS_RS, "CompleteSignInRequest"),
        ("CompleteSignInResponse", SESSIONS_RS, "CompleteSignInResponse"),
        ("ZoneRoleDto", SESSIONS_RS, "ZoneRole"),
        ("CurrentSessionDto", SESSIONS_RS, "CurrentSession"),
        ("SessionDto", SESSIONS_RS, "Session"),
        ("SessionListDto", SESSIONS_RS, "SessionList"),
        ("CacheFlushRequest", CACHE_API_RS, "CacheFlushRequest"),
        ("CacheFlushResponse", CACHE_API_RS, "CacheFlushResponse"),
        ("DiagnosticsQueryRequest", DIAGNOSTICS_RS, "DiagnosticsQueryRequest"),
        ("DiagnosticsRecordDto", DIAGNOSTICS_RS, "DiagnosticsRecord"),
        ("DiagnosticsQueryResponse", DIAGNOSTICS_RS, "DiagnosticsQueryResponse"),
        ("RuntimeStats", RUNTIME_RS, "RuntimeStats"),
        ("ZoneInventorySummary", RUNTIME_RS, "ZoneInventorySummary"),
        ("QueryStatsSummary", RUNTIME_RS, "QueryStatsSummary"),
        ("GlobalStats", RUNTIME_RS, "GlobalStats"),
        ("ZoneRuntimeStats", RUNTIME_RS, "ZoneRuntimeStats"),
        ("ZoneStats", RUNTIME_RS, "ZoneStats"),
        ("UdpStats", RUNTIME_RS, "UdpStats"),
        ("CacheStats", CACHE_RS, "CacheStats"),
        ("ZoneLoadStatus", DATABASE_RS, "ZoneLoadStatus"),
        ("DatabaseSyncSnapshot", DATABASE_RS, "DatabaseSyncSnapshot"),
        ("RpzHealthSnapshot", RUNTIME_MOD_RS, "RpzHealthSnapshot"),
    ]
    for rust_struct, source, schema_name in dto_checks:
        rust_fields = struct_fields(source, rust_struct)
        spec_fields = set(schemas[schema_name]["properties"])
        assert rust_fields == spec_fields, (
            f"DTO drift for {rust_struct} vs schema {schema_name}: "
            f"rust={sorted(rust_fields)} spec={sorted(spec_fields)}"
        )

    # The PASS line is cited verbatim by spec/requirements.toml: keep it
    # stable and print the counts, which change with the API, on their own line.
    print("PASS API-001/MGMT-021 OpenAPI 3.1 contract")
    print(
        f"openapi-contract: {len(rust_routes)} paths, {operation_count} operations, "
        f"{len(dto_checks)} DTOs, {ref_count} refs verified against src/api.rs"
    )


if __name__ == "__main__":
    main()

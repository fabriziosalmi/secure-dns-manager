#!/usr/bin/env python3
"""MCP stdio client for the rDNS management REST API (stdlib only)."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

PREVIEW_ID_RE = re.compile(r"^prev_[0-9a-f]{32}\Z")
JOB_ID_RE = re.compile(r"^job_[0-9a-f]{32}\Z")
PLAN_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
HEADER_TOKEN_RE = re.compile(r"^[\x21-\x7e]{1,128}\Z")


def validate_header_value(name: str, value: str, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(f"{name} has an invalid format or unsafe characters")
    return value

API_URL = os.environ.get("RDNS_API_URL", "http://127.0.0.1:8080").rstrip("/")
TOKEN = os.environ.get("RDNS_API_TOKEN", "")
ZONE_ETAGS: dict[str, str] = {}


class TransportRefused(RuntimeError):
    """The adapter will not send the bearer token on this request (SEC-003)."""


def is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_api_url(url: str) -> bool:
    """SEC-003, client side: the token goes over HTTPS, or over plain HTTP
    only to a loopback address unless RDNS_ALLOW_PLAIN_HTTP=1 records that
    the network is trusted. Returns whether the URL is plain HTTP. Raises
    TransportRefused before any connection is made."""
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    if scheme not in {"http", "https"} or not host:
        raise TransportRefused("RDNS_API_URL must be an http:// or https:// URL with a host")
    if scheme == "https":
        return False
    if not is_loopback_host(host) and os.environ.get("RDNS_ALLOW_PLAIN_HTTP") != "1":
        raise TransportRefused(
            f"refusing to send the API token over plain HTTP to {host}: use https://, "
            "a loopback address, or set RDNS_ALLOW_PLAIN_HTTP=1 for a trusted network"
        )
    return True


class RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: urllib copies every request header, the bearer
    token included, into the request to the redirect target, whatever its
    host, port or scheme."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        fp.close()
        raise TransportRefused(
            f"API answered HTTP {code} with a redirect; the adapter does not follow redirects, "
            "so the token was not sent to the new location. Set RDNS_API_URL to the API address itself."
        )


# A plain-HTTP URL (loopback, or an opted-in trusted network) is used
# directly: an HTTP proxy from the environment would receive the token in
# clear. HTTPS keeps the environment's proxy settings, which tunnel TLS.
HTTPS_OPENER = urllib.request.build_opener(RefuseRedirects)
PLAIN_HTTP_OPENER = urllib.request.build_opener(RefuseRedirects, urllib.request.ProxyHandler({}))


def schema(properties: dict, required: list[str] | None = None) -> dict:
    return {"type": "object", "properties": properties, "required": required or [], "additionalProperties": False}


STRING = {"type": "string"}
INTEGER = {"type": "integer", "minimum": 0}
BOOLEAN = {"type": "boolean"}
# One page of a collection: the result carries next_cursor, null on the last page.
PAGE = {
    "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
    "cursor": STRING,
    "q": STRING,
    "active": BOOLEAN,
}
# The API's sort values (docs/api.md, Pagination); a leading "-" reverses the order.
ZONE_SORTS = ["name", "-name", "active", "-active"]
RECORD_SORTS = ["name", "-name", "type", "-type", "ttl", "-ttl", "active", "-active"]
JOB_STATES = ["queued", "running", "succeeded", "failed", "cancellation_requested", "cancelled"]

TOOLS = [
    {"name": "dns_capabilities", "description": "Read the effective server mode and independently reported listener/upstream transport support, including unsupported protocols.", "inputSchema": schema({})},
    {"name": "dns_api_health", "description": "Check whether the rDNS management API and PostgreSQL are reachable.", "inputSchema": schema({})},
    {"name": "dns_runtime_stats", "description": "Read a versioned point-in-time snapshot of bounded cache and UDP listener counters. Counters are process-lifetime values; fields are not an atomic cross-subsystem transaction.", "inputSchema": schema({})},
    {"name": "dns_get_stats", "description": "Read global DNS management and runtime statistics: zone and record inventory totals, query breakdown by transport/RCODE/path, cache counters, and UDP limits.", "inputSchema": schema({})},
    {"name": "dns_get_zone_stats", "description": "Read per-zone inventory, record counts by RRTYPE, and bounded authoritative query counters for one zone.", "inputSchema": schema({"name": STRING}, ["name"])},
    {"name": "dns_flush_cache", "description": "Flush the entire recursive cache or every cached entry matching a single DNS name. Requires an admin API token and writes a transactional audit event.", "inputSchema": schema({"name": STRING})},
    {"name": "dns_query_diagnostics", "description": "Run a controlled DNS diagnostic query against the local server engine (authoritative, RPZ, cache, and configured resolver). Never queries arbitrary caller-supplied targets.", "inputSchema": schema({"name": STRING, "rtype": STRING, "dnssec_ok": BOOLEAN}, ["name"])},
    {"name": "dns_list_audit_events", "description": "List one page of append-only management audit events in reverse chronological order: {items, next_cursor}. Pass next_cursor back as cursor to page older events. limit is 1-1000 (default 100); zone, actor and action filter exact matches.", "inputSchema": schema({"limit": {"type": "integer", "minimum": 1, "maximum": 1000}, "cursor": STRING, "zone": STRING, "actor": STRING, "action": STRING})},
    {"name": "dns_verify_audit_chain", "description": "Verify the SHA-256 cryptographic hash chain across all chained management audit events.", "inputSchema": schema({})},
    {"name": "dns_list_jobs", "description": "List asynchronous management jobs with optional state filter and limit, plus the server's explicit retention_days policy.", "inputSchema": schema({"state": {"type": "string", "enum": JOB_STATES}, "limit": {"type": "integer", "minimum": 1, "maximum": 1000}})},
    {"name": "dns_get_job", "description": "Inspect one asynchronous management job by ID, including state, timestamps, bounded 0..100 progress, result, or safe terminal error.", "inputSchema": schema({"id": STRING}, ["id"])},
    {"name": "dns_cancel_job", "description": "Request cancellation of a queued or running asynchronous management job. Requires an admin API token; already committed operations remain succeeded.", "inputSchema": schema({"id": STRING}, ["id"])},
    {"name": "dns_get_settings", "description": "Read the schema-driven global server settings catalog (type, units, range, default, effective value/source, mutability, reload behavior). Configuration secrets expose only configured status and source metadata, never raw values.", "inputSchema": schema({})},
    {"name": "dns_update_settings", "description": "Update runtime-mutable global settings or explicitly rotate/clear mutable secrets ({action: rotate, value: ...} or {action: clear}). Requires an admin API token; returns effective post-update state.", "inputSchema": schema({"settings": {"type": "object"}, "if_match": STRING}, ["settings"])},
    {"name": "dns_list_forward_zones", "description": "List the forward zones of the resolver: domains whose queries go to chosen upstream servers. Each has its source (database or config_file); etag covers the whole collection and is needed for every write.", "inputSchema": schema({})},
    {"name": "dns_set_forward_zone", "description": "Create or replace a stored forward zone; it is in force at once and the DNS cache is flushed. Each forwarder is {address, server_name, path}: address is an IP address with an optional port; server_name (the TLS certificate name) is required for dot, doh and doq and refused for plain; path is for doh only. dnssec defaults to true; set false for an unsigned private zone. Replaces the whole zone and overrides a configuration-file entry of the same name. Requires an admin API token and the current etag from dns_list_forward_zones.", "inputSchema": schema({"name": STRING, "transport": {"type": "string", "enum": ["plain", "dot", "doh", "doq"]}, "forwarders": {"type": "array", "items": {"type": "object"}}, "dnssec": BOOLEAN, "if_match": STRING}, ["name", "transport", "forwarders", "if_match"])},
    {"name": "dns_delete_forward_zone", "description": "Delete a stored forward zone. Its names are then resolved like any other, or by the configuration-file entry of the same name if there is one. Requires exact-name confirmation (verified by the server) and the current etag from dns_list_forward_zones.", "inputSchema": schema({"name": STRING, "confirm_name": STRING, "if_match": STRING}, ["name", "confirm_name", "if_match"])},
    {"name": "dns_whoami", "description": "Read who this adapter's API token is and what it may do: role on the whole server (null when limited to zones) and roles on single zones.", "inputSchema": schema({})},
    {"name": "dns_list_sessions", "description": "List the open sessions of people signed in to the web UI through the identity provider, newest first: id, principal, subject, roles, created and expiry time in Unix seconds. Tokens are never returned.", "inputSchema": schema({})},
    {"name": "dns_revoke_session", "description": "End one sign-in session at once; the person must sign in again. Requires an admin API token and the session id repeated in confirm_id (verified by the server).", "inputSchema": schema({"id": INTEGER, "confirm_id": INTEGER}, ["id", "confirm_id"])},
    {"name": "dns_list_zones", "description": "List one page of authoritative DNS zones: {items, next_cursor}. Pass next_cursor back as cursor, with the same sort and filters, until it is null. sort is name (default) or active (inactive first, then name); a leading - reverses every key. Names compare bytewise. limit is 1-1000 (default 100); q is a case-insensitive substring of the zone name; active filters by state.", "inputSchema": schema({**PAGE, "sort": {"type": "string", "enum": ZONE_SORTS}})},
    {"name": "dns_get_zone", "description": "Get one authoritative DNS zone and its SOA settings.", "inputSchema": schema({"name": STRING}, ["name"])},
    {"name": "dns_export_zone", "description": "Export a zone as a versioned secure-dns-manager.zone-export JSON snapshot. The export includes the SOA and active and inactive records, and is limited to 1 MiB.", "inputSchema": schema({"name": STRING}, ["name"])},
    {"name": "dns_get_zone_dnssec", "description": "Inspect online DNSSEC signing state, public KSK/ZSK keys (never private keys), exported DS records (parent: publish, wait or remove) and the next steps of key rollovers, each with the time from which it is safe, for a zone.", "inputSchema": schema({"name": STRING}, ["name"])},
    {"name": "dns_run_zone_dnssec_action", "description": "Take one audited step of an RFC 6781 key or algorithm rollover for a zone, or re-sign it (resign). ZSK: prepublish_zsk, activate_zsk, purge_retired. KSK: start_ksk_rollover, ds_published (only after checking that every server of the parent zone has the new DS record and not the old one), finish_ksk_rollover (requires keep_key_tag). Algorithm: start_algorithm_rollover (algorithm, default the configured one), advance_algorithm_rollover, ds_published, advance_algorithm_rollover twice; cancel_algorithm_rollover before the parent has the new DS record. A step taken before next_steps allows it is refused with dnssec_step_too_early. force skips the waits and can make the zone fail validation: use it only when the user asks for it, after a key compromise. Requires an admin API token.", "inputSchema": schema({"name": STRING, "action": {"type": "string", "enum": ["resign", "prepublish_zsk", "activate_zsk", "purge_retired", "start_ksk_rollover", "ds_published", "finish_ksk_rollover", "start_algorithm_rollover", "advance_algorithm_rollover", "cancel_algorithm_rollover"]}, "keep_key_tag": INTEGER, "algorithm": {"type": "string", "enum": ["ed25519", "ecdsa-p256-sha256", "rsa-sha256"]}, "force": BOOLEAN}, ["name", "action"])},
    {"name": "dns_get_zone_transfers", "description": "Inspect zone transfer ACLs, NOTIFY targets, DDNS allow_update ACLs, TSIG key names (never secrets), and IXFR delta journal status for a zone.", "inputSchema": schema({"name": STRING}, ["name"])},
    {"name": "dns_trigger_zone_notify", "description": "Send immediate outbound RFC 1996 NOTIFY to configured secondary targets for a zone and return per-target delivery results. Requires an admin API token.", "inputSchema": schema({"name": STRING}, ["name"])},
    {"name": "dns_list_secondary_zones", "description": "List configured secondary (slave) authoritative zones, primary servers, TSIG key names (never secrets), and current catalog serials.", "inputSchema": schema({})},
    {"name": "dns_refresh_secondary_zone", "description": "Trigger an immediate audited inbound AXFR/IXFR refresh wakeup for a configured secondary zone. Requires an admin API token.", "inputSchema": schema({"name": STRING}, ["name"])},
    {"name": "dns_convert_zone_file", "description": "Convert the text of a BIND zone file to the canonical JSON import document without side effects. zone is the zone's name, which the file does not have to contain. $INCLUDE and $GENERATE are refused, and an error names the line. Pass the result as document to dns_validate_import, then to dns_start_import. Limit 1 MiB.", "inputSchema": schema({"zone": STRING, "zone_file": STRING}, ["zone", "zone_file"])},
    {"name": "dns_validate_import", "description": "Validate a canonical JSON zone export without side effects and return its complete diff, conflicts, warnings, canonicalization notices, base ETag, reviewed plan hash, and single-use preview_id. Modes: create or replace.", "inputSchema": schema({"document": {"type": "object"}, "mode": {"type": "string", "enum": ["create", "replace"]}}, ["document", "mode"])},
    {"name": "dns_start_import", "description": "Apply a previously reviewed canonical JSON import. Supply the exact plan_hash and single-use preview_id from dns_validate_import; replace also requires the preview base ETag. Set async_mode=true to run as an asynchronous job (HTTP 202).", "inputSchema": schema({"document": {"type": "object"}, "mode": {"type": "string", "enum": ["create", "replace"]}, "plan_hash": STRING, "preview_id": STRING, "if_match": STRING, "async_mode": BOOLEAN}, ["document", "mode", "plan_hash", "preview_id"])},
    {"name": "dns_create_zone", "description": "Create an authoritative zone. SOA fields use DNS dotted names.", "inputSchema": schema({"name": STRING, "soa_mname": STRING, "soa_rname": STRING, "soa_serial": INTEGER, "soa_refresh": INTEGER, "soa_retry": INTEGER, "soa_expire": INTEGER, "soa_minimum": INTEGER, "soa_ttl": INTEGER}, ["name", "soa_mname", "soa_rname"])},
    {"name": "dns_update_zone", "description": "Update SOA settings or activate/deactivate a zone. Requires the current etag from dns_get_zone.", "inputSchema": schema({"name": STRING, "if_match": STRING, "soa_mname": STRING, "soa_rname": STRING, "soa_serial": INTEGER, "soa_refresh": INTEGER, "soa_retry": INTEGER, "soa_expire": INTEGER, "soa_minimum": INTEGER, "soa_ttl": INTEGER, "active": BOOLEAN}, ["name", "if_match"])},
    {"name": "dns_delete_zone", "description": "Delete a zone and all its records. Requires exact-name confirmation (verified by the server) and the current etag from dns_get_zone.", "inputSchema": schema({"name": STRING, "confirm_name": STRING, "if_match": STRING}, ["name", "confirm_name", "if_match"])},
    {"name": "dns_list_records", "description": "List one page of a zone's records: {items, next_cursor, etag}. sort is name (name, type, rdata, id; the default), type (type, name, rdata, id), ttl (ttl, name, type, rdata, id) or active (active, name, type, rdata, id, inactive first); a leading - reverses every key. Text compares bytewise. Pass next_cursor back as cursor, with the same sort and filters, until it is null; if the zone changes between pages the call fails with HTTP 412 and the listing must start again. limit is 1-1000 (default 100); q is a case-insensitive substring of name, type, class or rdata; rtype, rclass and active match exactly.", "inputSchema": schema({"zone": STRING, **PAGE, "rtype": STRING, "rclass": STRING, "sort": {"type": "string", "enum": RECORD_SORTS}}, ["zone"])},
    {"name": "dns_get_record", "description": "Get one record by ID from a zone.", "inputSchema": schema({"zone": STRING, "id": INTEGER}, ["zone", "id"])},
    {"name": "dns_create_record", "description": "Create an active or inactive record in a zone (active defaults to true) using the current etag from dns_get_zone or dns_list_records. RDATA uses DNS master-file presentation syntax; unknown types use RFC 3597. NS, CNAME, PTR, MX and SRV targets must be fully qualified with a trailing dot. SVCB and HTTPS use priority, target, then space-separated SvcParams; the target may be a fully qualified name or dot.", "inputSchema": schema({"zone": STRING, "if_match": STRING, "name": STRING, "rtype": STRING, "rclass": STRING, "ttl": INTEGER, "rdata": STRING, "active": BOOLEAN}, ["zone", "if_match", "name", "rtype", "rdata"])},
    {"name": "dns_update_record", "description": "Update a record by id using the current etag from dns_get_zone or dns_list_records. RDATA uses DNS master-file presentation syntax; unknown types use RFC 3597. SVCB and HTTPS use priority, target, then space-separated SvcParams; the target may be a fully qualified name or dot.", "inputSchema": schema({"zone": STRING, "id": INTEGER, "if_match": STRING, "name": STRING, "rtype": STRING, "rclass": STRING, "ttl": INTEGER, "rdata": STRING, "active": BOOLEAN}, ["zone", "id", "if_match"])},
    {"name": "dns_delete_record", "description": "Delete a record using the current etag. Requires confirm_id to equal id (verified by the server).", "inputSchema": schema({"zone": STRING, "id": INTEGER, "confirm_id": INTEGER, "if_match": STRING}, ["zone", "id", "confirm_id", "if_match"])},
]
LATEST_PROTOCOL_VERSION = "2025-11-25"
SUPPORTED_PROTOCOL_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18", LATEST_PROTOCOL_VERSION}
MODERN_PROTOCOL_VERSION = "2026-07-28"
SERVER_INFO_META_KEY = "io.modelcontextprotocol/serverInfo"


def segment(value: str) -> str:
    return urllib.parse.quote(value.rstrip("."), safe="-._~")


class ApiCallError(RuntimeError):
    """A failed API call (MGMT-025): the HTTP status, the server's message,
    and the stable code, field and request ID the error body carries. The
    text names all of them, so a tool error can be matched to the server log
    by its request ID."""

    def __init__(self, status: int, body: bytes, header_request_id: str | None = None):
        try:
            parsed = json.loads(body)
        except Exception:
            parsed = None
        parsed = parsed if isinstance(parsed, dict) else {}

        def text(key: str) -> str | None:
            value = parsed.get(key)
            return value if isinstance(value, str) and value else None

        self.status = status
        self.message = text("error") or "request failed"
        self.code = text("code")
        self.field = text("field")
        self.request_id = text("request_id") or header_request_id
        details = [
            f"{name}: {value}"
            for name, value in (("code", self.code), ("field", self.field), ("request_id", self.request_id))
            if value
        ]
        suffix = f" ({', '.join(details)})" if details else ""
        super().__init__(f"API HTTP {status}: {self.message}{suffix}")


def api(method: str, path: str, data: dict | None = None, headers: dict | None = None):
    if not TOKEN:
        raise RuntimeError("RDNS_API_TOKEN is not set")
    opener = PLAIN_HTTP_OPENER if check_api_url(API_URL) else HTTPS_OPENER
    body = None if data is None else json.dumps(data).encode()
    request = urllib.request.Request(
        API_URL + path,
        data=body,
        method=method,
        headers={"Authorization": "Bearer " + TOKEN, "Accept": "application/json", "Content-Type": "application/json", **(headers or {})},
    )
    try:
        with opener.open(request, timeout=20) as response:
            raw = response.read()
            result = None if not raw else json.loads(raw)
            etag = response.headers.get("ETag")
        if path.startswith("/api/v1/zones/"):
            zone_path = path[len("/api/v1"):].split("/records", 1)[0].split("/export", 1)[0]
            if etag:
                ZONE_ETAGS[zone_path] = etag
        if method == "POST" and path == "/api/v1/zones" and isinstance(result, dict):
            zone_path = "/zones/" + result["name"].rstrip(".")
            if etag:
                ZONE_ETAGS[zone_path] = etag
        if method == "GET" and path.split("?", 1)[0] == "/api/v1/zones" and isinstance(result, dict):
            for zone_data in result.get("items", []):
                ZONE_ETAGS[f"/zones/{zone_data['name'].rstrip('.')}"] = zone_data["etag"]
                zone_data["etag"] = ZONE_ETAGS[f"/zones/{zone_data['name'].rstrip('.')}"]
        if etag and isinstance(result, dict) and not path.endswith("/export") and path != "/api/v1/imports":
            result["etag"] = etag
        if result is None and etag:
            result = {"etag": etag}
        return result
    except urllib.error.HTTPError as error:
        try:
            body = error.read()
        except Exception:
            body = b""
        raise ApiCallError(error.code, body, error.headers.get("X-Request-Id") if error.headers else None) from None
    except urllib.error.URLError as error:
        raise RuntimeError(f"API unavailable: {error.reason}") from None


TOOL_SCHEMAS = {tool["name"]: tool["inputSchema"] for tool in TOOLS}

_READONLY_TOOLS = {
    "dns_capabilities",
    "dns_api_health",
    "dns_runtime_stats",
    "dns_get_stats",
    "dns_get_zone_stats",
    "dns_query_diagnostics",
    "dns_list_audit_events",
    "dns_verify_audit_chain",
    "dns_list_jobs",
    "dns_get_job",
    "dns_get_settings",
    "dns_list_forward_zones",
    "dns_whoami",
    "dns_list_sessions",
    "dns_list_zones",
    "dns_get_zone",
    "dns_export_zone",
    "dns_get_zone_dnssec",
    "dns_get_zone_transfers",
    "dns_list_secondary_zones",
    "dns_convert_zone_file",
    "dns_validate_import",
    "dns_list_records",
    "dns_get_record",
}
_DESTRUCTIVE_TOOLS = {
    "dns_set_forward_zone",
    "dns_delete_forward_zone",
    "dns_revoke_session",
    "dns_delete_zone",
    "dns_delete_record",
    "dns_flush_cache",
    "dns_start_import",
    "dns_cancel_job",
}
for _tool in TOOLS:
    _is_ro = _tool["name"] in _READONLY_TOOLS
    _tool["annotations"] = {
        "readOnlyHint": _is_ro,
        "destructiveHint": _tool["name"] in _DESTRUCTIVE_TOOLS,
        "idempotentHint": _is_ro,
        "openWorldHint": False,
    }
# The JSON Schema types the tool schemas declare, mapped to the Python type
# json.loads produces for each. bool is an int subclass, so "integer"
# excludes it explicitly.
JSON_TYPES = {"string": str, "integer": int, "boolean": bool, "object": dict, "array": list}


def validate_arguments(name: str, args) -> None:
    """Enforce a tool's declared inputSchema before any request is built, so an
    argument is rejected, never dropped or coerced (MGMT-023). Understands the
    keywords the schemas use: type, minimum, maximum, enum, required and
    additionalProperties."""
    tool_schema = TOOL_SCHEMAS.get(name)
    if tool_schema is None:
        raise ValueError(f"unknown tool: {name}")
    if not isinstance(args, dict):
        raise ValueError("arguments must be a JSON object")
    properties = tool_schema["properties"]
    if tool_schema.get("additionalProperties") is False:
        unknown = sorted(set(args) - set(properties))
        if unknown:
            raise ValueError(f"unknown arguments: {', '.join(unknown)}")
    missing = [key for key in tool_schema["required"] if key not in args]
    if missing:
        raise ValueError(f"missing required arguments: {', '.join(missing)}")
    for key, value in args.items():
        rule = properties.get(key)
        if rule is None:
            continue
        expected = rule["type"]
        if not isinstance(value, JSON_TYPES[expected]) or (expected == "integer" and isinstance(value, bool)):
            raise ValueError(f"{key} must be of type {expected}")
        if "minimum" in rule and value < rule["minimum"]:
            raise ValueError(f"{key} must be at least {rule['minimum']}")
        if "maximum" in rule and value > rule["maximum"]:
            raise ValueError(f"{key} must be at most {rule['maximum']}")
        if "enum" in rule and value not in rule["enum"]:
            raise ValueError(f"{key} must be one of: {', '.join(rule['enum'])}")


def list_query(args: dict, extra: dict[str, str]) -> str:
    """Query string for one collection page, built from arguments that
    validate_arguments has already checked against the tool schema."""
    names = {"limit": "limit", "cursor": "cursor", "q": "q", "active": "active", "sort": "sort", **extra}
    params = {}
    for arg, param in names.items():
        value = args.get(arg)
        if value is not None:
            params[param] = str(value).lower() if isinstance(value, bool) else str(value)
    return "?" + urllib.parse.urlencode(params) if params else ""


def call_tool(name: str, args: dict):
    validate_arguments(name, args)
    zone = segment(args.get("zone", args.get("name", "")))
    if name == "dns_capabilities":
        return api("GET", "/api/v1/capabilities")
    if name == "dns_api_health":
        return api("GET", "/api/v1/health")
    if name == "dns_runtime_stats":
        return api("GET", "/api/v1/runtime/stats")
    if name == "dns_get_stats":
        return api("GET", "/api/v1/stats")
    if name == "dns_get_zone_stats":
        return api("GET", f"/api/v1/zones/{zone}/stats")
    if name == "dns_flush_cache":
        payload = {"name": args["name"]} if "name" in args else {}
        return api("POST", "/api/v1/cache/flush", payload)
    if name == "dns_query_diagnostics":
        payload = {"name": args["name"]}
        if "rtype" in args:
            payload["rtype"] = args["rtype"]
        if "dnssec_ok" in args:
            payload["dnssec_ok"] = args["dnssec_ok"]
        return api("POST", "/api/v1/diagnostics/query", payload)
    if name == "dns_list_audit_events":
        params = {}
        for key in ("limit", "cursor", "zone", "actor", "action"):
            value = args.get(key)
            if value is not None:
                params[key] = str(value)
        query = ("?" + urllib.parse.urlencode(params)) if params else ""
        return api("GET", "/api/v1/audit" + query)
    if name == "dns_verify_audit_chain":
        return api("GET", "/api/v1/audit/verify")
    if name == "dns_list_jobs":
        params = {}
        if "state" in args:
            params["state"] = args["state"]
        if "limit" in args:
            params["limit"] = str(args["limit"])
        query = ("?" + urllib.parse.urlencode(params)) if params else ""
        return api("GET", "/api/v1/jobs" + query)
    if name == "dns_get_job":
        job_id = validate_header_value("id", args["id"], JOB_ID_RE)
        return api("GET", f"/api/v1/jobs/{job_id}")
    if name == "dns_cancel_job":
        job_id = validate_header_value("id", args["id"], JOB_ID_RE)
        return api("DELETE", f"/api/v1/jobs/{job_id}")
    if name == "dns_get_settings":
        return api("GET", "/api/v1/settings")
    if name == "dns_update_settings":
        if not args["settings"]:
            raise ValueError("provide at least one setting to update")
        headers = None
        if "if_match" in args:
            headers = {"If-Match": validate_header_value("if_match", args["if_match"], HEADER_TOKEN_RE)}
        return api("PATCH", "/api/v1/settings", {"settings": args["settings"]}, headers)
    if name == "dns_list_forward_zones":
        return api("GET", "/api/v1/forward-zones")
    if name == "dns_set_forward_zone":
        data = {key: value for key, value in args.items() if key not in {"name", "if_match"}}
        return api("PUT", f"/api/v1/forward-zones/{zone}", data, {"If-Match": args["if_match"]})
    if name == "dns_delete_forward_zone":
        if args.get("confirm_name") != args.get("name"):
            raise ValueError("confirm_name must exactly match name")
        query = urllib.parse.urlencode({"confirm": args["confirm_name"]})
        return api("DELETE", f"/api/v1/forward-zones/{zone}?{query}", headers={"If-Match": args["if_match"]})
    if name == "dns_whoami":
        return api("GET", "/api/v1/auth/session")
    if name == "dns_list_sessions":
        return api("GET", "/api/v1/auth/sessions")
    if name == "dns_revoke_session":
        if args["confirm_id"] != args["id"]:
            raise ValueError("confirm_id must exactly match id")
        return api("DELETE", f"/api/v1/auth/sessions/{args['id']}?confirm={args['confirm_id']}")
    if name == "dns_list_zones":
        return api("GET", "/api/v1/zones" + list_query(args, {}))
    if name == "dns_get_zone":
        return api("GET", f"/api/v1/zones/{zone}")
    if name == "dns_export_zone":
        return api("GET", f"/api/v1/zones/{zone}/export")
    if name == "dns_get_zone_dnssec":
        return api("GET", f"/api/v1/zones/{zone}/dnssec")
    if name == "dns_run_zone_dnssec_action":
        body = {"action": args["action"]}
        for field in ("keep_key_tag", "algorithm", "force"):
            if field in args:
                body[field] = args[field]
        return api("POST", f"/api/v1/zones/{zone}/dnssec/actions", body)
    if name == "dns_get_zone_transfers":
        return api("GET", f"/api/v1/zones/{zone}/transfers")
    if name == "dns_trigger_zone_notify":
        return api("POST", f"/api/v1/zones/{zone}/transfers/notify")
    if name == "dns_list_secondary_zones":
        return api("GET", "/api/v1/secondary-zones")
    if name == "dns_refresh_secondary_zone":
        return api("POST", f"/api/v1/secondary-zones/{zone}/refresh")
    if name == "dns_convert_zone_file":
        return api("POST", "/api/v1/imports/convert", {"zone": args["zone"], "zone_file": args["zone_file"]})
    if name == "dns_validate_import":
        query = urllib.parse.urlencode({"mode": args["mode"]})
        return api("POST", f"/api/v1/imports/validate?{query}", args["document"])
    if name == "dns_start_import":
        mode = args["mode"]
        plan_hash = validate_header_value("plan_hash", args["plan_hash"], PLAN_HASH_RE)
        preview_id = validate_header_value("preview_id", args.get("preview_id", ""), PREVIEW_ID_RE)
        headers = {
            "X-Import-Plan": plan_hash,
            "X-Import-Preview-Id": preview_id,
        }
        if mode == "create":
            headers["If-None-Match"] = "*"
        else:
            raw_if_match = args.get("if_match")
            if not raw_if_match:
                raise ValueError("if_match from the reviewed preview is required for replace mode")
            headers["If-Match"] = validate_header_value("if_match", raw_if_match, HEADER_TOKEN_RE)
        query_params = {"mode": mode}
        if args.get("async_mode") is True:
            query_params["async"] = "true"
        return api("POST", f"/api/v1/imports?{urllib.parse.urlencode(query_params)}", args["document"], headers)
    if name == "dns_create_zone":
        data = {key: value for key, value in args.items() if key != "name"}
        data["name"] = args["name"]
        return api("POST", "/api/v1/zones", data)
    if name == "dns_update_zone":
        if not any(key not in {"name", "if_match"} for key in args):
            raise ValueError("provide at least one zone field to update")
        return api("PATCH", f"/api/v1/zones/{zone}", {key: value for key, value in args.items() if key not in {"name", "if_match"}}, {"If-Match": args["if_match"]})
    if name == "dns_delete_zone":
        if args.get("confirm_name") != args.get("name"):
            raise ValueError("confirm_name must exactly match name")
        query = urllib.parse.urlencode({"confirm": args["confirm_name"]})
        return api("DELETE", f"/api/v1/zones/{zone}?{query}", headers={"If-Match": args["if_match"]})
    if name == "dns_list_records":
        return api("GET", f"/api/v1/zones/{zone}/records" + list_query(args, {"rtype": "type", "rclass": "class"}))
    if name == "dns_get_record":
        return api("GET", f"/api/v1/zones/{zone}/records/{int(args['id'])}")
    if name == "dns_create_record":
        data = {key: value for key, value in args.items() if key not in {"zone", "if_match"}}
        return api("POST", f"/api/v1/zones/{zone}/records", data, {"If-Match": args["if_match"]})
    if name == "dns_update_record":
        if not any(key not in {"zone", "id", "if_match"} for key in args):
            raise ValueError("provide at least one record field to update")
        rid = int(args["id"])
        return api("PUT", f"/api/v1/zones/{zone}/records/{rid}", {key: value for key, value in args.items() if key not in {"zone", "id", "if_match"}}, {"If-Match": args["if_match"]})
    if name == "dns_delete_record":
        if args.get("confirm_id") != args.get("id"):
            raise ValueError("confirm_id must equal id")
        query = urllib.parse.urlencode({"confirm": str(args["confirm_id"])})
        return api("DELETE", f"/api/v1/zones/{zone}/records/{int(args['id'])}?{query}", headers={"If-Match": args["if_match"]})
    raise ValueError(f"unknown tool: {name}")


def reply(request_id, result=None, error=None):
    response = {"jsonrpc": "2.0", "id": request_id}
    response["error" if error else "result"] = error if error else result
    sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def handle(message: dict):
    method = message.get("method")
    request_id = message.get("id")
    params = message.get("params") or {}
    if method == "notifications/initialized" or method == "notifications/cancelled":
        return
    request_meta = params.get("_meta") or {}
    if method == "server/discover":
        reply(request_id, {
            "resultType": "complete",
            "supportedVersions": sorted([*SUPPORTED_PROTOCOL_VERSIONS, MODERN_PROTOCOL_VERSION]),
            "capabilities": {"tools": {}},
            "ttlMs": 0,
            "cacheScope": "private",
            "_meta": {SERVER_INFO_META_KEY: {"name": "rdns-management", "version": "1.0.0"}},
        })
        return
    modern_request = request_meta.get("io.modelcontextprotocol/protocolVersion") == MODERN_PROTOCOL_VERSION
    if modern_request and method in {"initialize", "ping"}:
        reply(request_id, error={"code": -32601, "message": f"Method not found: {method}"})
        return
    if method == "initialize":
        requested_version = params.get("protocolVersion")
        negotiated_version = requested_version if requested_version in SUPPORTED_PROTOCOL_VERSIONS else LATEST_PROTOCOL_VERSION
        reply(request_id, {"protocolVersion": negotiated_version, "capabilities": {"tools": {}}, "serverInfo": {"name": "rdns-management", "version": "1.0.0"}})
    elif method == "ping":
        reply(request_id, {})
    elif method == "tools/list":
        result = {"tools": TOOLS}
        if modern_request:
            result.update({"resultType": "complete", "ttlMs": 0, "cacheScope": "private", "_meta": {SERVER_INFO_META_KEY: {"name": "rdns-management", "version": "1.0.0"}}})
        reply(request_id, result)
    elif method == "tools/call":
        try:
            payload = call_tool(params.get("name", ""), params.get("arguments") or {})
            text = "Request completed" if payload is None else json.dumps(payload, indent=2)
            encoded_len = len(text.encode("utf-8"))
            if encoded_len > MAX_TOOL_RESULT_BYTES:
                raise ValueError(
                    f"MCP tool result exceeds the {MAX_TOOL_RESULT_BYTES} byte inline limit "
                    f"(got {encoded_len} bytes); narrow the query or use pagination"
                )
            structured = payload if isinstance(payload, dict) else {"ok": True, "data": payload}
            result = {
                "content": [{"type": "text", "text": text}],
                "structuredContent": structured,
                "isError": False,
            }
            if modern_request:
                result.update({"resultType": "complete", "_meta": {SERVER_INFO_META_KEY: {"name": "rdns-management", "version": "1.0.0"}}})
            reply(request_id, result)
        except Exception as error:
            result = {"content": [{"type": "text", "text": str(error)}], "isError": True}
            if modern_request:
                result.update({"resultType": "complete", "_meta": {SERVER_INFO_META_KEY: {"name": "rdns-management", "version": "1.0.0"}}})
            reply(request_id, result)
    elif request_id is not None:
        reply(request_id, error={"code": -32601, "message": f"Method not found: {method}"})


MAX_TOOL_RESULT_BYTES = 1024 * 1024  # 1 MiB inline MCP result cap (TBD-008)


def main():
    if not TOKEN:
        sys.stderr.write("rdns-mcp: RDNS_API_TOKEN is required\n")
        return 2
    try:
        check_api_url(API_URL)
    except TransportRefused as error:
        sys.stderr.write(f"rdns-mcp: {error}\n")
        return 2
    for line in sys.stdin:
        try:
            handle(json.loads(line))
        except Exception as error:
            sys.stderr.write(f"rdns-mcp: invalid message: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

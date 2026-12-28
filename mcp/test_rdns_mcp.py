"""Protocol and safety tests for the stdio MCP adapter."""

import contextlib
import importlib.util
import io
import pathlib
import unittest
from unittest.mock import patch


MODULE_PATH = pathlib.Path(__file__).with_name("rdns_mcp.py")
SPEC = importlib.util.spec_from_file_location("rdns_mcp", MODULE_PATH)
rdns_mcp = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rdns_mcp)


def urllib_quote(value):
    import urllib.parse

    return urllib.parse.quote_plus(value)


class McpProtocolTests(unittest.TestCase):
    def request(self, message):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            rdns_mcp.handle(message)
        return output.getvalue()

    def test_initialize_advertises_tools(self):
        import json

        reply = json.loads(self.request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}))
        self.assertEqual(reply["result"]["capabilities"], {"tools": {}})
        self.assertEqual(reply["result"]["protocolVersion"], "2025-11-25")
        self.assertEqual(reply["id"], 1)

    def test_initialize_counteroffers_latest_handshake_version(self):
        import json

        reply = json.loads(self.request({"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": {"protocolVersion": "unsupported"}}))
        self.assertEqual(reply["result"]["protocolVersion"], rdns_mcp.LATEST_PROTOCOL_VERSION)

    def test_modern_discovery_advertises_tools_and_server_identity(self):
        import json

        reply = json.loads(self.request({"jsonrpc": "2.0", "id": 4, "method": "server/discover"}))
        result = reply["result"]
        self.assertEqual(result["resultType"], "complete")
        self.assertIn("2026-07-28", result["supportedVersions"])
        self.assertIn("tools", result["capabilities"])
        self.assertEqual(result["_meta"][rdns_mcp.SERVER_INFO_META_KEY]["name"], "rdns-management")

    def test_modern_tools_list_includes_result_discriminator(self):
        import json

        reply = json.loads(self.request({
            "jsonrpc": "2.0", "id": 5, "method": "tools/list",
            "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}},
        }))
        self.assertEqual(reply["result"]["resultType"], "complete")
        self.assertTrue(reply["result"]["tools"])

    def test_tools_list_has_zone_and_record_operations(self):
        import json

        reply = json.loads(self.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        names = {tool["name"] for tool in reply["result"]["tools"]}
        self.assertIn("dns_capabilities", names)
        self.assertIn("dns_api_health", names)
        self.assertIn("dns_runtime_stats", names)
        self.assertIn("dns_get_stats", names)
        self.assertIn("dns_get_zone_stats", names)
        self.assertIn("dns_flush_cache", names)
        self.assertIn("dns_query_diagnostics", names)
        self.assertIn("dns_verify_audit_chain", names)
        self.assertIn("dns_create_zone", names)
        self.assertIn("dns_update_record", names)
        self.assertIn("dns_delete_zone", names)
        self.assertIn("dns_export_zone", names)
        self.assertIn("dns_validate_import", names)
        self.assertIn("dns_start_import", names)
        create_record = next(tool for tool in reply["result"]["tools"] if tool["name"] == "dns_create_record")
        self.assertEqual(create_record["inputSchema"]["properties"]["active"], {"type": "boolean"})
        self.assertNotIn("active", create_record["inputSchema"]["required"])

    def test_destructive_operations_require_matching_confirmation(self):
        with patch.object(rdns_mcp, "api") as api:
            with self.assertRaisesRegex(ValueError, "exactly match"):
                rdns_mcp.call_tool("dns_delete_zone", {"name": "example.test", "confirm_name": "other.test", "if_match": '"z1"'})
            with self.assertRaisesRegex(ValueError, "equal id"):
                rdns_mcp.call_tool("dns_delete_record", {"zone": "example.test", "id": 3, "confirm_id": 4, "if_match": '"z1"'})
            api.assert_not_called()

    def test_t5_delete_operations_send_confirm_parameter(self):
        with patch.object(rdns_mcp, "api", return_value=None) as api:
            rdns_mcp.call_tool("dns_delete_zone", {"name": "example.test.", "confirm_name": "example.test.", "if_match": ETAG})
            self.assertEqual(
                api.call_args_list[-1].args,
                ("DELETE", "/api/v1/zones/example.test?confirm=example.test."),
            )
            self.assertEqual(api.call_args_list[-1].kwargs, {"headers": {"If-Match": ETAG}})

            rdns_mcp.call_tool("dns_delete_record", {"zone": "example.test.", "id": 7, "confirm_id": 7, "if_match": ETAG})
            self.assertEqual(
                api.call_args_list[-1].args,
                ("DELETE", "/api/v1/zones/example.test/records/7?confirm=7"),
            )
            self.assertEqual(api.call_args_list[-1].kwargs, {"headers": {"If-Match": ETAG}})

    def test_list_tools_send_only_known_page_and_filter_parameters(self):
        with patch.object(rdns_mcp, "api", return_value={"items": [], "next_cursor": None}) as api:
            rdns_mcp.call_tool("dns_list_records", {
                "zone": "example.test", "limit": 5, "cursor": "abc", "q": "www", "active": False,
                "rtype": "TXT", "rclass": "IN",
            })
            self.assertEqual(
                api.call_args.args,
                ("GET", "/api/v1/zones/example.test/records?limit=5&cursor=abc&q=www&active=false&type=TXT&class=IN"),
            )
            rdns_mcp.call_tool("dns_list_zones", {})
            self.assertEqual(api.call_args.args, ("GET", "/api/v1/zones"))
            api.reset_mock()
            for tool, args in [
                ("dns_list_zones", {"page": 2}),
                ("dns_list_zones", {"sort": "name", "order": "desc"}),
                ("dns_list_records", {"zone": "example.test", "order": "name"}),
                ("dns_list_records", {"zone": "example.test", "sort": "ttl", "direction": "desc"}),
            ]:
                with self.assertRaisesRegex(ValueError, "unknown arguments"):
                    rdns_mcp.call_tool(tool, args)
            api.assert_not_called()

    def test_list_schemas_offer_exactly_the_api_sort_values(self):
        import json

        reply = json.loads(self.request({"jsonrpc": "2.0", "id": 8, "method": "tools/list"}))
        tools = {tool["name"]: tool["inputSchema"] for tool in reply["result"]["tools"]}
        self.assertEqual(tools["dns_list_zones"]["properties"]["sort"], {"type": "string", "enum": ["name", "-name", "active", "-active"]})
        self.assertEqual(
            tools["dns_list_records"]["properties"]["sort"],
            {"type": "string", "enum": ["name", "-name", "type", "-type", "ttl", "-ttl", "active", "-active"]},
        )
        for name in ("dns_list_zones", "dns_list_records"):
            self.assertNotIn("sort", tools[name]["required"])
            self.assertFalse(tools[name]["additionalProperties"])

    def test_list_tools_pass_the_sort_through_with_cursor_and_filters(self):
        with patch.object(rdns_mcp, "api", return_value={"items": [], "next_cursor": None}) as api:
            for sort in ["name", "-name", "type", "-type", "ttl", "-ttl", "active", "-active"]:
                rdns_mcp.call_tool("dns_list_records", {"zone": "example.test", "limit": 2, "cursor": "c1", "rtype": "A", "sort": sort})
                self.assertEqual(
                    api.call_args.args,
                    ("GET", f"/api/v1/zones/example.test/records?limit=2&cursor=c1&sort={urllib_quote(sort)}&type=A"),
                )
            for sort in ["name", "-name", "active", "-active"]:
                rdns_mcp.call_tool("dns_list_zones", {"active": True, "sort": sort})
                self.assertEqual(api.call_args.args, ("GET", f"/api/v1/zones?active=true&sort={urllib_quote(sort)}"))

    def test_zone_names_are_url_encoded(self):
        with patch.object(rdns_mcp, "api", return_value=[]) as api:
            rdns_mcp.call_tool("dns_list_records", {"zone": "a b.example"})
            self.assertEqual(api.call_args.args, ("GET", "/api/v1/zones/a%20b.example/records"))

    def test_existing_zone_mutations_forward_strong_if_match(self):
        etag = '"zone-9-revision-12"'
        with patch.object(rdns_mcp, "api", return_value={"revision": 13}) as api:
            rdns_mcp.call_tool(
                "dns_update_zone",
                {"name": "example.test", "if_match": etag, "soa_refresh": 7200},
            )
            self.assertEqual(api.call_args.args, ("PATCH", "/api/v1/zones/example.test", {"soa_refresh": 7200}, {"If-Match": etag}))

        with patch.object(rdns_mcp, "api", return_value={"id": 1}) as api:
            rdns_mcp.call_tool(
                "dns_create_record",
                {"zone": "example.test", "if_match": etag, "name": "www.example.test.", "rtype": "A", "rdata": "192.0.2.1", "active": False},
            )
            self.assertEqual(api.call_args.args[2]["active"], False)
            self.assertEqual(api.call_args.args[-1], {"If-Match": etag})

    def test_svcb_record_rdata_is_forwarded_without_rewriting(self):
        rdata = "1 . alpn=h2,h3 port=443"
        with patch.object(rdns_mcp, "api", return_value={"id": 2}) as api:
            rdns_mcp.call_tool(
                "dns_create_record",
                {"zone": "example.test", "if_match": '"z1"', "name": "www.example.test.", "rtype": "HTTPS", "rdata": rdata},
            )
            self.assertEqual(api.call_args.args[2]["rtype"], "HTTPS")
            self.assertEqual(api.call_args.args[2]["rdata"], rdata)

    def test_health_tool_uses_authenticated_api_health_endpoint(self):
        with patch.object(rdns_mcp, "api", return_value={"status": "ok"}) as api:
            self.assertEqual(rdns_mcp.call_tool("dns_api_health", {}), {"status": "ok"})
            self.assertEqual(api.call_args.args, ("GET", "/api/v1/health"))

    def test_zone_export_tool_uses_the_versioned_rest_export_endpoint(self):
        expected = {"format": "secure-dns-manager.zone-export", "version": 1, "records": []}
        with patch.object(rdns_mcp, "api", return_value=expected) as api:
            self.assertEqual(
                rdns_mcp.call_tool("dns_export_zone", {"name": "example.test."}),
                expected,
            )
            self.assertEqual(api.call_args.args, ("GET", "/api/v1/zones/example.test/export"))

    def test_export_response_etag_updates_zone_cache_without_mutating_document(self):
        import json
        from unittest.mock import MagicMock

        document = {"format": "secure-dns-manager.zone-export", "version": 1, "records": []}
        response = MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = json.dumps(document).encode()
        response.headers.get.return_value = '"zone-4-revision-9"'
        rdns_mcp.ZONE_ETAGS.clear()
        with patch.object(rdns_mcp, "TOKEN", "export-test-token"), patch.object(
            rdns_mcp.PLAIN_HTTP_OPENER, "open", return_value=response
        ) as urlopen:
            result = rdns_mcp.api("GET", "/api/v1/zones/example.test/export")

        self.assertEqual(result, document)
        self.assertEqual(rdns_mcp.ZONE_ETAGS["/zones/example.test"], '"zone-4-revision-9"')
        request = urlopen.call_args.args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:8080/api/v1/zones/example.test/export")
        self.assertEqual(request.get_header("Authorization"), "Bearer export-test-token")

    def test_import_preview_is_side_effect_free_and_apply_requires_the_reviewed_guards(self):
        document = {"format": "secure-dns-manager.zone-export", "version": 1, "zone": {}, "records": []}
        valid_plan = "sha256:" + ("a" * 64)
        valid_preview_id = "prev_0123456789abcdef0123456789abcdef"
        preview = {
            "plan_hash": valid_plan,
            "preview_id": valid_preview_id,
            "creates": 0,
            "base_etag": '"zone-4-revision-9"',
        }
        with patch.object(rdns_mcp, "api", return_value=preview) as api:
            self.assertEqual(
                rdns_mcp.call_tool("dns_validate_import", {"document": document, "mode": "replace"}),
                preview,
            )
            self.assertEqual(api.call_args.args, ("POST", "/api/v1/imports/validate?mode=replace", document))

        with patch.object(rdns_mcp, "api") as api:
            with self.assertRaisesRegex(ValueError, "preview_id"):
                rdns_mcp.call_tool("dns_start_import", {
                    "document": document, "mode": "create", "plan_hash": valid_plan,
                })
            # F-05 break-tests: malformed/control-byte preview_id, plan_hash, and if_match never reach api().
            for bad in [
                {"document": document, "mode": "create", "plan_hash": valid_plan, "preview_id": "prev_bad\x00value"},
                {"document": document, "mode": "create", "plan_hash": "sha256:short", "preview_id": valid_preview_id},
                {"document": document, "mode": "replace", "plan_hash": valid_plan, "preview_id": valid_preview_id, "if_match": "etag\x00bad"},
            ]:
                with self.assertRaises(ValueError):
                    rdns_mcp.call_tool("dns_start_import", bad)
            api.assert_not_called()

        with patch.object(rdns_mcp, "api") as api:
            with self.assertRaisesRegex(ValueError, "if_match"):
                rdns_mcp.call_tool("dns_start_import", {
                    "document": document, "mode": "replace", "plan_hash": valid_plan,
                    "preview_id": valid_preview_id,
                })
            api.assert_not_called()

        with patch.object(rdns_mcp, "api", return_value={"changed": True}) as api:
            rdns_mcp.call_tool("dns_start_import", {
                "document": document, "mode": "replace", "plan_hash": valid_plan,
                "preview_id": valid_preview_id,
                "if_match": '"zone-4-revision-9"',
            })
            self.assertEqual(api.call_args.args, (
                "POST", "/api/v1/imports?mode=replace", document,
                {
                    "X-Import-Plan": valid_plan,
                    "X-Import-Preview-Id": valid_preview_id,
                    "If-Match": '"zone-4-revision-9"',
                },
            ))

        with patch.object(rdns_mcp, "api", return_value={"changed": True}) as api:
            rdns_mcp.call_tool("dns_start_import", {
                "document": document, "mode": "create", "plan_hash": valid_plan,
                "preview_id": valid_preview_id,
            })
            self.assertEqual(api.call_args.args[-1], {
                "X-Import-Plan": valid_plan,
                "X-Import-Preview-Id": valid_preview_id,
                "If-None-Match": "*",
            })

    def test_capabilities_tool_uses_authenticated_api_endpoint(self):
        expected = {"schema_version": 1, "transports": {"doh": {"listener": {"state": "unsupported"}}}}
        with patch.object(rdns_mcp, "api", return_value=expected) as api:
            self.assertEqual(rdns_mcp.call_tool("dns_capabilities", {}), expected)
            self.assertEqual(api.call_args.args, ("GET", "/api/v1/capabilities"))

    def test_runtime_stats_tool_uses_protected_versioned_api_endpoint(self):
        with patch.object(rdns_mcp, "api", return_value={"schema_version": 1}) as api:
            self.assertEqual(rdns_mcp.call_tool("dns_runtime_stats", {}), {"schema_version": 1})
            self.assertEqual(api.call_args.args, ("GET", "/api/v1/runtime/stats"))

    def test_global_and_zone_stats_tools_use_catalogued_api_endpoints(self):
        with patch.object(rdns_mcp, "api", return_value={"schema_version": 1}) as api:
            self.assertEqual(rdns_mcp.call_tool("dns_get_stats", {}), {"schema_version": 1})
            self.assertEqual(api.call_args.args, ("GET", "/api/v1/stats"))
            self.assertEqual(
                rdns_mcp.call_tool("dns_get_zone_stats", {"name": "example.test."}),
                {"schema_version": 1},
            )
            self.assertEqual(api.call_args.args, ("GET", "/api/v1/zones/example.test/stats"))

    def test_unknown_method_returns_json_rpc_error(self):
        import json

        reply = json.loads(self.request({"jsonrpc": "2.0", "id": 7, "method": "unknown"}))
        self.assertEqual(reply["error"]["code"], -32601)


IMPORT_DOCUMENT = {"format": "secure-dns-manager.zone-export", "version": 1, "zone": {}, "records": []}
ETAG = '"zone-1-revision-2"'
# One valid call per tool, with the request it must produce. Every tool in
# TOOLS must appear here (test_every_tool_has_a_schema_enforcement_case).
VALID_CALLS = {
    "dns_capabilities": ({}, ("GET", "/api/v1/capabilities")),
    "dns_api_health": ({}, ("GET", "/api/v1/health")),
    "dns_runtime_stats": ({}, ("GET", "/api/v1/runtime/stats")),
    "dns_get_stats": ({}, ("GET", "/api/v1/stats")),
    "dns_get_zone_stats": ({"name": "example.test."}, ("GET", "/api/v1/zones/example.test/stats")),
    "dns_flush_cache": ({"name": "www.example.test."}, ("POST", "/api/v1/cache/flush", {"name": "www.example.test."})),
    "dns_query_diagnostics": (
        {"name": "www.example.test.", "rtype": "A", "dnssec_ok": True},
        ("POST", "/api/v1/diagnostics/query", {"name": "www.example.test.", "rtype": "A", "dnssec_ok": True}),
    ),
    "dns_list_audit_events": (
        {"limit": 10, "cursor": "42", "zone": "example.test.", "actor": "primary-admin", "action": "zone.create"},
        ("GET", "/api/v1/audit?limit=10&cursor=42&zone=example.test.&actor=primary-admin&action=zone.create"),
    ),
    "dns_verify_audit_chain": ({}, ("GET", "/api/v1/audit/verify")),
    "dns_list_jobs": (
        {"state": "running", "limit": 25},
        ("GET", "/api/v1/jobs?state=running&limit=25"),
    ),
    "dns_get_job": (
        {"id": "job_0123456789abcdef0123456789abcdef"},
        ("GET", "/api/v1/jobs/job_0123456789abcdef0123456789abcdef"),
    ),
    "dns_cancel_job": (
        {"id": "job_0123456789abcdef0123456789abcdef"},
        ("DELETE", "/api/v1/jobs/job_0123456789abcdef0123456789abcdef"),
    ),
    "dns_get_settings": ({}, ("GET", "/api/v1/settings")),
    "dns_update_settings": (
        {"settings": {"cache.max_ttl": 3600}, "if_match": '"settings-revision-1"'},
        ("PATCH", "/api/v1/settings", {"settings": {"cache.max_ttl": 3600}}, {"If-Match": '"settings-revision-1"'}),
    ),
    "dns_list_forward_zones": ({}, ("GET", "/api/v1/forward-zones")),
    "dns_set_forward_zone": (
        {"name": "corp.example.", "transport": "plain", "forwarders": [{"address": "192.0.2.1"}], "dnssec": False, "if_match": ETAG},
        ("PUT", "/api/v1/forward-zones/corp.example", {"transport": "plain", "forwarders": [{"address": "192.0.2.1"}], "dnssec": False}, {"If-Match": ETAG}),
    ),
    "dns_delete_forward_zone": (
        {"name": "corp.example.", "confirm_name": "corp.example.", "if_match": ETAG},
        ("DELETE", "/api/v1/forward-zones/corp.example?confirm=corp.example."),
    ),
    "dns_whoami": ({}, ("GET", "/api/v1/auth/session")),
    "dns_list_sessions": ({}, ("GET", "/api/v1/auth/sessions")),
    "dns_revoke_session": ({"id": 7, "confirm_id": 7}, ("DELETE", "/api/v1/auth/sessions/7?confirm=7")),
    "dns_list_zones": (
        {"limit": 2, "cursor": "c1", "q": "ex", "active": True, "sort": "-name"},
        ("GET", "/api/v1/zones?limit=2&cursor=c1&q=ex&active=true&sort=-name"),
    ),
    "dns_get_zone": ({"name": "example.test."}, ("GET", "/api/v1/zones/example.test")),
    "dns_export_zone": ({"name": "example.test."}, ("GET", "/api/v1/zones/example.test/export")),
    "dns_convert_zone_file": (
        {"zone": "example.test", "zone_file": "@ 60 IN SOA ns1 h 1 1 1 1 1\n"},
        ("POST", "/api/v1/imports/convert", {"zone": "example.test", "zone_file": "@ 60 IN SOA ns1 h 1 1 1 1 1\n"}),
    ),
    "dns_validate_import": (
        {"document": IMPORT_DOCUMENT, "mode": "create"},
        ("POST", "/api/v1/imports/validate?mode=create", IMPORT_DOCUMENT),
    ),
    "dns_start_import": (
        {
            "document": IMPORT_DOCUMENT,
            "mode": "replace",
            "plan_hash": "sha256:" + ("a" * 64),
            "preview_id": "prev_0123456789abcdef0123456789abcdef",
            "if_match": ETAG,
        },
        (
            "POST",
            "/api/v1/imports?mode=replace",
            IMPORT_DOCUMENT,
            {
                "X-Import-Plan": "sha256:" + ("a" * 64),
                "X-Import-Preview-Id": "prev_0123456789abcdef0123456789abcdef",
                "If-Match": ETAG,
            },
        ),
    ),
    "dns_create_zone": (
        {"name": "example.test.", "soa_mname": "ns1.example.test.", "soa_rname": "hostmaster.example.test.", "soa_ttl": 300},
        ("POST", "/api/v1/zones", {"soa_mname": "ns1.example.test.", "soa_rname": "hostmaster.example.test.", "soa_ttl": 300, "name": "example.test."}),
    ),
    "dns_update_zone": (
        {"name": "example.test.", "if_match": ETAG, "soa_refresh": 7200, "active": False},
        ("PATCH", "/api/v1/zones/example.test", {"soa_refresh": 7200, "active": False}, {"If-Match": ETAG}),
    ),
    "dns_delete_zone": (
        {"name": "example.test.", "confirm_name": "example.test.", "if_match": ETAG},
        ("DELETE", "/api/v1/zones/example.test?confirm=example.test."),
    ),
    "dns_list_records": (
        {"zone": "example.test.", "rtype": "A", "rclass": "IN", "sort": "ttl", "limit": 1000},
        ("GET", "/api/v1/zones/example.test/records?limit=1000&sort=ttl&type=A&class=IN"),
    ),
    "dns_get_record": ({"zone": "example.test.", "id": 7}, ("GET", "/api/v1/zones/example.test/records/7")),
    "dns_create_record": (
        {"zone": "example.test.", "if_match": ETAG, "name": "www.example.test.", "rtype": "A", "rdata": "192.0.2.1", "ttl": 0},
        ("POST", "/api/v1/zones/example.test/records", {"name": "www.example.test.", "rtype": "A", "rdata": "192.0.2.1", "ttl": 0}, {"If-Match": ETAG}),
    ),
    "dns_update_record": (
        {"zone": "example.test.", "id": 7, "if_match": ETAG, "ttl": 600},
        ("PUT", "/api/v1/zones/example.test/records/7", {"ttl": 600}, {"If-Match": ETAG}),
    ),
    "dns_delete_record": (
        {"zone": "example.test.", "id": 7, "confirm_id": 7, "if_match": ETAG},
        ("DELETE", "/api/v1/zones/example.test/records/7?confirm=7"),
    ),
    "dns_get_zone_dnssec": (
        {"name": "example.test."},
        ("GET", "/api/v1/zones/example.test/dnssec"),
    ),
    "dns_run_zone_dnssec_action": (
        {"name": "example.test.", "action": "start_algorithm_rollover", "algorithm": "rsa-sha256", "force": True},
        (
            "POST",
            "/api/v1/zones/example.test/dnssec/actions",
            {"action": "start_algorithm_rollover", "algorithm": "rsa-sha256", "force": True},
        ),
    ),
    "dns_get_zone_transfers": (
        {"name": "example.test."},
        ("GET", "/api/v1/zones/example.test/transfers"),
    ),
    "dns_trigger_zone_notify": (
        {"name": "example.test."},
        ("POST", "/api/v1/zones/example.test/transfers/notify"),
    ),
    "dns_list_secondary_zones": (
        {},
        ("GET", "/api/v1/secondary-zones"),
    ),
    "dns_refresh_secondary_zone": (
        {"name": "slave.test."},
        ("POST", "/api/v1/secondary-zones/slave.test/refresh"),
    ),
}


def wrong_type_values(rule):
    """Values that violate one property rule, each paired with the reason."""
    wrong = {
        "string": [(7, "of type string"), (None, "of type string"), (["x"], "of type string")],
        "integer": [("7", "of type integer"), (True, "of type integer"), (7.5, "of type integer"), (None, "of type integer")],
        "boolean": [("true", "of type boolean"), (1, "of type boolean"), (None, "of type boolean")],
        "array": [("[]", "of type array"), ({}, "of type array"), (None, "of type array")],
        "object": [("{}", "of type object"), ([], "of type object"), (None, "of type object")],
    }[rule["type"]]
    if "minimum" in rule:
        wrong.append((rule["minimum"] - 1, f"at least {rule['minimum']}"))
    if "maximum" in rule:
        wrong.append((rule["maximum"] + 1, f"at most {rule['maximum']}"))
    if "enum" in rule:
        wrong.append(("not-a-declared-value", "one of"))
    return wrong


class McpSchemaEnforcementTests(unittest.TestCase):
    """MGMT-023: every tool validates its arguments against its declared
    inputSchema before a request is built, so nothing is dropped silently."""

    def assert_rejected_without_request(self, tool, args, message):
        with patch.object(rdns_mcp, "api") as api:
            with self.assertRaisesRegex(ValueError, message):
                rdns_mcp.call_tool(tool, args)
            api.assert_not_called()

    def test_every_tool_has_a_schema_enforcement_case(self):
        self.assertEqual(set(VALID_CALLS), {tool["name"] for tool in rdns_mcp.TOOLS})

    def test_validator_understands_every_keyword_the_schemas_declare(self):
        for tool in rdns_mcp.TOOLS:
            input_schema = tool["inputSchema"]
            self.assertEqual(set(input_schema), {"type", "properties", "required", "additionalProperties"}, tool["name"])
            self.assertIs(input_schema["additionalProperties"], False, tool["name"])
            self.assertLessEqual(set(input_schema["required"]), set(input_schema["properties"]), tool["name"])
            for key, rule in input_schema["properties"].items():
                self.assertIn(rule["type"], rdns_mcp.JSON_TYPES, f"{tool['name']}.{key}")
                self.assertLessEqual(set(rule), {"type", "minimum", "maximum", "enum", "items"}, f"{tool['name']}.{key}")

    def test_an_unknown_tool_is_rejected_without_a_request(self):
        self.assert_rejected_without_request("dns_drop_everything", {}, "unknown tool")

    def test_a_forward_zone_delete_needs_the_exact_name_and_a_set_needs_a_list(self):
        self.assert_rejected_without_request(
            "dns_delete_forward_zone",
            {"name": "corp.example.", "confirm_name": "example.", "if_match": ETAG},
            "confirm_name must exactly match name",
        )
        self.assert_rejected_without_request(
            "dns_set_forward_zone",
            {"name": "corp.example.", "transport": "plain", "forwarders": "192.0.2.1", "if_match": ETAG},
            "forwarders must be of type array",
        )

    def test_update_record_requires_a_mutable_field_beyond_if_match(self):
        self.assert_rejected_without_request(
            "dns_update_record",
            {"zone": "example.test.", "id": 7, "if_match": ETAG},
            "at least one record field",
        )

    def test_job_tools_reject_malformed_job_id_and_start_import_supports_async_mode(self):
        for tool in ("dns_get_job", "dns_cancel_job"):
            self.assert_rejected_without_request(tool, {"id": "../etc/passwd"}, "invalid format")
            self.assert_rejected_without_request(tool, {"id": "job_nothex"}, "invalid format")
        self.assert_rejected_without_request("dns_update_settings", {"settings": {}}, "at least one setting")
        with patch.object(rdns_mcp, "api", return_value={"id": "job_0123456789abcdef0123456789abcdef", "state": "queued"}) as api:
            rdns_mcp.call_tool(
                "dns_start_import",
                {
                    "document": IMPORT_DOCUMENT,
                    "mode": "create",
                    "plan_hash": "sha256:" + ("a" * 64),
                    "preview_id": "prev_0123456789abcdef0123456789abcdef",
                    "async_mode": True,
                },
            )
            api.assert_called_once_with(
                "POST",
                "/api/v1/imports?mode=create&async=true",
                IMPORT_DOCUMENT,
                {
                    "X-Import-Plan": "sha256:" + ("a" * 64),
                    "X-Import-Preview-Id": "prev_0123456789abcdef0123456789abcdef",
                    "If-None-Match": "*",
                },
            )

    def test_api_errors_name_the_code_field_and_request_id(self):
        error = rdns_mcp.ApiCallError(
            409,
            b'{"error":"record already exists","code":"record_exists","field":"name","request_id":"r-1"}',
            "header-id",
        )
        self.assertEqual(
            str(error), "API HTTP 409: record already exists (code: record_exists, field: name, request_id: r-1)"
        )
        self.assertEqual((error.code, error.field, error.request_id), ("record_exists", "name", "r-1"))
        # A body that is not an API error keeps the header's request ID.
        self.assertEqual(
            str(rdns_mcp.ApiCallError(502, b"Bad Gateway", "proxy-9")), "API HTTP 502: request failed (request_id: proxy-9)"
        )
        self.assertEqual(str(rdns_mcp.ApiCallError(500, b"", None)), "API HTTP 500: request failed")

    def test_tools_call_reports_a_schema_violation_as_a_tool_error(self):
        import json

        output = io.StringIO()
        with patch.object(rdns_mcp, "api") as api, contextlib.redirect_stdout(output):
            rdns_mcp.handle({
                "jsonrpc": "2.0", "id": 9, "method": "tools/call",
                "params": {"name": "dns_get_record", "arguments": {"zone": "example.test", "id": "7"}},
            })
        api.assert_not_called()
        reply = json.loads(output.getvalue())
        self.assertTrue(reply["result"]["isError"])
        self.assertEqual(reply["result"]["content"][0]["text"], "id must be of type integer")


def schema_enforcement_test(tool):
    def test(self):
        args, expected_request = VALID_CALLS[tool]
        input_schema = rdns_mcp.TOOL_SCHEMAS[tool]

        with self.subTest(case="valid call"), patch.object(rdns_mcp, "api", return_value={}) as api:
            rdns_mcp.call_tool(tool, dict(args))
            api.assert_called_once()
            self.assertEqual(api.call_args.args, expected_request)

        with self.subTest(case="unknown argument"):
            self.assert_rejected_without_request(tool, {**args, "unexpected": "x"}, "^unknown arguments: unexpected$")

        with self.subTest(case="arguments not an object"):
            self.assert_rejected_without_request(tool, [args], "^arguments must be a JSON object$")

        for key in input_schema["required"]:
            with self.subTest(case="missing required", argument=key):
                partial = {name: value for name, value in args.items() if name != key}
                self.assert_rejected_without_request(tool, partial, f"^missing required arguments: {key}$")

        for key, rule in input_schema["properties"].items():
            for value, reason in wrong_type_values(rule):
                with self.subTest(case="wrong type", argument=key, value=value):
                    self.assert_rejected_without_request(tool, {**args, key: value}, f"^{key} must be {reason}")

    test.__name__ = f"test_{tool}_enforces_its_input_schema"
    test.__doc__ = f"{tool}: unknown, missing, wrongly typed and out-of-range arguments never reach the API."
    return test


for _tool in VALID_CALLS:
    setattr(McpSchemaEnforcementTests, f"test_{_tool}_enforces_its_input_schema", schema_enforcement_test(_tool))


class McpTransportRuleTests(unittest.TestCase):
    """SEC-003, client side: the bearer token goes over HTTPS, or over plain
    HTTP only to a loopback address unless RDNS_ALLOW_PLAIN_HTTP=1; a refused
    URL fails before either opener is used, so no connection is made."""

    def call_with(self, url: str, allow: str | None = None):
        from unittest.mock import MagicMock

        response = MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = b"{}"
        response.headers.get.return_value = None
        env = {} if allow is None else {"RDNS_ALLOW_PLAIN_HTTP": allow}
        with patch.object(rdns_mcp, "API_URL", url), patch.object(rdns_mcp, "TOKEN", "transport-test-token"), patch.dict(
            rdns_mcp.os.environ, env, clear=False
        ), patch.object(rdns_mcp.PLAIN_HTTP_OPENER, "open", return_value=response) as plain, patch.object(
            rdns_mcp.HTTPS_OPENER, "open", return_value=response
        ) as tls:
            if allow is None:
                rdns_mcp.os.environ.pop("RDNS_ALLOW_PLAIN_HTTP", None)
            error = None
            try:
                rdns_mcp.api("GET", "/api/v1/health")
            except rdns_mcp.TransportRefused as refused:
                error = refused
        return error, plain.call_count, tls.call_count

    def test_plain_http_to_a_remote_host_is_refused_before_any_request(self):
        # Names that only look like loopback are remote: the rule matches the
        # exact name "localhost" or a loopback address, never a prefix.
        for url in [
            "http://192.0.2.10:1",
            "http://dns.example.net:8080",
            "http://[2001:db8::1]:8080",
            "HTTP://192.0.2.10",
            "http://localhost.example.net:8080",
            "http://127.0.0.1.example.net:8080",
        ]:
            with self.subTest(url=url):
                error, plain, tls = self.call_with(url)
                self.assertIsNotNone(error)
                self.assertIn("refusing to send the API token over plain HTTP", str(error))
                self.assertEqual((plain, tls), (0, 0))
        for value in ["0", "true", ""]:
            with self.subTest(allow=value):
                error, plain, tls = self.call_with("http://192.0.2.10:1", value)
                self.assertIsNotNone(error)
                self.assertEqual((plain, tls), (0, 0))

    def test_a_url_without_http_scheme_or_host_is_refused(self):
        for url in ["ftp://127.0.0.1", "file:///etc/passwd", "http://", "127.0.0.1:8080"]:
            with self.subTest(url=url):
                error, plain, tls = self.call_with(url)
                self.assertIsNotNone(error)
                self.assertEqual((plain, tls), (0, 0))

    def test_loopback_and_opted_in_plain_http_skip_proxies_and_https_keeps_them(self):
        for url in ["http://127.0.0.1:8080", "http://127.0.0.2:8080", "http://localhost:8080", "http://[::1]:8080"]:
            with self.subTest(url=url):
                self.assertEqual(self.call_with(url), (None, 1, 0))
        self.assertEqual(self.call_with("http://192.0.2.10:1", "1"), (None, 1, 0))
        self.assertEqual(self.call_with("https://dns.example.net"), (None, 0, 1))
        # test_rdns_mcp_http checks that an HTTP proxy from the environment
        # never receives a plain-HTTP request.

    def test_tool_result_over_1mib_is_rejected_without_truncation(self):
        replies = []
        oversized = {"blob": "x" * (rdns_mcp.MAX_TOOL_RESULT_BYTES + 16)}
        with unittest.mock.patch.object(rdns_mcp, "call_tool", return_value=oversized), unittest.mock.patch.object(
            rdns_mcp, "reply", side_effect=lambda req_id, result=None, error=None: replies.append((req_id, result, error))
        ):
            rdns_mcp.handle({"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "dns_list_zones"}})
        self.assertEqual(len(replies), 1)
        _, result, error = replies[0]
        self.assertIsNone(error)
        self.assertTrue(result["isError"])
        self.assertIn("inline limit", result["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()

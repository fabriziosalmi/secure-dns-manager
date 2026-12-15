"""Exercise the MCP stdio process against an HTTP API test server."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


MCP_SCRIPT = pathlib.Path(__file__).with_name("rdns_mcp.py")
TEST_TOKEN = "mcp-http-integration-test-token"


class ApiHandler(BaseHTTPRequestHandler):
    requests: list[tuple[str, str | None]] = []
    post_requests: list[tuple[str, str | None, str | None, str | None, dict]] = []

    def do_GET(self) -> None:
        self.requests.append((self.path, self.headers.get("Authorization")))
        if self.path == "/api/v1/health":
            status, payload = 200, {"status": "ok"}
        elif self.path == "/api/v1/runtime/stats":
            status, payload = 200, {"schema_version": 1, "cache": {"hits": 4}}
        elif self.path == "/api/v1/zones?limit=2&q=integration":
            status, payload = 200, {"items": [{"id": 3, "name": "integration.example.", "revision": 8, "etag": '"zone-3-revision-8"'}], "next_cursor": None}
        elif self.path == "/api/v1/zones/integration.example/export":
            status, payload = 200, {
                "format": "secure-dns-manager.zone-export",
                "version": 1,
                "exported_at": "2026-11-03T12:00:00.000000Z",
                "zone": {"name": "integration.example.", "active": False, "soa": {
                    "mname": "ns1.integration.example.", "rname": "hostmaster.integration.example.",
                    "serial": 8, "refresh": 3600, "retry": 900, "expire": 604800,
                    "minimum": 300, "ttl": 3600,
                }},
                "records": [],
            }
        elif self.path == "/api/v1/zones/missing.example":
            status, payload = 404, {"error": "zone not found", "code": "zone_not_found", "request_id": "stub-req-1"}
        elif self.path == "/api/v1/zones/missing.example/records?limit=1":
            status, payload = 400, {"error": "limit must be between 1 and 1000", "code": "value_out_of_range", "field": "limit", "params": {"min": 1, "max": 1000}}
        else:
            status, payload = 404, {"error": "not found"}
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if self.path.startswith("/api/v1/zones/missing.example"):
            self.send_header("X-Request-Id", "stub-header-2")
        if self.path.endswith("/export"):
            self.send_header("ETag", '"zone-3-revision-8"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        document = json.loads(self.rfile.read(length))
        self.post_requests.append((
            self.path,
            self.headers.get("Authorization"),
            self.headers.get("X-Import-Plan"),
            self.headers.get("X-Import-Preview-Id"),
            self.headers.get("If-Match") or self.headers.get("If-None-Match"),
            document,
        ))
        if self.path == "/api/v1/imports/validate?mode=replace":
            payload = {"schema_version": 1, "mode": "replace", "zone": "integration.example.", "base_etag": '"zone-3-revision-8"', "plan_hash": "sha256:" + ("a" * 64), "preview_id": "prev_0123456789abcdef0123456789abcdef", "preview_expires_at": "2026-12-15T23:59:00.000000Z", "creates": 0, "updates": 0, "deletes": 0, "record_changes": [], "soa_changes": [], "conflicts": [], "warnings": [], "canonicalization_notices": []}
        elif self.path == "/api/v1/imports?mode=replace":
            payload = {"schema_version": 1, "mode": "replace", "changed": True, "creates": 0, "updates": 0, "deletes": 0}
        else:
            self.send_error(404)
            return
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


class McpHttpIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        ApiHandler.requests = []
        ApiHandler.post_requests = []
        cls.api_server = ThreadingHTTPServer(("127.0.0.1", 0), ApiHandler)
        cls.api_thread = threading.Thread(target=cls.api_server.serve_forever, daemon=True)
        cls.api_thread.start()
        host, port = cls.api_server.server_address
        cls.api_url = f"http://{host}:{port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.api_server.shutdown()
        cls.api_server.server_close()
        cls.api_thread.join(timeout=5)

    def setUp(self) -> None:
        env = os.environ.copy()
        env["RDNS_API_URL"] = self.api_url
        env["RDNS_API_TOKEN"] = TEST_TOKEN
        self.process = subprocess.Popen(
            [sys.executable, str(MCP_SCRIPT)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=env,
        )
        self.request_id = 0

    def tearDown(self) -> None:
        if self.process.stdin and not self.process.stdin.closed:
            self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
        if self.process.stderr:
            stderr = self.process.stderr.read()
            self.assertEqual(stderr, "")
        if self.process.stdout:
            self.process.stdout.close()
        if self.process.stderr:
            self.process.stderr.close()

    def request(self, method: str, params: dict | None = None) -> dict:
        self.request_id += 1
        message = {
            "jsonrpc": "2.0",
            "id": self.request_id,
            "method": method,
            "params": params or {},
        }
        assert self.process.stdin is not None
        assert self.process.stdout is not None
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        self.assertTrue(line, "MCP process exited without a JSON-RPC response")
        response = json.loads(line)
        self.assertEqual(response.get("id"), self.request_id)
        return response

    def test_stdio_tool_calls_reach_authenticated_http_api(self) -> None:
        initialized = self.request(
            "initialize",
            {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
        )
        self.assertEqual(initialized["result"]["protocolVersion"], "2025-11-25")

        health = self.request("tools/call", {"name": "dns_api_health", "arguments": {}})
        self.assertFalse(health["result"]["isError"])
        self.assertEqual(json.loads(health["result"]["content"][0]["text"]), {"status": "ok"})

        stats = self.request("tools/call", {"name": "dns_runtime_stats", "arguments": {}})
        self.assertFalse(stats["result"]["isError"])
        self.assertEqual(json.loads(stats["result"]["content"][0]["text"]), {"schema_version": 1, "cache": {"hits": 4}})

        zones = self.request("tools/call", {"name": "dns_list_zones", "arguments": {"limit": 2, "q": "integration"}})
        self.assertFalse(zones["result"]["isError"])
        self.assertEqual(
            json.loads(zones["result"]["content"][0]["text"]),
            {"items": [{"id": 3, "name": "integration.example.", "revision": 8, "etag": '"zone-3-revision-8"'}], "next_cursor": None},
        )

        exported = self.request(
            "tools/call",
            {"name": "dns_export_zone", "arguments": {"name": "integration.example."}},
        )
        self.assertFalse(exported["result"]["isError"])
        export_document = json.loads(exported["result"]["content"][0]["text"])
        self.assertEqual(export_document["format"], "secure-dns-manager.zone-export")
        self.assertEqual(export_document["version"], 1)
        self.assertNotIn("etag", export_document)
        self.assertNotIn("id", export_document["zone"])

        document = {"format": "secure-dns-manager.zone-export", "version": 1, "zone": {"name": "integration.example."}, "records": []}
        preview = self.request("tools/call", {
            "name": "dns_validate_import", "arguments": {"document": document, "mode": "replace"},
        })
        self.assertFalse(preview["result"]["isError"])
        self.assertEqual(json.loads(preview["result"]["content"][0]["text"])["plan_hash"], "sha256:" + ("a" * 64))
        applied = self.request("tools/call", {
            "name": "dns_start_import", "arguments": {
                "document": document, "mode": "replace", "plan_hash": "sha256:" + ("a" * 64),
                "preview_id": "prev_0123456789abcdef0123456789abcdef",
                "if_match": '"zone-3-revision-8"',
            },
        })
        self.assertFalse(applied["result"]["isError"])
        self.assertTrue(json.loads(applied["result"]["content"][0]["text"])["changed"])

        requests = ApiHandler.requests
        self.assertEqual(
            requests,
            [
                ("/api/v1/health", f"Bearer {TEST_TOKEN}"),
                ("/api/v1/runtime/stats", f"Bearer {TEST_TOKEN}"),
                ("/api/v1/zones?limit=2&q=integration", f"Bearer {TEST_TOKEN}"),
                ("/api/v1/zones/integration.example/export", f"Bearer {TEST_TOKEN}"),
            ],
        )
        self.assertEqual(ApiHandler.post_requests, [
            ("/api/v1/imports/validate?mode=replace", f"Bearer {TEST_TOKEN}", None, None, None, document),
            ("/api/v1/imports?mode=replace", f"Bearer {TEST_TOKEN}", "sha256:" + ("a" * 64), "prev_0123456789abcdef0123456789abcdef", '"zone-3-revision-8"', document),
        ])

        denied_delete = self.request(
            "tools/call",
            {
                "name": "dns_delete_zone",
                "arguments": {"name": "integration.example", "confirm_name": "wrong.example"},
            },
        )
        self.assertTrue(denied_delete["result"]["isError"])
        self.assertEqual(len(ApiHandler.requests), 4, "a rejected delete must not reach the API")

    def test_an_api_error_reaches_the_tool_result_with_its_code_and_request_id(self) -> None:
        """MGMT-025: a failed call is a tool error whose text carries the
        server's message, stable code, field and request ID; the ID comes
        from the body, or from X-Request-Id when the body has none."""
        try:
            missing = self.request(
                "tools/call", {"name": "dns_get_zone", "arguments": {"name": "missing.example"}}
            )
            self.assertTrue(missing["result"]["isError"])
            self.assertEqual(
                missing["result"]["content"][0]["text"],
                "API HTTP 404: zone not found (code: zone_not_found, request_id: stub-req-1)",
            )
            invalid = self.request(
                "tools/call",
                {"name": "dns_list_records", "arguments": {"zone": "missing.example", "limit": 1}},
            )
            self.assertTrue(invalid["result"]["isError"])
            self.assertEqual(
                invalid["result"]["content"][0]["text"],
                "API HTTP 400: limit must be between 1 and 1000 (code: value_out_of_range, field: limit, request_id: stub-header-2)",
            )
        finally:
            # The other test counts every request the stub saw.
            ApiHandler.requests.clear()


class RecordingHandler(BaseHTTPRequestHandler):
    """Any request: record its line and Authorization header, answer 200 {}."""

    seen: list[tuple[str, str | None]] = []

    def record(self) -> None:
        self.seen.append((self.requestline, self.headers.get("Authorization")))
        body = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = record

    def log_message(self, _format: str, *_args: object) -> None:
        return


class RedirectingHandler(BaseHTTPRequestHandler):
    """The API answers with a redirect to another listener: (status, target)
    per path, set by the test."""

    redirects: dict[str, tuple[int, str]] = {}
    seen: list[str] = []

    def redirect(self) -> None:
        self.seen.append(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        if length:
            self.rfile.read(length)
        status, location = self.redirects[self.path]
        self.send_response(status)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = redirect

    def log_message(self, _format: str, *_args: object) -> None:
        return


class ProxyRecorder(RecordingHandler):
    """An HTTP proxy that only records what reaches it."""

    seen: list[tuple[str, str | None]] = []


def start_server(handler) -> tuple[ThreadingHTTPServer, threading.Thread, int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, server.server_address[1]


class McpTransportSafetyTests(unittest.TestCase):
    """SEC-003 (MGMT-A-5, MGMT-A-17): the adapter never sends the bearer
    token to a redirect target, over plain HTTP to a remote host, or through
    an HTTP proxy in clear."""

    def setUp(self) -> None:
        RecordingHandler.seen = []
        RedirectingHandler.seen = []
        ProxyRecorder.seen = []
        self.servers = []

    def tearDown(self) -> None:
        for server, thread in self.servers:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def server(self, handler) -> int:
        server, thread, port = start_server(handler)
        self.servers.append((server, thread))
        return port

    def run_mcp(self, env_overrides: dict[str, str], messages: list[dict]) -> tuple[list[dict], str, int]:
        env = {key: value for key, value in os.environ.items() if key.lower() not in {"http_proxy", "https_proxy", "all_proxy", "no_proxy", "rdns_allow_plain_http"}}
        env["RDNS_API_TOKEN"] = TEST_TOKEN
        env.update(env_overrides)
        stdin = "".join(json.dumps(message) + "\n" for message in messages)
        completed = subprocess.run(
            [sys.executable, str(MCP_SCRIPT)], input=stdin, capture_output=True, text=True, env=env, timeout=60,
        )
        replies = [json.loads(line) for line in completed.stdout.splitlines() if line.strip()]
        return replies, completed.stderr, completed.returncode

    @staticmethod
    def tool(request_id: int, name: str, arguments: dict) -> dict:
        return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": {"name": name, "arguments": arguments}}

    def test_a_redirect_to_another_host_or_port_is_refused_and_the_token_is_not_sent_there(self):
        target = self.server(RecordingHandler)
        api = self.server(RedirectingHandler)
        document = {"format": "secure-dns-manager.zone-export", "version": 1, "zone": {"name": "example.test."}, "records": []}
        RedirectingHandler.redirects = {
            # Another host name and another port.
            "/api/v1/capabilities": (302, f"http://localhost:{target}/api/v1/capabilities"),
            # The same address, another port, a method-preserving redirect.
            "/api/v1/health": (308, f"http://127.0.0.1:{target}/api/v1/health"),
            "/api/v1/runtime/stats": (301, f"http://localhost:{target}/stats"),
            "/api/v1/imports/validate?mode=replace": (307, f"http://localhost:{target}/validate"),
            "/api/v1/zones": (303, f"http://127.0.0.1:{target}/zones"),
        }
        replies, stderr, code = self.run_mcp(
            {"RDNS_API_URL": f"http://127.0.0.1:{api}"},
            [
                self.tool(1, "dns_capabilities", {}),
                self.tool(2, "dns_api_health", {}),
                self.tool(3, "dns_runtime_stats", {}),
                self.tool(4, "dns_validate_import", {"document": document, "mode": "replace"}),
                self.tool(5, "dns_create_zone", {"name": "example.test.", "soa_mname": "ns1.example.test.", "soa_rname": "hostmaster.example.test."}),
            ],
        )
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual([reply["id"] for reply in replies], [1, 2, 3, 4, 5])
        for reply in replies:
            self.assertTrue(reply["result"]["isError"], reply)
            self.assertIn("does not follow redirects", reply["result"]["content"][0]["text"])
        self.assertEqual(sorted(RedirectingHandler.seen), sorted(RedirectingHandler.redirects))
        self.assertEqual(RecordingHandler.seen, [], "a redirect target received a request")

    def test_plain_http_to_a_remote_host_is_refused_at_startup(self):
        # 192.0.2.0/24 is TEST-NET-1: never routed, and never contacted here.
        replies, stderr, code = self.run_mcp(
            {"RDNS_API_URL": "http://192.0.2.10:1"}, [self.tool(1, "dns_api_health", {})]
        )
        self.assertEqual(code, 2)
        self.assertEqual(replies, [])
        self.assertIn("refusing to send the API token over plain HTTP to 192.0.2.10", stderr)
        self.assertNotIn(TEST_TOKEN, stderr)

    def test_plain_http_to_loopback_bypasses_an_http_proxy(self):
        api = self.server(RecordingHandler)
        proxy = self.server(ProxyRecorder)
        replies, stderr, code = self.run_mcp(
            {"RDNS_API_URL": f"http://127.0.0.1:{api}", "HTTP_PROXY": f"http://127.0.0.1:{proxy}", "http_proxy": f"http://127.0.0.1:{proxy}"},
            [self.tool(1, "dns_api_health", {})],
        )
        self.assertEqual((code, stderr), (0, ""))
        self.assertFalse(replies[0]["result"]["isError"], replies)
        self.assertEqual(ProxyRecorder.seen, [], "the HTTP proxy received the request")
        self.assertEqual(RecordingHandler.seen, [("GET /api/v1/health HTTP/1.1", f"Bearer {TEST_TOKEN}")])


if __name__ == "__main__":
    unittest.main()

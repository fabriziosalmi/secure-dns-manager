"""Opt-in CRUD smoke test against a live rDNS API through the MCP stdio server."""

from __future__ import annotations

import json
import os
import pathlib
import secrets
import subprocess
import sys
import unittest
import urllib.error
import urllib.parse
import urllib.request


MCP_SCRIPT = pathlib.Path(__file__).with_name("rdns_mcp.py")


@unittest.skipUnless(
    os.environ.get("RDNS_RUN_LIVE_MCP_TESTS") == "1",
    "set RDNS_RUN_LIVE_MCP_TESTS=1 to run authenticated live MCP CRUD smoke tests",
)
class LiveMcpCrudTests(unittest.TestCase):
    def test_zone_and_record_crud_through_live_api(self) -> None:
        if not os.environ.get("RDNS_API_TOKEN"):
            self.fail("RDNS_API_TOKEN must be provided by the local secret environment")

        process = subprocess.Popen(
            [sys.executable, str(MCP_SCRIPT)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=os.environ.copy(),
        )
        request_id = 0
        zone = f"mcp-live-{secrets.token_hex(4)}.test."
        zone_created = False

        def request(method: str, params: dict | None = None) -> dict:
            nonlocal request_id
            request_id += 1
            assert process.stdin is not None
            assert process.stdout is not None
            process.stdin.write(
                json.dumps({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}})
                + "\n"
            )
            process.stdin.flush()
            line = process.stdout.readline()
            if not line:
                raise AssertionError("MCP process exited without a JSON-RPC response")
            response = json.loads(line)
            if response.get("id") != request_id:
                raise AssertionError("MCP returned a response with an unexpected request id")
            return response

        def tool(name: str, arguments: dict | None = None) -> str:
            response = request("tools/call", {"name": name, "arguments": arguments or {}})
            result = response.get("result", {})
            if result.get("isError"):
                raise AssertionError(result.get("content", [{}])[0].get("text", "MCP tool failed"))
            return result.get("content", [{}])[0].get("text", "")

        def delete_zone_directly() -> None:
            base = os.environ.get("RDNS_API_URL", "http://127.0.0.1:8080").rstrip("/")
            path = "/api/v1/zones/" + urllib.parse.quote(zone.rstrip("."), safe="-._~")
            read = urllib.request.Request(
                base + path,
                headers={"Authorization": "Bearer " + os.environ["RDNS_API_TOKEN"]},
            )
            with urllib.request.urlopen(read, timeout=20) as response:
                etag = response.headers["ETag"]
            request = urllib.request.Request(
                base + path,
                method="DELETE",
                headers={"Authorization": "Bearer " + os.environ["RDNS_API_TOKEN"], "If-Match": etag},
            )
            try:
                with urllib.request.urlopen(request, timeout=20) as response:
                    if response.status != 204:
                        raise AssertionError("live cleanup returned an unexpected status")
            except urllib.error.HTTPError as error:
                raise AssertionError(f"live cleanup failed with HTTP {error.code}") from None

        try:
            initialized = request(
                "initialize",
                {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "live-smoke", "version": "1"}},
            )
            self.assertEqual(initialized["result"]["protocolVersion"], "2025-11-25")
            self.assertEqual(json.loads(tool("dns_api_health")), {"status": "ok"})

            created = json.loads(
                tool(
                    "dns_create_zone",
                    {
                        "name": zone,
                        "soa_mname": f"ns1.{zone}",
                        "soa_rname": f"hostmaster.{zone}",
                    },
                )
            )
            zone_created = True
            self.assertEqual(created["name"], zone)
            self.assertEqual(json.loads(tool("dns_get_zone", {"name": zone}))["id"], created["id"])

            record = json.loads(
                tool(
                    "dns_create_record",
                    {
                        "zone": zone,
                        "if_match": created["etag"],
                        "name": f"www.{zone}",
                        "rtype": "A",
                        "rclass": "IN",
                        "ttl": 300,
                        "rdata": "192.0.2.30",
                    },
                )
            )
            record_id = record["id"]
            records = json.loads(tool("dns_list_records", {"zone": zone}))
            self.assertEqual([item["id"] for item in records["items"]], [record_id])

            updated = json.loads(
                tool(
                    "dns_update_record",
                    {"zone": zone, "id": record_id, "if_match": records["etag"], "ttl": 600, "rdata": "192.0.2.31"},
                )
            )
            self.assertEqual(updated["rdata"], "192.0.2.31")
            self.assertEqual(updated["ttl"], 600)

            tool("dns_delete_record", {"zone": zone, "id": record_id, "confirm_id": record_id, "if_match": updated["etag"]})
            records = json.loads(tool("dns_list_records", {"zone": zone}))
            self.assertEqual(records["items"], [])
            zone_state = json.loads(tool("dns_get_zone", {"name": zone}))
            tool("dns_update_zone", {"name": zone, "if_match": zone_state["etag"], "soa_refresh": 1800})
            self.assertEqual(json.loads(tool("dns_get_zone", {"name": zone}))["soa_refresh"], 1800)
            zone_state = json.loads(tool("dns_get_zone", {"name": zone}))
            tool("dns_delete_zone", {"name": zone, "confirm_name": zone, "if_match": zone_state["etag"]})
            zone_created = False
        finally:
            cleanup_error = None
            if zone_created:
                try:
                    if process.poll() is None:
                        zone_state = json.loads(tool("dns_get_zone", {"name": zone}))
                        tool("dns_delete_zone", {"name": zone, "confirm_name": zone, "if_match": zone_state["etag"]})
                    else:
                        delete_zone_directly()
                except Exception as error:
                    try:
                        delete_zone_directly()
                    except Exception as direct_error:
                        cleanup_error = f"MCP cleanup failed ({error}); API cleanup failed ({direct_error})"
            if process.stdin and not process.stdin.closed:
                process.stdin.close()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            self.assertEqual(process.returncode, 0, "MCP process exited unsuccessfully")
            if process.stderr:
                stderr = process.stderr.read()
                self.assertEqual(stderr, "")
            if process.stdout:
                process.stdout.close()
            if process.stderr:
                process.stderr.close()
            if cleanup_error:
                self.fail(cleanup_error)


if __name__ == "__main__":
    unittest.main()

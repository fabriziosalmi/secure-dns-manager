"""MGMT-024 retry policy: the MCP adapter never resends a write on its own."""

from __future__ import annotations

import importlib.util
import pathlib
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch


MODULE_PATH = pathlib.Path(__file__).with_name("rdns_mcp.py")
SPEC = importlib.util.spec_from_file_location("rdns_mcp_retry_under_test", MODULE_PATH)
rdns_mcp = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rdns_mcp)

ETAG = '"zone-3-revision-8"'
IMPORT_DOCUMENT = {"format": "secure-dns-manager.zone-export", "version": 1, "zone": {}, "records": []}
WRITES = [
    ("dns_create_zone", {"name": "retry.example.", "soa_mname": "ns1.retry.example.", "soa_rname": "hostmaster.retry.example."}),
    ("dns_update_zone", {"name": "retry.example.", "if_match": ETAG, "soa_refresh": 1800}),
    ("dns_delete_zone", {"name": "retry.example.", "confirm_name": "retry.example.", "if_match": ETAG}),
    ("dns_create_record", {"zone": "retry.example.", "if_match": ETAG, "name": "www.retry.example.", "rtype": "TXT", "rdata": '"x"'}),
    ("dns_update_record", {"zone": "retry.example.", "id": 7, "if_match": ETAG, "ttl": 600}),
    ("dns_delete_record", {"zone": "retry.example.", "id": 7, "confirm_id": 7, "if_match": ETAG}),
    ("dns_start_import", {"document": IMPORT_DOCUMENT, "mode": "replace", "plan_hash": "sha256:" + ("a" * 64), "preview_id": "prev_0123456789abcdef0123456789abcdef", "if_match": ETAG}),
]


class DroppingHandler(BaseHTTPRequestHandler):
    """Reads each write in full, then closes the connection without a reply:
    the client cannot know whether the write was applied."""

    received: list[tuple[str, str]] = []

    def drop(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.received.append((self.command, self.path))
        self.close_connection = True

    do_POST = do_PUT = do_PATCH = do_DELETE = drop

    def log_message(self, _format: str, *_args: object) -> None:
        return


class WriteRetryPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), DroppingHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        DroppingHandler.received = []
        url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.patches = [patch.object(rdns_mcp, "API_URL", url), patch.object(rdns_mcp, "TOKEN", "retry-policy-token")]
        for active in self.patches:
            active.start()

    def tearDown(self) -> None:
        for active in self.patches:
            active.stop()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def test_a_write_whose_response_is_lost_is_sent_exactly_once(self) -> None:
        for tool, args in WRITES:
            with self.subTest(tool=tool):
                before = len(DroppingHandler.received)
                with self.assertRaises(Exception):
                    rdns_mcp.call_tool(tool, args)
                self.assertEqual(len(DroppingHandler.received) - before, 1, DroppingHandler.received[before:])


if __name__ == "__main__":
    unittest.main()

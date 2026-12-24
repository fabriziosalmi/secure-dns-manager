# rDNS MCP server

`rdns_mcp.py` is a stdio MCP server that calls the rDNS management API. It uses only Python's standard library; DNS database credentials stay inside rDNS, and MCP receives only the API bearer token.

## Configuration

Set `RDNS_API_URL` to the management API origin and `RDNS_API_TOKEN` to the API token. In the Compose deployment, the UI proxy is available at `http://127.0.0.1:8081`; the API container port itself is not published.

The adapter sends the token only over HTTPS, or over plain HTTP to a loopback address (`127.0.0.0/8`, `::1` or `localhost`). With any other `http://` URL it exits at startup with an error and sends nothing, unless `RDNS_ALLOW_PLAIN_HTTP=1` records that the network between the adapter and the API is trusted. A plain-HTTP request never goes through an HTTP proxy from the environment, which would see the token in clear. The adapter never follows a redirect: a 3xx answer is a tool error and the token is not sent to the new location, so `RDNS_API_URL` must be the API address itself.

Example MCP client configuration:

```json
{
  "mcpServers": {
    "rdns": {
      "command": "python3",
      "args": ["/absolute/path/to/pdns-rust/mcp/rdns_mcp.py"],
      "env": {
        "RDNS_API_URL": "http://127.0.0.1:8081",
        "RDNS_API_TOKEN": "<load this from your local secret manager>"
      }
    }
  }
}
```

The token value is deliberately a placeholder; keep the real value in the MCP client's local secret configuration, not in a checked-in file.

## Tools

- `dns_capabilities` reports effective server mode and independent listener/upstream transport state.
- `dns_list_zones`, `dns_get_zone`, `dns_create_zone`, `dns_update_zone`, `dns_delete_zone`
- `dns_export_zone` returns one versioned `secure-dns-manager.zone-export` JSON snapshot, including inactive records, through the same authenticated REST endpoint as the CLI and UI. The server caps the document at 1 MiB.
- `dns_convert_zone_file` converts a BIND zone file to the JSON document the two import tools take, without side effects.
- `dns_validate_import` returns a side-effect-free diff and reviewed plan hash for canonical JSON v1 imports.
- `dns_start_import` applies that plan; replacement requires the exact `base_etag` from preview, while create uses create-if-absent semantics. The source document is sent only when this tool is called.
- `dns_list_records`, `dns_create_record`, `dns_update_record`, `dns_delete_record`

The MCP tool inputs and API validation are the same as the REST contract in [docs/api.md](../docs/api.md). Every tool checks its arguments against its declared input schema before it calls the API: an unknown argument, a missing required argument, a value of the wrong type, an integer out of range or a value outside an enum is reported as a tool error and no request is sent. Delete tools require a matching confirmation argument (`confirm_name` or `confirm_id`) which is checked locally and forwarded to the API as the `confirm` query parameter for server-side verification. Notifications produce no response on stdout; diagnostics go to stderr so they do not corrupt MCP framing. A failed API call is a tool error whose text is `API HTTP <status>: <message> (code: <code>, field: <field>, request_id: <id>)`, with the stable code, field and request ID from the API error body (see [Errors](../docs/api.md#errors)); quote the request ID to find the matching server log line.

Writes to existing zones require `if_match`, copied from the `etag` returned by `dns_get_zone`, `dns_list_records`, or the corresponding mutation result. `dns_list_records` returns one page as `{ "items": [...], "next_cursor": "..." | null, "etag": "..." }` and `dns_list_zones` returns `{ "items": [...], "next_cursor": ... }`; pass `next_cursor` back as `cursor` with the same sort and filters until it is null. `limit` is 1 to 1000 (default 100). `sort` is one of the API values in the tool schema (`name`, `type`, `ttl` or `active` for records, `name` or `active` for zones, each optionally prefixed with `-` for descending; see docs/api.md, Pagination). A record listing that spans a zone change fails with HTTP 412 and must start again. This passes the same strong `If-Match` precondition enforced by REST; stale writes fail with HTTP 412 and must be reviewed against a fresh read.

For import, call `dns_validate_import` first with `mode` set explicitly to `create` or `replace`. Inspect every diff entry and warning. Then call `dns_start_import` with the unchanged document, returned `plan_hash`, and `base_etag` as `if_match` for replacement. Creation is guarded by `If-None-Match: *`; replacement is atomic and deletes records absent from the source. Source SOA serial is informational for existing zones; a changed apply advances the local serial once, shown in the preview. The BIND master-file format is not supported yet.

## Tests

Run the protocol, HTTP-adapter, and safety tests with:

```sh
python3 -m unittest discover -s mcp -p 'test*.py' -v
```

The HTTP-adapter test starts the actual MCP stdio process and a local test API. It checks bearer forwarding, tool responses, and that an unconfirmed delete never reaches the API. Transport tests check that a redirect to another host or port is refused and never reached, that a plain-HTTP URL to a remote host stops the adapter at startup, and that an HTTP proxy from the environment never receives a plain-HTTP request.

An authenticated smoke test can exercise zone and record CRUD against a disposable local API. Load `RDNS_API_URL` and `RDNS_API_TOKEN` from a local secret manager, then enable the test explicitly:

```sh
RDNS_RUN_LIVE_MCP_TESTS=1 python3 -m unittest mcp.test_rdns_mcp_live -v
```

The test creates a uniquely named `mcp-live-*.test.` zone and removes it, including an API cleanup fallback if the MCP process exits unexpectedly. Run it only against an isolated test instance.

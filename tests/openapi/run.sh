#!/bin/sh
# Static OpenAPI checks, no Docker: the contract against src/api.rs
# (API-001, MGMT-021) and the cross-surface parity (ARCH-006, MCP-001/002).
set -eu
repo_root="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
python3 "$repo_root/tests/openapi/check_api_v1.py"
python3 "$repo_root/tests/openapi/check_surface_parity.py"

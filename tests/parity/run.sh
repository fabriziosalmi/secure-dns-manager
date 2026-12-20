#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
compose_file="$repo_root/tests/parity/compose.yml"
suffix=$(python3 -c 'import secrets; print(secrets.token_hex(5))')
project="rdns-parity-$suffix"
temp_dir=$(mktemp -d "${TMPDIR:-/tmp}/rdns-parity.XXXXXX")
env_file="$temp_dir/stack.env"
config_file="$temp_dir/rdns.toml"
eval "$(python3 - <<'PY'
import socket

held = []
used = set()

def alloc(dual=False):
    for _ in range(64):
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            tcp.bind(("127.0.0.1", 0))
            port = tcp.getsockname()[1]
            if port in used:
                tcp.close()
                continue
            if dual:
                udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    udp.bind(("127.0.0.1", port))
                except OSError:
                    udp.close()
                    tcp.close()
                    continue
                held.append(udp)
            held.append(tcp)
            used.add(port)
            return port
        except OSError:
            tcp.close()
    raise SystemExit("could not allocate distinct free loopback ports")

try:
    ports = {
        "api_port": alloc(False),
        "ui_port": alloc(False),
        "dns_port": alloc(True),
        "restore_api_port": alloc(False),
        "restore_dns_port": alloc(True),
    }
finally:
    for sock in held:
        sock.close()

for name, value in ports.items():
    print(f"{name}={value}")
PY
)"

cleanup() {
  docker rm -f -v "${project}-restore-app" "${project}-restore-postgres" >/dev/null 2>&1 || true
  docker compose --project-name "$project" --env-file "$env_file" -f "$compose_file" \
    down --volumes --remove-orphans --rmi local >/dev/null 2>&1 || true
  rm -rf "$temp_dir"
}
trap cleanup EXIT INT TERM

python3 "$repo_root/tests/openapi/check_api_v1.py"
python3 "$repo_root/tests/openapi/check_mgmt_009.py"
python3 "$repo_root/tests/openapi/check_mgmt_001.py"
python3 "$repo_root/tests/openapi/check_mgmt_016.py"
python3 "$repo_root/tests/openapi/check_mgmt_013_014.py"
python3 -m unittest discover -s "$repo_root/mcp" -p 'test_rdns_mcp*.py' -v

umask 077
python3 - "$repo_root/deploy/rdns.toml" "$config_file" <<'PY'
from pathlib import Path
import sys

source, destination = map(Path, sys.argv[1:])
config = source.read_text()
if config.count("rate_limit = 1000") != 1:
    raise SystemExit("expected exactly one deployment rate_limit setting")
# Keep the 512-connection capacity test independent from per-IP rate limiting:
# each connection consumes tokens at accept, first query, and post-response.
config = config.replace("rate_limit = 1000", "rate_limit = 4096")
config = config.replace(
    "udp_max_inflight = 4096",
    "udp_max_inflight = 4096\ntcp_max_connections_per_ip = 512",
)
recursion = 'allow_recursion = ["127.0.0.0/8",'
if config.count(recursion) != 1:
    raise SystemExit("expected exactly one deployment allow_recursion setting")
# Open recursion to every IPv4 source explicitly, so the UI check can prove the
# persistent health warning it produces (REC-009). The stack publishes DNS on
# 127.0.0.1 only, and host traffic already arrives from an allowed bridge range.
destination.write_text(config.replace(recursion, 'allow_recursion = ["0.0.0.0/0", "127.0.0.0/8",'))
PY
# The generated TOML contains no secrets (credentials are passed via env vars)
# and is bind-mounted read-only into the unprivileged non-root rdns container.
chmod 0644 "$config_file"
db_password=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
app_password=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
migrate_password=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
api_token=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
{
  printf 'RDNS_PARITY_DB_PASSWORD=%s\n' "$db_password"
  printf 'RDNS_PARITY_APP_PASSWORD=%s\n' "$app_password"
  printf 'RDNS_PARITY_MIGRATE_PASSWORD=%s\n' "$migrate_password"
  printf 'RDNS_PARITY_API_TOKEN=%s\n' "$api_token"
  printf 'RDNS_PARITY_CONFIG_PATH=%s\n' "$config_file"
  printf 'RDNS_PARITY_API_PORT=%s\n' "$api_port"
  printf 'RDNS_PARITY_UI_PORT=%s\n' "$ui_port"
  printf 'RDNS_PARITY_DNS_PORT=%s\n' "$dns_port"
  printf 'RDNS_PARITY_RESTORE_API_PORT=%s\n' "$restore_api_port"
  printf 'RDNS_PARITY_RESTORE_DNS_PORT=%s\n' "$restore_dns_port"
} > "$env_file"
unset db_password app_password migrate_password api_token

cargo build --locked --manifest-path "$repo_root/Cargo.toml" --bin rdns-admin

if ! docker compose --project-name "$project" --env-file "$env_file" -f "$compose_file" \
  up --build --wait -d; then
  docker compose --project-name "$project" --env-file "$env_file" -f "$compose_file" \
    logs --no-color >&2 || true
  exit 1
fi

export RDNS_PARITY_API_URL="http://127.0.0.1:$api_port"
export RDNS_PARITY_UI_URL="http://127.0.0.1:$ui_port"
export RDNS_PARITY_ENV_FILE="$env_file"
export RDNS_PARITY_CLI="$repo_root/target/debug/rdns-admin"
export RDNS_PARITY_MCP="$repo_root/mcp/rdns_mcp.py"
export RDNS_PARITY_DNS_PORT="$dns_port"
export RDNS_PARITY_RESTORE_API_PORT="$restore_api_port"
export RDNS_PARITY_RESTORE_DNS_PORT="$restore_dns_port"
export RDNS_PARITY_COMPOSE_FILE="$compose_file"
export RDNS_PARITY_PROJECT="$project"
if [ "${RDNS_PARITY_BACKUP_ONLY:-0}" != 1 ]; then
  if [ "${RDNS_PARITY_AUTH002_ONLY:-0}" != 1 ]; then
    node "$repo_root/ui/tests/management-parity.mjs"
    node "$repo_root/tests/parity/export.mjs"
    node "$repo_root/tests/parity/import.mjs"
  fi
  # Reuse the generated disposable-stack credentials without printing them.
  set -a
  . "$env_file"
  set +a
  RDNS_API_TOKEN="$RDNS_PARITY_API_TOKEN" \
    RDNS_TEST_API_URL="$RDNS_PARITY_API_URL" \
    RDNS_TEST_DNS_PORT="$RDNS_PARITY_DNS_PORT" \
    python3 "$repo_root/tests/conformance/negative_soa_ttl_wire.py"
  unset RDNS_API_TOKEN RDNS_PARITY_API_TOKEN RDNS_PARITY_DB_PASSWORD
  if [ "${RDNS_PARITY_AUTH002_ONLY:-0}" = 1 ]; then
    exit 0
  fi
fi
node "$repo_root/tests/parity/backup-restore.mjs"
python3 "$repo_root/tests/parity/shutdown.py"

#!/bin/sh
# Runs the management API HTTP tests (tests/api_http.rs) against a
# disposable PostgreSQL container and prints one `PASS cargo-test <name>`
# line per passing test. Exits non-zero on any failure or if no test ran.
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
image="postgres:17-alpine@sha256:562a6e0a66b5136bc28bef5944bbc2ddddf8ea0058d4016b96cee63f2edaf143"
name="rdns-api-test-$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
password=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
app_password=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
migrate_password=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
# A real OpenID Connect provider for the sign-in tests (SEC-015). Its mock
# connector signs one fixed user in without a password.
dex_image="dexidp/dex:v2.44.0@sha256:5d0656fce7d453c0e3b2706abf40c0d0ce5b371fb0b73b3cf714d05f35fa5f86"
dex_name="$name-dex"
log=$(mktemp "${TMPDIR:-/tmp}/rdns-api-test.XXXXXX")

cleanup() {
  docker rm -f -v "$name" "$dex_name" >/dev/null 2>&1 || true
  rm -f "$log"
}
trap cleanup EXIT INT TERM

# An ICU en-US database orders "_a 0a a B" differently from bytewise "0a B _a a",
# so a list query that forgets COLLATE "C" fails here instead of in production.
# Secrets reach containers by variable name only, so no command line shows them.
export POSTGRES_PASSWORD="$password" RDNS_APP_PASSWORD="$app_password" RDNS_MIGRATE_PASSWORD="$migrate_password"
docker run -d --name "$name" \
  -e POSTGRES_DB=rdns -e POSTGRES_USER=rdns -e POSTGRES_PASSWORD \
  -e POSTGRES_INITDB_ARGS="--locale-provider=icu --icu-locale=en-US" \
  -p 127.0.0.1::5432 "$image" \
  -c shared_preload_libraries=pg_stat_statements >/dev/null
port=$(docker port "$name" 5432/tcp | head -n 1 | sed 's/.*://')

# The issuer URL holds the published port, so the port is chosen first.
dex_port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
dex_issuer="http://127.0.0.1:$dex_port/dex"
dex_config=$(cat <<YAML
issuer: $dex_issuer
storage: { type: memory }
web: { http: 0.0.0.0:5556 }
oauth2: { skipApprovalScreen: true }
connectors: [{ type: mockCallback, id: mock, name: Mock }]
staticClients:
  - id: rdns
    name: rdns
    secret: oidc-test-client-secret
    redirectURIs: ["https://dns.example.com/login/callback"]
YAML
)
export dex_config
docker run -d --name "$dex_name" -e dex_config -p "127.0.0.1:$dex_port:5556" \
  --entrypoint /bin/sh "$dex_image" \
  -c 'printf "%s\n" "$dex_config" >/tmp/dex.yaml && exec dex serve /tmp/dex.yaml' >/dev/null

# The image's init phase listens only on a Unix socket; TCP readiness means
# the final server is up.
attempts=0
until docker exec "$name" pg_isready -h 127.0.0.1 -U rdns -d rdns >/dev/null 2>&1; do
  attempts=$((attempts + 1))
  if [ "$attempts" -gt 60 ]; then
    echo "FAIL PostgreSQL did not become ready" >&2
    exit 1
  fi
  sleep 1
done

attempts=0
until python3 -c 'import sys, urllib.request; urllib.request.build_opener(urllib.request.ProxyHandler({})).open(sys.argv[1], timeout=2)' \
  "$dex_issuer/.well-known/openid-configuration" >/dev/null 2>&1; do
  attempts=$((attempts + 1))
  if [ "$attempts" -gt 60 ]; then
    echo "FAIL the identity provider did not become ready" >&2
    docker logs "$dex_name" >&2 || true
    exit 1
  fi
  sleep 1
done

# Initialize roles and permissions with deploy/db-init.sql
docker exec -i -e RDNS_APP_PASSWORD -e RDNS_MIGRATE_PASSWORD \
  "$name" psql -U rdns -d rdns -v ON_ERROR_STOP=1 < "$repo_root/deploy/db-init.sql" >/dev/null

# Apply initial migrations as rdns_migrate via rdns --migrate-only
RDNS_MIGRATE_DATABASE_URL="postgres://rdns_migrate:${migrate_password}@127.0.0.1:${port}/rdns" \
  cargo run --manifest-path "$repo_root/Cargo.toml" --all-features --locked \
  --bin rdns -- --migrate-only >/dev/null

status=0
RDNS_TEST_DATABASE_URL="postgres://rdns_app:${app_password}@127.0.0.1:${port}/rdns" \
RDNS_TEST_ADMIN_DATABASE_URL="postgres://rdns:${password}@127.0.0.1:${port}/rdns" \
RDNS_TEST_MIGRATE_DATABASE_URL="postgres://rdns_migrate:${migrate_password}@127.0.0.1:${port}/rdns" \
RDNS_TEST_OIDC_ISSUER="$dex_issuer" \
RDNS_TEST_APP_PASSWORD="$app_password" \
RDNS_TEST_MIGRATE_PASSWORD="$migrate_password" \
  cargo test --manifest-path "$repo_root/Cargo.toml" --all-features --locked \
  --test api_http -- --ignored --test-threads=1 "$@" >"$log" 2>&1 || status=$?
cat "$log"
sed -n 's/^test \(.*\) \.\.\. ok$/PASS cargo-test \1/p' "$log"
if ! grep -q '^test result: ok\. [1-9]' "$log"; then
  echo "FAIL no API test passed" >&2
  status=1
fi
exit "$status"

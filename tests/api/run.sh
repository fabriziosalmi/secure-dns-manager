#!/bin/sh
# Runs the management API HTTP tests (tests/api_http.rs) against a
# disposable PostgreSQL container and prints one `PASS cargo-test <name>`
# line per passing test. Exits non-zero on any failure or if no test ran.
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
image="postgres:17-alpine@sha256:562a6e0a66b5136bc28bef5944bbc2ddddf8ea0058d4016b96cee63f2edaf143"
name="rdns-api-test-$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
password=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
log=$(mktemp "${TMPDIR:-/tmp}/rdns-api-test.XXXXXX")

cleanup() {
  docker rm -f -v "$name" >/dev/null 2>&1 || true
  rm -f "$log"
}
trap cleanup EXIT INT TERM

# An ICU en-US database orders "_a 0a a B" differently from bytewise "0a B _a a",
# so a list query that forgets COLLATE "C" fails here instead of in production.
docker run -d --name "$name" \
  -e POSTGRES_DB=rdns -e POSTGRES_USER=rdns -e POSTGRES_PASSWORD="$password" \
  -e POSTGRES_INITDB_ARGS="--locale-provider=icu --icu-locale=en-US" \
  -p 127.0.0.1::5432 "$image" \
  -c shared_preload_libraries=pg_stat_statements >/dev/null
port=$(docker port "$name" 5432/tcp | head -n 1 | sed 's/.*://')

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

status=0
RDNS_TEST_DATABASE_URL="postgres://rdns:${password}@127.0.0.1:${port}/rdns" \
  cargo test --manifest-path "$repo_root/Cargo.toml" --all-features --locked \
  --test api_http -- --ignored --test-threads=1 >"$log" 2>&1 || status=$?
cat "$log"
sed -n 's/^test \(.*\) \.\.\. ok$/PASS cargo-test \1/p' "$log"
if ! grep -q '^test result: ok\. [1-9]' "$log"; then
  echo "FAIL no API test passed" >&2
  status=1
fi
exit "$status"

#!/bin/sh
# Hardened PostgreSQL logical restore script for Secure DNS Manager (IO-005, OPS-006).
#
# Consistency boundary:
#   Verifies the SHA-256 sidecar fail-closed before touching the target
#   database, then restores a single-snapshot pg_dump custom archive into an
#   empty target database with --exit-on-error --no-owner --no-acl.
#
# Usage:
#   PGHOST=127.0.0.1 PGUSER=rdns ./deploy/scripts/restore-postgres.sh <dump_file> <target_db>
#
# Credentials must be supplied via standard PostgreSQL environment variables or
# a mode-0600 ~/.pgpass file, never as command-line arguments.
set -eu

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
fi

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <dump_file> <target_db>" >&2
  exit 2
fi

dump_file="$1"
target_db="$2"
hash_file="${dump_file}.sha256"

case "$dump_file$target_db" in
  *postgres://* | *postgresql://*)
    echo "error: do not pass PostgreSQL connection URLs or credentials as script arguments" >&2
    exit 2
    ;;
esac

if [ ! -f "$dump_file" ]; then
  echo "error: backup archive not found: $dump_file" >&2
  exit 1
fi
if [ ! -f "$hash_file" ]; then
  echo "error: required SHA-256 sidecar not found: $hash_file" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha_cmd="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  sha_cmd="shasum -a 256"
else
  echo "error: neither sha256sum nor shasum is available" >&2
  exit 1
fi

(
  cd "$(dirname "$dump_file")"
  $sha_cmd -c "$(basename "$hash_file")"
)

pg_restore --list "$dump_file" >/dev/null
pg_restore --single-transaction --exit-on-error --no-owner --no-acl --dbname="$target_db" "$dump_file"
echo "restore verified and completed into database: $target_db"

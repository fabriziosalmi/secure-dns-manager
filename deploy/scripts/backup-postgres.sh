#!/bin/sh
# Hardened PostgreSQL logical backup script for Secure DNS Manager (IO-005, OPS-006).
#
# Consistency boundary:
#   pg_dump runs inside a single REPEATABLE READ MVCC transaction snapshot on
#   one database. Committed zone, record, and audit_events transactions are
#   captured atomically together; database roles, cluster-wide settings, API
#   tokens, and DB credentials are intentionally excluded.
#
# Usage:
#   PGHOST=127.0.0.1 PGUSER=rdns PGDATABASE=rdns ./deploy/scripts/backup-postgres.sh <output_dir>
#
# Credentials must be supplied via standard PostgreSQL environment variables or
# a mode-0600 ~/.pgpass file, never as command-line arguments.
set -eu

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
fi

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <output_dir>" >&2
  exit 2
fi

output_dir="$1"
case "$output_dir" in
  *postgres://* | *postgresql://*)
    echo "error: do not pass PostgreSQL connection URLs or credentials as script arguments" >&2
    exit 2
    ;;
esac

umask 077
mkdir -p "$output_dir"
chmod 0700 "$output_dir"

timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
db_name="${PGDATABASE:-rdns}"
dump_file="$output_dir/rdns-${db_name}-${timestamp}.dump"
hash_file="${dump_file}.sha256"

if command -v sha256sum >/dev/null 2>&1; then
  sha_cmd="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  sha_cmd="shasum -a 256"
else
  echo "error: neither sha256sum nor shasum is available" >&2
  exit 1
fi

pg_dump --format=custom --no-owner --no-acl --file="$dump_file" "$db_name"
pg_restore --list "$dump_file" >/dev/null
(
  cd "$output_dir"
  $sha_cmd "$(basename "$dump_file")" > "$(basename "$hash_file")"
  $sha_cmd -c "$(basename "$hash_file")" >/dev/null
)

echo "backup created and verified: $dump_file"
echo "checksum sidecar: $hash_file"

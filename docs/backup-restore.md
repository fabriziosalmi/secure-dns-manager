---
description: "Back up and restore the PostgreSQL database with checksum-verified scripts, and check a restore."
---

# PostgreSQL backup and restore

Secure DNS Manager stores authoritative zone state in PostgreSQL. Back up the database with
PostgreSQL's native consistent dump tools; do not export database credentials,
API tokens, container environment, or unrelated host configuration into a DNS
data backup. Treat zone contents as sensitive operational data and encrypt backup
files at rest and during transfer according to the deployment's key-management
policy.

## Consistency and recovery boundary

`pg_dump` takes a transactionally consistent snapshot of one database. Committed
zone and record transactions are represented together; writes committed after
the snapshot begins are outside that snapshot. Database roles and cluster-wide
settings are not included. Provision an empty target database separately and
restore compatible PostgreSQL extensions before starting the service. Schema
migrations and their SQLx history are inside the database dump. The server never
migrates: it refuses to start when the restored schema is behind or ahead of its
binary, so apply pending migrations with `rdns --migrate-only` and validate the
target version in a disposable environment first.

The dump is taken and restored with `--no-owner --no-acl`, so restored objects
belong to the role that ran `pg_restore` and carry no grants. Run
`deploy/db-init.sql` as the bootstrap superuser after every restore: it creates
the `rdns_migrate` and `rdns_app` roles if needed, moves ownership to
`rdns_migrate` and sets the least-privilege rights described in
[Database Roles and Migrations](/operations#database-roles-and-migrations).

The service rebuilds its in-memory authoritative catalog from PostgreSQL on
startup. A successful restore must therefore be checked at both the database
and DNS-serving boundaries before traffic is directed to it.

## Create and verify a backup

Use the shipped hardened backup script [`deploy/scripts/backup-postgres.sh`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/deploy/scripts/backup-postgres.sh) (sets `umask 077`, rejects connection URLs in CLI arguments, writes a `.sha256` sidecar, and checks archive integrity with `pg_restore --list`):

```sh
PGHOST=127.0.0.1 PGUSER=rdns PGDATABASE=rdns \
  ./deploy/scripts/backup-postgres.sh /secure/backup/path
```

Or run the equivalent manual sequence in a protected directory with restricted file mode. Keep connection details in the operator's secret manager or protected PostgreSQL service configuration; do not place credentials in a command-line URL, script argument, backup, or shell history.

```sh
umask 077
backup_dir=/secure/backup/path
backup_file="$backup_dir/rdns-rdns-$(date -u +%Y%m%dT%H%M%SZ).dump"

pg_dump --format=custom --no-owner --no-acl --file="$backup_file" rdns
sha256sum "$backup_file" > "$backup_file.sha256"
sha256sum --check "$backup_file.sha256"
pg_restore --list "$backup_file" >/dev/null
```

The backup and checksum must be copied and retained as one unit. Store the
checksum through an independent integrity channel when backups cross a trust
boundary. Record the source database identity, PostgreSQL version, dump time,
source application revision, and backup checksum in the operator's backup
inventory. A checksum detects accidental modification; it does not authenticate
the backup if the dump and checksum are both replaced.

## Restore into a new PostgreSQL instance

Provision a clean PostgreSQL instance and an empty database, then run the shipped restore script [`deploy/scripts/restore-postgres.sh`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/deploy/scripts/restore-postgres.sh), which verifies the SHA-256 sidecar fail-closed before calling `pg_restore --exit-on-error --no-owner --no-acl`:

```sh
createdb rdns_restore
PGHOST=127.0.0.1 PGUSER=rdns \
  ./deploy/scripts/restore-postgres.sh "$backup_file" rdns_restore
```

Or run the equivalent manual commands. Supply connection credentials through protected environment or a PostgreSQL passfile with mode 0600, never as literal command arguments.

```sh
sha256sum --check "$backup_file.sha256"
createdb rdns_restore
pg_restore --single-transaction --exit-on-error --no-owner --no-acl --dbname=rdns_restore "$backup_file"
```

After restore, run `deploy/db-init.sql` against the restored database and then
`rdns --migrate-only` (see above). Verify the expected schema migration level and representative
zone metadata and record rows. Start the intended `rdns` build against the restored
database in an isolated network. Confirm the management API returns the expected
zone and records, then query the restored authoritative DNS listener and compare
answers with the expected owner, type, class, TTL, and RDATA. Confirm logs contain
no migration, catalog-load, or listener errors before routing traffic. Keep the
previous database untouched until the restored service has passed these checks.

## DNSSEC keys and trust-anchor state

PostgreSQL holds zones and records, not DNSSEC material. With
`[authoritative.dnssec] enabled = true`, the signing keys of each zone are files
in `key_directory` (default `/var/lib/rdns/keys`, one `*.keys.json` per zone).
A server that finds no keys for a zone generates a new KSK and ZSK and signs with
them. After a restore without that directory, the zone is served signed by keys
that the DS record at the parent does not match, and validating resolvers reject
its answers until the parent publishes a new DS.

- Back up `key_directory` together with the database dump, under the same
  protection: it holds private keys.
- If `RDNS_DNSSEC_KEY_ENCRYPTION_KEY` is set, the files are encrypted
  (`rdns-encrypted-key-bundle-v1`) and cannot be read without that key. Keep the
  key in the secret manager, never in the same backup as the files.
- Restore the directory before the first start. The server refuses a key
  directory that is not owned by its effective user or is group- or
  world-writable, and a key file that is a symlink or not mode `0600`, so
  restore with permissions preserved (for example `tar --preserve-permissions`)
  and `chown -R` to the service user.

With `dnssec_trust_anchor_state_file` set, the resolver keeps its RFC 5011
trust-anchor state in that file, and one more file next to it for each tracked
zone below the root. Back these files up as well. If they are missing at
startup, tracking starts again from the configured or packaged trust anchors;
a file that cannot be decoded is refused, not replaced with those anchors.

## Automated regression

`tests/parity/run.sh` exercises this recovery path on every full parity run. It
creates a committed fixture, dumps the isolated database in PostgreSQL custom
format, writes and verifies a SHA-256 sidecar, checks that the dump contains
neither the API token nor database password, and restores the dump into a
separately initialized disposable PostgreSQL container, runs `deploy/db-init.sql`
on it, starts the same `rdns` image against it as `rdns_app`, and verifies the
fixture through authenticated REST and an authoritative UDP answer. All containers, volumes,
backup files, temporary credentials, and host ports are cleaned by the runner.
The same run creates an intentionally conflicting schema, confirms that
`rdns --migrate-only` exits non-zero when its initial SQLx migration fails, and checks that an index
created earlier in that migration transaction was rolled back and the migration
was not recorded as successful.

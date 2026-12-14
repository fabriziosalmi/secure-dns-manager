# Release evidence manifest

`freebsd/build-local.sh` and `freebsd/release.sh` require a candidate-scoped evidence manifest before building a release artifact or creating/pushing a Git tag. The default manifest path is `release/evidence/v<VERSION>.json`; `RDNS_RELEASE_EVIDENCE` may select another manifest path.

The release manifest is copied into the release tarball as `release-status.json`. The tarball also contains `BUILD-INFO.txt`, which binds the version, target, source commit, manifest checksum, and binary checksums. `release.sh` checks the sidecar tarball checksum, all required archive members, the packaged executable hashes, the byte-identical manifest, and build metadata against the release version, target, commit, and manifest hash before any tag or publication step. `RDNS_RELEASE_VALIDATE_ONLY=1` runs this preflight and exits before tag/publication commands; its synthetic fixture test is not a FreeBSD build or release artifact.

## Required fields

- `schema_version`: integer `1`.
- `product`, `version`, and `release_increment`: release identity.
- `highest_fully_accepted_increment`: `none`, `B0`, `B1`, `B2`, or `B3`; it cannot be later than the release increment.
- `candidate_commit`: full lowercase 40-character Git commit hash. It must match the clean checkout used for the build and publication.
- `required_requirement_ids`: non-empty list of requirement IDs required for this release.
- `incomplete_requirements`: every deferred or unresolved requirement ID with an explicit disposition.
- `evidence`: one `PASS` entry for every requirement claimed as evidenced. Each entry identifies the exact candidate commit and a retained artifact relative to the repository root, with its SHA-256.

Every ID in `SPECS.md` must appear exactly once as passing evidence or as an incomplete requirement with a disposition. Required IDs cannot be deferred. Every evidence entry must be passing, candidate-matched, path-contained under the artifact root, and hash-valid. These checks verify manifest consistency and artifact integrity; they do not decide whether the test actually proves the requirement. Reviewers must adjudicate scope and correctness of the cited evidence before accepting a release.

## Example shape

```json
{
  "schema_version": 1,
  "product": "Secure DNS Manager",
  "version": "1.2.3",
  "release_increment": "B0",
  "highest_fully_accepted_increment": "none",
  "candidate_commit": "0123456789abcdef0123456789abcdef01234567",
  "required_requirement_ids": ["SYS-001", "SYS-002"],
  "incomplete_requirements": [
    {"id": "AUTH-001", "disposition": "Open; excluded from this release increment."}
  ],
  "evidence": [
    {
      "requirement_id": "SYS-001",
      "result": "PASS",
      "candidate_commit": "0123456789abcdef0123456789abcdef01234567",
      "artifact": {"path": "release/evidence/artifacts/sys-001.log", "sha256": "<64 lowercase hex characters>"}
    },
    {
      "requirement_id": "SYS-002",
      "result": "PASS",
      "candidate_commit": "0123456789abcdef0123456789abcdef01234567",
      "artifact": {"path": "release/evidence/artifacts/sys-002.log", "sha256": "<64 lowercase hex characters>"}
    }
  ]
}
```

Run the checker directly with:

```sh
python3 scripts/check_release_evidence.py \
  --manifest release/evidence/v1.2.3.json \
  --spec SPECS.md \
  --artifact-root . \
  --candidate-commit "$(git rev-parse HEAD)" \
  --release-version 1.2.3
```

No evidence manifest is currently approved for a release candidate. The release path therefore fails closed until a reviewed manifest and its retained evidence artifacts are supplied. This gate does not close SYS-001 or any P0 release gate by itself.

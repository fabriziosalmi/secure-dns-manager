# Contributing to Secure DNS Manager (rDNS)

Thank you for your interest in contributing to Secure DNS Manager. This repository follows a specification-driven workflow backed by automated verification gates on every pull request.

## Branch and Pull Request Workflow

- Direct pushes to `main` are blocked by branch protection. Always work on a topic branch and open a pull request.
- Use [Conventional Commits](https://www.conventionalcommits.org/) with a clear scope (for example: `feat(api):`, `fix(dns):`, `refactor(ui):`, `docs(benchmarks):`, `chore(ci):`).
- Write commit subjects that describe the resulting behavior rather than implementation trivia.
- Fill out all sections of `.github/PULL_REQUEST_TEMPLATE.md`, including rationale and affected `SPECS.md` requirement IDs (`CHG-001`).
- Keep pull requests focused on a single concern so review, bisecting, and rollback stay straightforward.

## Local Verification

Run the checks relevant to the components you modify before opening a pull request:

### Rust Core

```bash
cargo fmt --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
```

### Web UI (`ui/`)

```bash
npm --prefix ui run lint
npm --prefix ui test
npm --prefix ui run build
```

### Documentation Site (`docs/`)

```bash
npm --prefix docs run docs:build
```

### Governance, Architecture, and Contracts

```bash
python3 scripts/requirements_gate.py check
python3 scripts/check_architecture_boundaries.py
python3 scripts/check_change_governance.py
python3 -m unittest bench/reproducible/test_run.py
python3 -m unittest tests/deploy/test_wave2_distribution.py
```

If you modify API routes or DTOs, also run the OpenAPI contract checks under `tests/openapi/`.

## Engineering Standards

- **Evidence over claims**: Verify changes by executing tests after your last edit. When adding a validation, authorization, or security check, include a break-test (`VER-004`) proving that disabling the check causes the test to fail.
- **No secrets in repository**: Never commit credentials, API tokens, `.env` files, or private keys.
- **Documentation accuracy**: Keep `SPECS.md`, `spec/requirements.toml`, `BENCHMARKS.md`, and `docs/` aligned with actual tested behavior. Remove unsupported claims rather than leaving aspirational statements.
- **Compile-time UI/Rust coupling**: `src/auth/zone_parser.rs` embeds `ui/src/lib/recordTypes.ts` at compile time. Whenever you touch `ui/src/lib/recordTypes.ts`, run `cargo test --lib auth::zone_parser` in addition to the UI test suite.

## Reporting Security Issues

Do not open public issues for security vulnerabilities. Follow the private coordinated disclosure process documented in [SECURITY.md](SECURITY.md).

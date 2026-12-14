## Summary

Describe the resulting behavior of this change concisely.

## Rationale and Requirements (CHG-001)

- **Driver / issue:** <!-- Issue number, audit finding, or operational need -->
- **Affected `SPECS.md` IDs:** <!-- e.g., SEC-007, OPS-001, VER-003, or None -->
- **Compatibility impact:** <!-- Additive / Breaking API / Breaking config / None -->
- **Verification impact:** <!-- New unit test, break-test, live API/parity check, or ledger update -->

## Verification Checklist

- [ ] `cargo fmt --check` and `cargo clippy --all-targets --all-features --locked -- -D warnings`
- [ ] `cargo test --all-features --locked`
- [ ] `python3 scripts/requirements_gate.py check`
- [ ] `python3 scripts/check_architecture_boundaries.py`
- [ ] `tests/openapi/check_*.py` (if API routes or DTOs changed)
- [ ] Break-test added or updated for any new validation or security rule (`VER-004`)
- [ ] `spec/requirements.toml` updated if requirement status or evidence changed (`CHG-002`)

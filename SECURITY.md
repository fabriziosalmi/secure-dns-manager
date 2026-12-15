# Security Policy

## Supported Versions

Security fixes are provided for the latest `1.x` minor release:

| Version | Supported |
|---|---|
| `1.20.x` | Yes |
| `< 1.20.0` | No |

## Reporting a Vulnerability

Please do not report security vulnerabilities through public GitHub issues.

Report vulnerabilities privately using [GitHub Security Advisories](https://github.com/fabriziosalmi/secure-dns-manager/security/advisories/new) on this repository.

Please include:

- Affected component and version (`rdns`, `rdns-admin`, `rdns-control`, `mcp/rdns_mcp.py`, `ui/`, or deployment manifests)
- Minimal reproduction steps or proof-of-concept packet / HTTP request
- Expected vs observed security impact (availability, integrity, authorization bypass, or secret disclosure)

## Response Process

- Initial acknowledgment: within 72 hours.
- Triage and remediation plan: within 7 days for confirmed vulnerabilities.
- Coordinated disclosure: a fix and regression break-test are prepared privately before public advisory publication.

## Hardening Scope Notes

- Never bind `api.address` or `metrics.address` to non-loopback interfaces without TLS termination and network access controls.
- Set `RDNS_API_TOKEN` to a cryptographically random value of at least 32 bytes (enforced fail-closed at startup).
- DNSSEC validation and pre-signed authoritative serving cover the documented subset in `docs/RFC_COMPLIANCE.md`; review explicit scope boundaries before production deployment.

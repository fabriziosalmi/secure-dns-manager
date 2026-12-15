---
name: Bug report
about: Report a reproducible defect in rdns, UI, CLI, MCP, or deployment manifests
title: "fix(scope): short description of the defect"
labels: bug
assignees: ""
---

## Summary

A clear and concise description of the unexpected behavior.

## Affected Component

- [ ] DNS server (`rdns` authoritative / recursive / DNSSEC / transport)
- [ ] REST API / RBAC / audit log
- [ ] Web UI (`ui/`)
- [ ] CLI (`rdns-admin` / `rdns-control`)
- [ ] MCP server (`mcp/rdns_mcp.py`)
- [ ] Packaging / Helm / Docker / CI / Benchmarks

## Environment

- Version or commit SHA:
- OS and architecture (for example, Ubuntu 24.04 x86_64, Debian 12 arm64):
- Deployment mode (binary, Docker Compose, Helm/Kubernetes, systemd):
- Storage backend (`memory`, `sqlite`, `postgres`):

## Reproduction Steps

1. Configuration (redact all secrets and tokens)
2. Command, DNS query (`dig`), or HTTP request
3. Observed output, exit code, or response payload

## Expected Behavior

Describe what should have happened instead, referencing relevant RFC sections or `SPECS.md` requirement IDs if applicable.

## Logs and Diagnostics

Attach sanitized logs or `curl` / `dig` output. Do not include `RDNS_API_TOKEN`, passwords, or private keys.

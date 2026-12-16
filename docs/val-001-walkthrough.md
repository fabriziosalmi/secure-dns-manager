# VAL-001 Product Owner Live Acceptance Walkthrough

This document records the human acceptance walkthrough required by `VAL-001` in `SPECS.md` for B0 and B1 release acceptance against a live candidate stack (never demo mode).

## Candidate Build Metadata

- **Date**: `2026-12-16`
- **Product Owner**: `Fabrizio Salmi`
- **Candidate Build Hash**: `9b00758f56b58fb534424cc3ebae32e759ecbc57`
- **Target Release**: `v2.0.0`
- **Live Stack**:
  - `rdns` binary built from `9b00758f56b58fb534424cc3ebae32e759ecbc57` (`--all-features --locked`)
  - PostgreSQL `17-alpine` (`icu` locale `en-US`, live migrations including `jobs` and `runtime_settings`)
  - Authoritative UDP/TCP DNS listener on `127.0.0.1:15353`
  - Management REST API on `127.0.0.1:8080` behind live Web UI proxy on `127.0.0.1:5173`

## Walkthrough Scenarios Verified

| # | Scenario (`VAL-001`) | Live Outcome |
| --- | --- | --- |
| 1 | **Token entry and authentication** | Passed: live bearer token accepted, authenticated shell loaded against live PostgreSQL health (`status: ok`, `database: ok`, `listeners: ok`). |
| 2 | **Inactive zone creation** | Passed: newly created zone starts inactive with the onboarding activation checklist visible. |
| 3 | **Apex NS setup and activation** | Passed: apex `NS` record created, zone activated cleanly, and authoritative DNS answers served on live UDP/TCP (`127.0.0.1:15353`). |
| 4 | **Record editing and search** | Passed: `A` record created, updated with `If-Match` concurrency, and located via server-side search and filters. |
| 5 | **Invalid-input recovery** | Passed: malformed `A` RDATA rejected inline with field-level guidance while preserving form draft, followed by successful recovery on correction. |
| 6 | **Export and Import (B1)** | Passed: live zone exported as canonical JSON v1 (`GET /api/v1/zones/{zone}/export`); sample zone previewed (`POST /api/v1/imports/validate`) and applied cleanly (including asynchronous job inspection via `GET /api/v1/jobs`). |
| 7 | **Runtime settings and secret handling** | Passed: global runtime configuration panel rendered effective sources/precedence (`env > database > config_file > default`), applied runtime update live, and rotated/cleared mutable secret without exposing raw values. |
| 8 | **Logout** | Passed: signing out cleared the browser session token and returned cleanly to the sign-in screen. |

## Accepted Usability Defects

- **Blocking defects**: None (`0`).
- **Accepted non-blocking usability defects**: None (`0`).
- **Decision**: Accepted for `v2.0.0` (`141 / 141` specifications verified).

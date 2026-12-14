# Secure DNS Manager UI

React and TypeScript front end for the rDNS management API. It reuses the visual design tokens and selected UI components from Secure Proxy Manager; see `THIRD_PARTY_NOTICES.md`.

## Development

```bash
npm ci
npm run dev
```

Vite proxies `/api` to `http://127.0.0.1:8080`. Configure `VITE_API_URL` only when the API is hosted at another origin; cross-origin API deployment also needs an explicitly designed CORS and TLS policy.

The app asks for the API bearer token on the login screen and stores it in the current tab's session storage. Use HTTPS for access beyond loopback.

Choose **Explore the demo** on the login screen to preview the UI without an API or token. Demo mode answers from a versioned fixture bundled with the UI, `src/lib/demo-fixture.json` (`secure-dns-manager.demo-fixture` version 1): three zones, one of them an inactive draft, and an example zone, `example.com.`, with records of every type in `src/lib/recordTypes.ts`, active and inactive, and more records than one table page holds. It makes no network requests, offers no writes, and shows a **Demo data** notice on every page. It is isolated in the current tab's session storage. `cargo test demo_fixture` checks that the API accepts every fixture zone and record in the form it would store them.

Settings holds browser-local interface preferences: the theme defaults to **System** and follows the operating-system color preference, with light and dark overrides, and the interface language can be set to Italian or English. Colors use semantic `--ds-*` design tokens. These settings do not change server configuration.

The record editor exposes the RR types listed in `src/lib/recordTypes.ts` plus RFC 3597 numeric `TYPE####` input. Managed zones are IN-only. The zone record table supports text search, type/class/status filters, filter clearing, and sorting by name, type, TTL or status in either direction; all of them are API parameters applied by the server. The demo is representative read-only sample data; it does not prove authenticated live operations.

When editing SOA fields, leaving the serial unchanged asks the API to advance it automatically. Entering a different serial sends that value for RFC 1982 validation.

The current management capability matrix and evidence limits are in [`../docs/operations.md`](../docs/operations.md).

Run the browser UX and accessibility audit from the repository root with [`tests/ux/run.sh`](../tests/ux/run.sh): it builds the UI, serves `dist` with `vite preview` on a free loopback port, and runs `tests/ux-audit.mjs` (layout, menu and modal keyboard behaviour) and `tests/a11y-audit.mjs` against it with a mocked API. The accessibility audit runs the axe-core rules tagged wcag2a, wcag2aa, wcag21a, wcag21aa and wcag22aa on every page and dialog state, light and dark, English and Italian, at 1440 and 390 px, and scripts the checks axe cannot make: the skip link, visible and unobscured focus, no keyboard trap, keyboard-only zone and record flows, reduced motion, 24 px target size and live regions. It needs Playwright's Chromium (`npx playwright install chromium`) and no server or Docker. CI runs it in the `ux` job.

Run the authenticated cross-surface browser/API/CLI/MCP test against a fresh disposable PostgreSQL stack from the repository root with [`tests/parity/run.sh`](../tests/parity/run.sh).

## Container

The root `docker-compose.yml` builds this UI, serves it with Nginx, and proxies same-origin `/api/` requests to rDNS. The sample publishes the UI on `127.0.0.1:8081` only.

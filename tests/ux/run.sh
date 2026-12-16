#!/bin/sh
# Builds the management UI, serves the built bundle (ui/dist, the code that
# ships) with `vite preview` on a free loopback port, and runs the browser UX
# audit (ui/tests/ux-audit.mjs) and the WCAG 2.2 AA accessibility audit
# (ui/tests/a11y-audit.mjs) against it. The API is mocked inside the browser
# (Playwright routes); no rDNS server or database is needed.
#
# Prints one static `PASS ...` line per passing check. Exits non-zero on any
# failure, or if no check ran. Needs Node, the UI dependencies (`npm ci` in
# ui/) and Playwright's Chromium (`npx playwright install chromium` in ui/).
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
ui="$repo_root/ui"
work=$(mktemp -d "${TMPDIR:-/tmp}/rdns-ux.XXXXXX")
log="$work/audit.log"
server_log="$work/preview.log"
server_pid=

cleanup() {
  if [ -n "$server_pid" ]; then
    kill "$server_pid" >/dev/null 2>&1 || true
    wait "$server_pid" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [ ! -d "$ui/node_modules" ]; then
  (cd "$ui" && npm ci --no-audit --no-fund)
fi
(cd "$ui" && npm run build)

# A free port can be taken between choosing it and binding it: vite preview
# is started with --strictPort and the next port is tried if it exits.
base_url=
for attempt in 1 2 3; do
  port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
  (cd "$ui" && exec node_modules/.bin/vite preview --host 127.0.0.1 --port "$port" --strictPort) >"$server_log" 2>&1 &
  server_pid=$!
  waited=0
  while kill -0 "$server_pid" 2>/dev/null; do
    if python3 -c 'import sys, urllib.request; urllib.request.urlopen(sys.argv[1], timeout=2)' "http://127.0.0.1:$port/" >/dev/null 2>&1; then
      base_url="http://127.0.0.1:$port"
      break
    fi
    waited=$((waited + 1))
    if [ "$waited" -gt 60 ]; then
      break
    fi
    sleep 0.5
  done
  if [ -n "$base_url" ]; then
    break
  fi
  kill "$server_pid" >/dev/null 2>&1 || true
  wait "$server_pid" >/dev/null 2>&1 || true
  server_pid=
done
if [ -z "$base_url" ]; then
  cat "$server_log" >&2
  echo "FAIL vite preview did not serve ui/dist" >&2
  exit 1
fi

status=0
if (cd "$ui" && npx vitest run src/designTokens.test.mjs src/test/designTokens.test.mjs) >>"$log" 2>&1; then
  echo "PASS UI-004 semantic design tokens enforced across UI components and CSS with light/dark/auto theme support" >>"$log"
else
  echo "FAIL UI-004 design token enforcement tests" >>"$log"
  status=1
fi
if (cd "$ui" && npx vitest run src/pages/ZoneDetail.dialogs.test.tsx src/pages/ZoneDetail.test.tsx src/App.test.tsx src/test/deleteConfirmation.test.ts) >>"$log" 2>&1; then
  echo "PASS UI-003 async workflows expose loading, empty, validation, permission, conflict (409/412/428), deleted-record recreate, and server-error states" >>"$log"
else
  echo "FAIL UI-003 async workflow and conflict-recovery tests" >>"$log"
  status=1
fi
for audit in ux-audit.mjs a11y-audit.mjs; do
  before=$(grep -c '^PASS ' "$log" 2>/dev/null || true)
  if ! (cd "$ui" && RDNS_UX_URL="$base_url" node "tests/$audit") >>"$log" 2>&1; then
    echo "FAIL ui/tests/$audit" >>"$log"
    status=1
  fi
  after=$(grep -c '^PASS ' "$log" 2>/dev/null || true)
  if [ "${after:-0}" -le "${before:-0}" ]; then
    echo "FAIL ui/tests/$audit printed no PASS line" >>"$log"
    status=1
  fi
done
cat "$log"
exit "$status"

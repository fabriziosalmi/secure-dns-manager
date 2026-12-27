import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { I18nProvider } from '../i18n/I18nProvider';
import { setToken } from '../lib/session';
import { ZoneDnssecTransfersPanel } from './ZoneDnssecTransfersPanel';

let container: HTMLDivElement | null = null;
let root: Root | null = null;

async function flush() {
  for (let i = 0; i < 6; i++) {
    await act(async () => {
      await new Promise(resolve => setTimeout(resolve, 10));
    });
  }
}

describe('ZoneDnssecTransfersPanel', () => {
  beforeEach(() => {
    localStorage.setItem('rdns_locale', 'en');
    setToken('test-admin-token-0123456789abcdef0123456789');
    container = document.createElement('div');
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(async () => {
    await act(async () => {
      root?.unmount();
    });
    container?.remove();
    container = null;
    root = null;
    vi.restoreAllMocks();
    localStorage.clear();
  });

  it('loads DNSSEC keys, DS records, and transfer status on demand and triggers resign + notify', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith('/zones/example.test/dnssec') && method === 'GET') {
        return new Response(
          JSON.stringify({
            zone: 'example.test.',
            online_signing_enabled: true,
            zone_signed: true,
            algorithm: 'ed25519',
            denial: 'nsec3',
            keys: [
              {
                role: 'ksk',
                state: 'active',
                algorithm: 'ed25519',
                algorithm_code: 15,
                flags: 257,
                key_tag: 12345,
                created_at_unix: 1700000000,
                public_key_b64: 'AAAA',
              },
            ],
            ds_records: [
              {
                key_tag: 12345,
                algorithm: 15,
                digest_type: 2,
                digest_hex: 'ABCDEF',
                presentation: 'example.test. IN DS 12345 15 2 ABCDEF',
                parent: 'publish',
              },
              {
                key_tag: 23456,
                algorithm: 15,
                digest_type: 2,
                digest_hex: '123456',
                presentation: 'example.test. IN DS 23456 15 2 123456',
                parent: 'wait',
              },
            ],
            next_steps: [
              { action: 'purge_retired', key_tag: 34567, not_before_unix: 4000000000 },
              { action: 'finish_ksk_rollover', key_tag: 23456, not_before_unix: 1700000000 },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/zones/example.test/transfers') && method === 'GET') {
        return new Response(
          JSON.stringify({
            zone: 'example.test.',
            transfers_enabled: true,
            require_tsig: true,
            allow_transfer: ['10.0.0.0/8'],
            allow_notify: ['10.0.0.2/32'],
            allow_update: ['10.0.0.5/32'],
            ddns_enabled: true,
            also_notify: ['10.0.0.2:53'],
            allowed_tsig_keys: ['xfr.example.test.'],
            notify_tsig_key: 'xfr.example.test.',
            current_serial: 2026121702,
            ixfr_journal_entries: 1,
            ixfr_oldest_serial: 2026121701,
            ixfr_newest_serial: 2026121702,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/zones/example.test/dnssec/actions') && method === 'POST') {
        return new Response(
          JSON.stringify({
            zone: 'example.test.',
            action: 'resign',
            new_key_tag: null,
            purged_count: null,
            resigned: true,
            keys: [],
            ds_records: [],
            next_steps: [],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/zones/example.test/transfers/notify') && method === 'POST') {
        return new Response(
          JSON.stringify({
            zone: 'example.test.',
            tsig_key: 'xfr.example.test.',
            targets_attempted: 1,
            targets_succeeded: 1,
            results: [{ target: '10.0.0.2:53', status: 'ok', rcode: 'NoError', error: null }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/secondary-zones') && method === 'GET') {
        return new Response(
          JSON.stringify({
            secondary_zones: [
              {
                zone: 'example.test.',
                primaries: ['10.0.0.10:53'],
                tsig_key: 'xfr.example.test.',
                loaded: true,
                current_serial: 2026121702,
                min_refresh_secs: 60,
                max_refresh_secs: 86400,
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/secondary-zones/example.test/refresh') && method === 'POST') {
        return new Response(
          JSON.stringify({
            zone: 'example.test.',
            triggered: true,
            current_serial: 2026121702,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ error: 'unexpected' }), { status: 404 });
    });

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    await act(async () => {
      root!.render(
        createElement(
          QueryClientProvider,
          { client },
          createElement(I18nProvider, null, createElement(ZoneDnssecTransfersPanel, { zoneName: 'example.test.', demo: false })),
        ),
      );
    });
    expect(fetchMock).not.toHaveBeenCalled();

    const inspectBtn = Array.from(container!.querySelectorAll('button')).find(b =>
      b.textContent?.includes('Inspect DNSSEC & transfers'),
    );
    expect(inspectBtn).toBeDefined();
    await act(async () => {
      inspectBtn!.click();
    });
    await flush();

    expect(container!.textContent).toContain('example.test. IN DS 12345 15 2 ABCDEF');
    expect(container!.textContent).toContain('10.0.0.2:53');
    expect(container!.textContent).toContain('10.0.0.5/32');
    expect(container!.textContent).toContain('10.0.0.10:53');

    const resignBtn = Array.from(container!.querySelectorAll('button')).find(b =>
      b.textContent?.includes('Re-sign zone'),
    );
    expect(resignBtn).toBeDefined();
    await act(async () => {
      resignBtn!.click();
    });
    await flush();
    expect(container!.textContent).toContain('DNSSEC action "resign" completed.');

    // RFC 6781 section 4.1: a step is offered only when its wait is over.
    expect(container!.textContent).toContain('Not yet: wait before publishing it');
    const steps = container!.querySelector('[data-dnssec-next-steps]')!;
    const stepButton = (label: string) =>
      Array.from(steps.querySelectorAll('button')).find(b => b.textContent?.includes(label))!;
    expect(stepButton('Purge retired').disabled).toBe(true);
    expect(stepButton('Remove old KSK').disabled).toBe(false);
    await act(async () => {
      stepButton('Remove old KSK').click();
    });
    await flush();
    const actions = fetchMock.mock.calls.filter(([url]) => String(url).endsWith('/dnssec/actions'));
    expect(JSON.parse(String(actions.at(-1)![1]!.body))).toEqual({ action: 'finish_ksk_rollover', keep_key_tag: 23456 });

    const notifyBtn = Array.from(container!.querySelectorAll('button')).find(b =>
      b.textContent?.includes('Send NOTIFY'),
    );
    expect(notifyBtn).toBeDefined();
    await act(async () => {
      notifyBtn!.click();
    });
    await flush();
    expect(container!.textContent).toContain('NOTIFY sent: 1/1 targets succeeded.');

    const refreshSecBtn = Array.from(container!.querySelectorAll('button')).find(b =>
      b.textContent?.includes('Refresh AXFR/IXFR now'),
    );
    expect(refreshSecBtn).toBeDefined();
    await act(async () => {
      refreshSecBtn!.click();
    });
    await flush();
    expect(container!.textContent).toContain('Secondary refresh queued for example.test.');
  });
});

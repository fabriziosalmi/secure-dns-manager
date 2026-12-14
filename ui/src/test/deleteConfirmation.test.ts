import { describe, expect, it, vi, afterEach } from 'vitest';
import { createElement, act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Routes, Route } from 'react-router';
import { api } from '../lib/api';
import { setToken } from '../lib/session';
import { contractServer, zoneEtag } from './contractServer';
import { messageFor, I18nProvider } from '../i18n/I18nProvider';
import { TableDensityProvider } from '../components/TableDensityProvider';
import { Zones } from '../pages/Zones';

describe('T6: exact-target delete confirmation', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;
  let queryClient: QueryClient | undefined;

  afterEach(async () => {
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    queryClient?.clear();
    queryClient = undefined;
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    localStorage.clear();
    sessionStorage.clear();
  });

  it('contractServer rejects delete without confirm with 428 and mismatched confirm with 400', async () => {
    setToken('test-token');
    contractServer({
      zones: [{
        id: 1,
        name: 'example.test.',
        revision: 1,
        etag: zoneEtag(1, 1),
        active: true,
        soa_mname: 'ns1.example.test.',
        soa_rname: 'admin.example.test.',
        soa_serial: 1,
        soa_refresh: 3600,
        soa_retry: 900,
        soa_expire: 604800,
        soa_minimum: 300,
        soa_ttl: 300,
      }],
      records: [{
        id: 10,
        zone_id: 1,
        name: 'www.example.test.',
        rtype: 'A',
        rclass: 'IN',
        ttl: 300,
        rdata: '192.0.2.1',
        active: true,
      }],
    }).install();

    // Zone delete without confirm -> 428
    await expect(api('/zones/example.test', { method: 'DELETE', headers: { 'If-Match': zoneEtag(1, 1) } }))
      .rejects.toMatchObject({ status: 428, code: 'confirmation_required' });

    // Zone delete with mismatched confirm -> 400
    await expect(api('/zones/example.test?confirm=wrong.test', { method: 'DELETE', headers: { 'If-Match': zoneEtag(1, 1) } }))
      .rejects.toMatchObject({ status: 400, code: 'confirmation_mismatch' });

    // Record delete without confirm -> 428
    await expect(api('/zones/example.test/records/10', { method: 'DELETE', headers: { 'If-Match': zoneEtag(1, 1) } }))
      .rejects.toMatchObject({ status: 428, code: 'confirmation_required' });

    // Record delete with mismatched confirm -> 400
    await expect(api('/zones/example.test/records/10?confirm=99', { method: 'DELETE', headers: { 'If-Match': zoneEtag(1, 1) } }))
      .rejects.toMatchObject({ status: 400, code: 'confirmation_mismatch' });

    // Record delete with matching confirm -> 204
    await expect(api('/zones/example.test/records/10?confirm=10', { method: 'DELETE', headers: { 'If-Match': zoneEtag(1, 1) } }))
      .resolves.toBeUndefined();

    // Zone delete with matching confirm -> 204
    await expect(api('/zones/example.test?confirm=example.test.', { method: 'DELETE', headers: { 'If-Match': zoneEtag(1, 2) } }))
      .resolves.toBeUndefined();
  });

  it('provides translations for confirmation_required and confirmation_mismatch in both locales', () => {
    for (const locale of ['en', 'it'] as const) {
      expect(messageFor(locale, 'err_confirmation_required')).toBeTruthy();
      expect(messageFor(locale, 'err_confirmation_mismatch')).toBeTruthy();
    }
  });

  it('UI zone delete component sends confirm query parameter to contractServer', async () => {
    setToken('test-token');
    localStorage.setItem('rdns_locale', 'en');
    contractServer({
      zones: [{
        id: 1,
        name: 'first.example.',
        revision: 1,
        etag: zoneEtag(1, 1),
        active: false,
        soa_mname: 'ns1.first.example.',
        soa_rname: 'admin.first.example.',
        soa_serial: 1,
        soa_refresh: 3600,
        soa_retry: 900,
        soa_expire: 604800,
        soa_minimum: 300,
        soa_ttl: 300,
      }],
    }).install();

    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(QueryClientProvider, { client: queryClient! },
      createElement(I18nProvider, null,
        createElement(TableDensityProvider, null,
          createElement(MemoryRouter, null,
            createElement(Routes, null, createElement(Route, { path: '/', element: createElement(Zones) })),
          ),
        ),
      ),
    )));

    // Wait for the delete button in the list
    let deleteBtn: HTMLButtonElement | null = null;
    for (let attempt = 0; attempt < 60; attempt += 1) {
      deleteBtn = container.querySelector<HTMLButtonElement>('button[aria-label="Delete first.example."]');
      if (deleteBtn) break;
      await act(async () => { await new Promise(resolve => setTimeout(resolve, 10)); });
    }
    expect(deleteBtn).toBeTruthy();

    await act(async () => { deleteBtn!.click(); });

    // Wait for dialog
    let dialog: HTMLElement | null = null;
    for (let attempt = 0; attempt < 60; attempt += 1) {
      dialog = document.body.querySelector<HTMLElement>('[role="alertdialog"]');
      if (dialog) break;
      await act(async () => { await new Promise(resolve => setTimeout(resolve, 10)); });
    }
    expect(dialog).toBeTruthy();

    const confirmBtn = [...(dialog?.querySelectorAll<HTMLButtonElement>('button') ?? [])].find(b => b.textContent?.trim() === 'Delete');
    expect(confirmBtn).toBeTruthy();

    await act(async () => { confirmBtn!.click(); });

    // The confirmation dialog should close on successful 204 delete
    for (let attempt = 0; attempt < 60; attempt += 1) {
      if (!document.body.querySelector('[role="alertdialog"]')) break;
      await act(async () => { await new Promise(resolve => setTimeout(resolve, 10)); });
    }
    expect(document.body.querySelector('[role="alertdialog"]')).toBeNull();
  });
});

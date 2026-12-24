import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import toast from 'react-hot-toast';
import { TableDensityProvider } from './TableDensityProvider';
import { ThemeProvider } from './ThemeProvider';
import { I18nProvider } from '../i18n/I18nProvider';
import { setDemoMode } from '../lib/session';
import ManagementApp from '../ManagementApp';

/*
 * UI-006, UX-22: the shell's first focusable element is a skip link that
 * takes focus past the navigation and Sign out to the page content. The
 * browser audit (tests/a11y-audit.mjs) checks it is visible when focused.
 */

async function waitFor(check: () => boolean, label: string) {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    if (check()) return;
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 10)); });
  }
  throw new Error(`Timed out waiting for ${label}`);
}

describe('the shell skip link', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;

  afterEach(async () => {
    await act(async () => { toast.remove(); });
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    localStorage.clear();
    sessionStorage.clear();
    vi.unstubAllGlobals();
    window.history.pushState({}, '', '/');
  });

  async function render(locale: 'en' | 'it') {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('the demo sent a request'); }));
    setDemoMode(true);
    localStorage.setItem('rdns_locale', locale);
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(ThemeProvider, null, createElement(I18nProvider, null, createElement(TableDensityProvider, null, createElement(ManagementApp, { demo: true, onLogout: () => {} }))))));
    await waitFor(() => container!.querySelector('h1') !== null, 'the page heading');
  }

  const focusable = () => [...container!.querySelectorAll<HTMLElement>('a[href], button:not([disabled]), input, select, textarea, [tabindex]:not([tabindex="-1"])')];

  it('comes before the navigation and Sign out, and moves focus to the page content', async () => {
    await render('en');
    const link = focusable()[0];
    expect(link.tagName).toBe('A');
    expect(link.textContent).toBe('Skip to main content');
    expect(link.getAttribute('href')).toBe('#main-content');
    const content = container!.querySelector<HTMLElement>('#main-content')!;
    expect(content.closest('main')).not.toBeNull();
    expect(content.querySelector('h1')).not.toBeNull();
    expect(content.querySelector('nav')).toBeNull();
    expect(content.textContent).not.toContain('Sign out');

    await act(async () => { link.click(); });
    expect(document.activeElement).toBe(content);
    expect(window.location.hash).toBe('');
  });

  it('is translated', async () => {
    await render('it');
    expect(focusable()[0].textContent).toBe('Vai al contenuto principale');
  });
});

/** Whether an element is displayed from the lg breakpoint (the desktop sidebar); jsdom has no layout, so its classes decide. */
function displayedOnDesktop(element: Element): boolean {
  if (element.getAttribute('aria-hidden') === 'true' || (element as HTMLElement).hidden) return false;
  const classes = [...element.classList];
  if (classes.includes('lg:hidden')) return false;
  return !(classes.includes('hidden') && !classes.some(name => /^lg:(block|flex|inline-flex|grid)$/.test(name)));
}

/** The accessible name a control has on the desktop: aria-label, else the text of what is displayed or visually hidden (sr-only), never of what is not displayed. */
function desktopName(element: Element): string {
  const label = element.getAttribute('aria-label');
  if (label) return label.trim();
  const text = (node: Node): string => node.nodeType === Node.TEXT_NODE ? node.textContent ?? ''
    : node instanceof Element && displayedOnDesktop(node) ? [...node.childNodes].map(text).join('') : '';
  return [...element.childNodes].map(text).join('').trim();
}

describe('the collapsible sidebar', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;
  const realStorage = globalThis.localStorage;

  afterEach(async () => {
    Object.defineProperty(globalThis, 'localStorage', { value: realStorage, writable: true, configurable: true });
    await act(async () => { toast.remove(); });
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    localStorage.clear();
    sessionStorage.clear();
    vi.unstubAllGlobals();
    window.history.pushState({}, '', '/');
  });

  async function render() {
    if (root) await act(async () => root?.unmount());
    container?.remove();
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('the demo sent a request'); }));
    setDemoMode(true);
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(ThemeProvider, null, createElement(I18nProvider, null, createElement(TableDensityProvider, null, createElement(ManagementApp, { demo: true, onLogout: () => {} }))))));
    await waitFor(() => container!.querySelector('h1') !== null, 'the page heading');
  }

  const aside = () => container!.querySelector('aside')!;
  const toggle = () => container!.querySelector<HTMLButtonElement>('[data-sidebar-toggle]')!;
  const controls = () => [...aside().querySelectorAll<HTMLElement>('a[href], button')].filter(displayedOnDesktop);
  const PAGES = ['DNS zones', 'Import zone', 'Forward zones', 'Analytics', 'Audit log', 'Server status', 'Settings'];

  it('collapses to a rail of icons where every control keeps its name and gets a tooltip, and is remembered by this browser', async () => {
    localStorage.setItem('rdns_locale', 'en');
    await render();
    expect(aside().hasAttribute('data-collapsed')).toBe(false);
    expect(desktopName(toggle())).toBe('Collapse sidebar');
    const named = controls().map(desktopName);
    expect(named).toEqual(['Search pages and zones', ...PAGES, 'Sign out', 'Collapse sidebar']);
    expect(controls().filter(control => control.hasAttribute('title'))).toEqual([]);

    toggle().focus();
    await act(async () => { toggle().click(); });
    expect(aside().hasAttribute('data-collapsed')).toBe(true);
    expect(localStorage.getItem('rdns_sidebar_collapsed')).toBe('1');
    expect(document.activeElement).toBe(toggle());
    // Every control of the rail keeps the same accessible name, and says it in a tooltip.
    expect(controls().map(desktopName)).toEqual(['Search pages and zones', ...PAGES, 'Sign out', 'Expand sidebar']);
    for (const control of controls()) expect(control.getAttribute('title')).toContain(desktopName(control));
    // The group names still name their lists, and the backend status is still read.
    for (const list of aside().querySelectorAll('ul[aria-labelledby]')) expect(desktopName(document.getElementById(list.getAttribute('aria-labelledby')!)!)).not.toBe('');
    expect(desktopName(aside().querySelector('[role="status"]')!)).toBe('Local demo');

    // A new visit in the same browser starts collapsed.
    await render();
    expect(aside().hasAttribute('data-collapsed')).toBe(true);
    await act(async () => { toggle().click(); });
    expect(aside().hasAttribute('data-collapsed')).toBe(false);
    expect(localStorage.getItem('rdns_sidebar_collapsed')).toBe('0');
    await render();
    expect(aside().hasAttribute('data-collapsed')).toBe(false);
  });

  it('is offered from the desktop width only: the toggle and every collapsed style apply from lg, never to the phone drawer', async () => {
    localStorage.setItem('rdns_locale', 'en');
    localStorage.setItem('rdns_sidebar_collapsed', '1');
    await render();
    expect(toggle().classList.contains('hidden')).toBe(true);
    expect(toggle().classList.contains('lg:flex')).toBe(true);
    expect(aside().classList.contains('w-62')).toBe(true);
    expect(aside().classList.contains('lg:w-[72px]')).toBe(true);
    const unprefixed = [...aside().querySelectorAll('[class]:not([data-name-rest])')].flatMap(element => [...element.classList]).filter(name => ['sr-only', 'w-[72px]', 'px-0', 'gap-0'].includes(name));
    expect(unprefixed).toEqual([]);
  });

  it('works when this browser blocks storage, and is translated', async () => {
    const blocked = { getItem: () => { throw new Error('blocked'); }, setItem: () => { throw new Error('blocked'); }, removeItem: () => { throw new Error('blocked'); }, clear: () => {}, key: () => null, length: 0 };
    Object.defineProperty(globalThis, 'localStorage', { value: blocked, writable: true, configurable: true });
    Object.defineProperty(navigator, 'language', { value: 'it-IT', configurable: true });
    try {
      await render();
      expect(desktopName(toggle())).toBe('Comprimi la barra laterale');
      await act(async () => { toggle().click(); });
      expect(aside().hasAttribute('data-collapsed')).toBe(true);
      expect(desktopName(toggle())).toBe('Espandi la barra laterale');
    } finally {
      delete (navigator as unknown as Record<string, unknown>).language;
    }
  });
});

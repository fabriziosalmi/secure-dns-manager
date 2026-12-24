import { useEffect, useRef, useState } from 'react';
import { Link, NavLink, Outlet, useLocation } from 'react-router';
import { LogOut, Menu, Network, PanelLeftClose, PanelLeftOpen, Search, TriangleAlert, UserRound, X } from 'lucide-react';
import { Button } from './ui/Button';
import { CommandPalette } from './CommandPalette';
import { useAccess } from '../lib/access';
import { navGroupsFor } from './navigation';
import { useI18n } from '../i18n/I18nProvider';
import { personName } from '../lib/session';
import { useHealth } from '../lib/serverStatus';
import { ensureAnnouncer } from '../lib/announce';
import { isApplePlatform, isPaletteShortcut, paletteKeyShortcuts } from '../lib/platform';

/** Where this browser remembers a collapsed sidebar ('1') or an expanded one ('0'). */
export const SIDEBAR_COLLAPSED_KEY = 'rdns_sidebar_collapsed';

function readCollapsed(): boolean {
  try { return localStorage.getItem(SIDEBAR_COLLAPSED_KEY) === '1'; } catch { return false; }
}

function writeCollapsed(collapsed: boolean): void {
  try { localStorage.setItem(SIDEBAR_COLLAPSED_KEY, collapsed ? '1' : '0'); } catch { /* storage may be disabled: the choice lasts for this page only */ }
}

export function Shell({ demo = false, onLogout }: { demo?: boolean; onLogout: () => void }) {
  const { t } = useI18n();
  const access = useAccess();
  const caller = access.principal === null ? null : `${personName(access.principal)}${access.canWriteAnything ? '' : ` · ${t('roleReadonly')}`}`;
  const health = useHealth();
  const databaseReady = health.data?.health.database === 'ok';
  // Warnings describe configuration, so the last ones read stay visible even if a later read fails.
  const warnings = health.data?.health.warnings ?? [];
  const healthLabel = demo ? t('demoStatus') : health.isPending ? t('checking') : health.isError ? t('apiUnavailable') : databaseReady ? t('apiConnected') : t('apiReachableDatabaseDown');
  const healthClass = demo || (health.isSuccess && databaseReady) ? 'bg-success' : health.isPending ? 'bg-warning' : 'bg-danger';
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  /*
   * rustcd's "Collapse sidebar": from lg the sidebar can shrink to a 72 px
   * rail of icons, remembered per browser. Every label stays in the DOM,
   * visually hidden, so each control keeps its accessible name, and a
   * tooltip (title) names it for the pointer. Phones have the drawer
   * instead: the toggle is not shown there and the drawer is always full.
   */
  const [collapsed, setCollapsed] = useState(readCollapsed);
  const toggleCollapsed = () => {
    const next = !collapsed;
    setCollapsed(next);
    writeCollapsed(next);
  };
  const hideCollapsed = collapsed ? 'lg:sr-only' : '';
  const centerCollapsed = collapsed ? 'lg:justify-center lg:gap-0 lg:px-0' : '';
  const location = useLocation();
  // The shared polite live region (lib/announce) is on the page before its first message.
  useEffect(() => { ensureAnnouncer(); }, []);
  const menuButton = useRef<HTMLButtonElement>(null);
  const sidebar = useRef<HTMLElement>(null);
  const navigation = useRef<HTMLElement>(null);
  const shortcut = isApplePlatform() ? t('shortcutApple') : t('shortcutOther');
  const keyShortcuts = paletteKeyShortcuts();
  const close = () => {
    setMobileOpen(false);
    requestAnimationFrame(() => menuButton.current?.focus());
  };
  const open = () => {
    setMobileOpen(true);
  };
  useEffect(() => {
    if (!mobileOpen) return;
    requestAnimationFrame(() => navigation.current?.querySelector('a')?.focus());
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setMobileOpen(false);
        requestAnimationFrame(() => menuButton.current?.focus());
      } else if (event.key === 'Tab') {
        // Only the controls shown in the drawer: the desktop-only ones are in the DOM but not displayed.
        const items = [...(sidebar.current?.querySelectorAll<HTMLElement>('a[href], button:not([disabled])') ?? [])].filter(item => item.getClientRects().length > 0);
        const first = items[0];
        const last = items.at(-1);
        if (event.shiftKey && document.activeElement === first) {
          event.preventDefault();
          last?.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first?.focus();
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileOpen]);
  /*
   * The command palette opens with Cmd+K on Apple platforms and Ctrl+K
   * elsewhere, from anywhere on the page, a text field included, as in
   * rustcd; no other key is taken from typing. It does not open over another
   * dialog. From the navigation drawer, the drawer closes first, so focus
   * comes back to the menu button when the palette closes.
   */
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || !isPaletteShortcut(event)) return;
      event.preventDefault();
      if (paletteOpen || document.querySelector('[data-modal-layer]')) return;
      if (mobileOpen) {
        close();
        requestAnimationFrame(() => setPaletteOpen(true));
        return;
      }
      setPaletteOpen(true);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  });
  const nav = (
    <nav id="primary-navigation" ref={navigation} aria-label={t('navigation')} className="flex min-h-0 flex-1 flex-col gap-3.5 overflow-y-auto px-3 py-2">
      {navGroupsFor(access.zonesOnly).map(group => <div key={group.id}>
        <p id={`nav-group-${group.id}`} className={`mx-2 mb-1 mt-1.5 text-[11px] font-semibold uppercase tracking-[0.04em] text-ink-subtle ${hideCollapsed}`}>{t(group.label)}</p>
        <ul aria-labelledby={`nav-group-${group.id}`} className="flex flex-col gap-0.5">
          {group.items.map(({ to, label, icon: Icon }) => <li key={to}>
            <NavLink to={to} end={to === '/'} onClick={close} title={collapsed ? t(label) : undefined} className={({ isActive }) => `flex h-9 items-center gap-3 rounded-control px-2.5 text-sm ${centerCollapsed} ${isActive ? 'bg-accent-subtle font-semibold text-accent' : 'font-medium text-ink-secondary hover:bg-surface-muted hover:text-ink'}`}>
              <Icon className="h-[18px] w-[18px] shrink-0" aria-hidden="true" /><span data-nav-label className={hideCollapsed}>{t(label)}</span>
            </NavLink>
          </li>)}
        </ul>
      </div>)}
    </nav>
  );

  return (
    <div className="flex min-h-screen bg-ground text-ink">
      {/* The first tab stop (WCAG 2.4.1, UX-22): past the navigation and Sign out to the page itself. Visible only while focused. */}
      <a href="#main-content" data-skip-link onClick={event => { event.preventDefault(); document.getElementById('main-content')?.focus(); }} className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-[60] focus:inline-flex focus:min-h-10 focus:items-center focus:rounded-control focus:border focus:border-accent-line focus:bg-surface focus:px-4 focus:text-sm focus:font-semibold focus:text-accent focus:shadow-lg focus:outline-hidden focus:ring-2 focus:ring-accent">{t('skipToContent')}</a>
      {mobileOpen && <div aria-hidden="true" className="fixed inset-0 z-40 bg-backdrop lg:hidden" onClick={close} />}
      {/* rustcd's sidebar: 248 px, brand row, search, grouped navigation, then backend status and Sign out at the bottom. From lg it stays in view while the page scrolls. */}
      <aside ref={sidebar} id="app-sidebar" data-collapsed={collapsed ? '' : undefined} className={`fixed inset-y-0 left-0 z-50 flex w-62 flex-col border-r border-line bg-surface transition-transform lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 lg:visible ${collapsed ? 'lg:w-[72px]' : ''} ${mobileOpen ? 'translate-x-0 visible' : '-translate-x-full invisible'}`}>
        <div className={`flex h-16 shrink-0 items-center gap-2.5 border-b border-line-subtle px-4 ${centerCollapsed}`}>
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-accent-subtle text-accent"><Network className="h-[18px] w-[18px]" aria-hidden="true" /></span>
          <div className={`flex min-w-0 flex-1 flex-col leading-tight ${hideCollapsed}`}><span className="truncate text-sm font-semibold">Secure DNS Manager</span><span className="text-xs text-ink-subtle">{t('shellSubtitle')}</span></div>
          <button className="flex h-10 w-10 items-center justify-center rounded-control hover:bg-surface-muted lg:hidden" aria-label={t('closeMenu')} onClick={close}><X className="h-5 w-5" aria-hidden="true" /></button>
        </div>
        {/* rustcd's sidebar search with its shortcut hint: it opens the command palette. Phones open it from the top bar instead. */}
        <div className="hidden shrink-0 px-3 pt-3 lg:block">
          {/* The name comes from the content: the visible word ("Search") and the rest of "Search pages and zones", visually hidden, so the visible text is the start of the name (WCAG 2.5.3). */}
          <button type="button" data-palette-trigger aria-haspopup="dialog" aria-keyshortcuts={keyShortcuts} title={collapsed ? `${t('paletteTrigger')} (${shortcut})` : undefined} onClick={() => setPaletteOpen(true)} className={`flex h-9 w-full items-center gap-2 rounded-control border border-line bg-surface-muted px-2.5 text-left text-[13px] text-ink-muted hover:border-line-strong hover:text-ink focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-accent ${centerCollapsed}`}>
            <Search className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span className={`min-w-0 flex-1 truncate ${hideCollapsed}`}>{t('paletteTriggerShort')}<span data-name-rest className="sr-only">{t('paletteTriggerRest')}</span></span>
            <kbd aria-hidden="true" className={`shrink-0 whitespace-nowrap rounded-[4px] border border-line bg-surface px-1.5 font-sans text-[11px] text-ink-muted ${collapsed ? 'lg:hidden' : ''}`}>{shortcut}</kbd>
          </button>
        </div>
        {nav}
        <div className="flex shrink-0 flex-col gap-2 border-t border-line-subtle p-3">
          <p className={`flex min-h-7 items-center gap-2 px-2 text-xs text-ink-muted ${centerCollapsed}`} role="status" title={collapsed ? healthLabel : undefined}><span className={`h-2 w-2 shrink-0 rounded-full ${healthClass}`} aria-hidden="true" /><span className={hideCollapsed}>{healthLabel}</span></p>
          {caller && <p data-signed-in title={caller} className={`flex min-h-7 items-center gap-2 px-2 text-xs text-ink-muted ${centerCollapsed}`}><UserRound className="h-4 w-4 shrink-0" aria-hidden="true" /><span className={`min-w-0 truncate ${hideCollapsed}`}><span className="sr-only">{t('signedInAs')} </span>{caller}</span></p>}
          <Button variant="ghost" icon={<LogOut />} onClick={onLogout} title={collapsed ? t('logout') : undefined} className={`w-full justify-start gap-2.5 px-2.5 text-[13px] font-medium ${centerCollapsed}`}><span className={hideCollapsed}>{t('logout')}</span></Button>
          <button type="button" data-sidebar-toggle onClick={toggleCollapsed} title={collapsed ? t('expandSidebar') : undefined} className={`hidden h-9 w-full items-center gap-2.5 rounded-control px-2.5 text-[13px] font-medium text-ink-muted hover:bg-surface-muted hover:text-ink focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-accent lg:flex ${centerCollapsed}`}>
            {collapsed ? <PanelLeftOpen className="h-4 w-4 shrink-0" aria-hidden="true" /> : <PanelLeftClose className="h-4 w-4 shrink-0" aria-hidden="true" />}
            <span className={hideCollapsed}>{collapsed ? t('expandSidebar') : t('collapseSidebar')}</span>
          </button>
        </div>
      </aside>
      <main inert={mobileOpen} className="min-w-0 flex-1 overflow-y-auto">
        <div className="sticky top-0 z-30 flex h-14 items-center gap-2 border-b border-line bg-surface/95 pl-1 pr-2 backdrop-blur lg:hidden">
          <button ref={menuButton} aria-label={mobileOpen ? t('closeMenu') : t('openMenu')} aria-controls="primary-navigation" aria-expanded={mobileOpen} onClick={() => mobileOpen ? close() : open()} className="flex h-11 w-11 items-center justify-center rounded-control text-ink-secondary hover:bg-surface-muted hover:text-ink">{mobileOpen ? <X className="h-[22px] w-[22px]" /> : <Menu className="h-[22px] w-[22px]" />}</button>
          <span className="flex-1 truncate text-[17px] font-semibold">{location.pathname === '/' ? t('dnsZones') : location.pathname === '/settings' ? t('settings') : location.pathname === '/analytics' ? t('analytics') : location.pathname === '/audit' ? t('auditLog') : location.pathname === '/import' ? t('importZone') : location.pathname === '/forward-zones' ? t('forwardZones') : location.pathname === '/status' ? t('serverStatus') : t('detail')}</span>
          <button type="button" data-palette-trigger aria-label={t('paletteTrigger')} title={t('paletteTrigger')} aria-haspopup="dialog" aria-keyshortcuts={keyShortcuts} onClick={() => setPaletteOpen(true)} className="flex h-11 w-11 items-center justify-center rounded-control text-ink-secondary hover:bg-surface-muted hover:text-ink"><Search className="h-5 w-5" aria-hidden="true" /></button>
          <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${healthClass}`} title={healthLabel} aria-label={healthLabel} role="status" />
          <Link to="/" aria-label={t('goToZones')} className="flex h-11 w-11 items-center justify-center rounded-control hover:bg-surface-muted"><Network className="h-5 w-5 text-accent" aria-hidden="true" /></Link>
        </div>
        {/* On every page of the demo, and not dismissible: what is shown is bundled sample data, never live server data (UI-008). */}
        {demo && <p data-demo-banner className="border-b border-warning-line bg-warning-subtle px-4 py-2 text-center text-[13px] text-warning-ink"><strong className="font-semibold">{t('demoBannerTitle')}</strong> · {t('demoBanner')}</p>}
        {/* Persistent and not dismissible (REC-009). The live region stays mounted, so the banner is announced once when it appears or its text changes, never on an unchanged refetch. */}
        <div aria-live="polite" data-health-live>
          {warnings.length > 0 && <section data-health-warnings aria-label={t('healthWarningBanner', { count: warnings.length })} className="flex flex-wrap items-start gap-x-3 gap-y-2 border-b border-warning-line bg-warning-subtle px-4 py-3 text-[13px] text-warning-ink lg:px-7">
            <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <p className="font-semibold">{t('healthWarningBanner', { count: warnings.length })}</p>
              <ul className="mt-1 list-disc space-y-0.5 pl-5">{warnings.map((warning, index) => <li key={`${index}:${warning}`} className="break-words">{warning}</li>)}</ul>
            </div>
            <Link to="/status" className="rounded-control font-medium underline underline-offset-2 focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-accent">{t('viewServerStatus')}</Link>
          </section>}
        </div>
        <div id="main-content" tabIndex={-1} className="mx-auto w-full max-w-[1640px] p-4 outline-none lg:px-7 lg:pb-10 lg:pt-6"><Outlet /></div>
      </main>
      {paletteOpen && <CommandPalette onClose={() => setPaletteOpen(false)} />}
    </div>
  );
}

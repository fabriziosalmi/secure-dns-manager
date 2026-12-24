import { useEffect, useId, useState, type KeyboardEvent } from 'react';
import { createPortal } from 'react-dom';
import { useNavigate } from 'react-router';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { Globe, Search, type LucideIcon } from 'lucide-react';
import { useI18n } from '../i18n/I18nProvider';
import { useModal } from '../hooks/useModal';
import { SEARCH_DEBOUNCE_MS } from '../hooks/useListFilters';
import { ListShapeError, listErrorText } from '../hooks/useServerList';
import { useErrorText } from '../i18n/apiErrors';
import { api, type Page, type Zone } from '../lib/client';
import { listQueryString, trimSearch } from '../lib/listQuery';
import { DnsName } from './TableCells';
import { useAccess } from '../lib/access';
import { navGroupsFor } from './navigation';

/** At most this many zones are asked for and offered: the palette jumps to a zone, it does not list them. */
export const PALETTE_ZONE_LIMIT = 8;

interface PaletteOption { id: string; kind: 'page' | 'zone'; label: string; detail: string; to: string; icon: LucideIcon }

/**
 * The command palette (rustcd's Cmd K): a modal dialog holding a combobox
 * (WAI-ARIA combobox with a listbox popup). It offers the pages of the
 * navigation and the zones whose name matches what is typed, and opens the
 * one chosen.
 *
 * Zones come from the server, never from a copy held here: once typing
 * pauses, one request for the zone list with `q` and a small `limit`; what
 * matches (and how case and characters compare) is the server's decision,
 * and the rows are shown as it returns them. The demo answers the same
 * request through its own transport (lib/client).
 *
 * Keyboard: focus stays in the text field; Up and Down move the active
 * option (aria-activedescendant), Home and End go to the first and last,
 * Enter opens the active option, Escape closes the dialog and focus goes
 * back to the control that opened it (useModal). The number of results is
 * announced in a polite status line.
 */
export function CommandPalette({ onClose }: { onClose: () => void }) {
  const { t } = useI18n();
  const { errorReport } = useErrorText();
  const navigate = useNavigate();
  const modalRef = useModal<HTMLElement>(true, onClose);
  const baseId = useId();
  const listId = `${baseId}-list`;
  const titleId = `${baseId}-title`;
  const hintId = `${baseId}-hint`;
  const [text, setText] = useState('');
  const [active, setActive] = useState(0);
  const term = trimSearch(text);
  const [debounced, setDebounced] = useState('');

  useEffect(() => {
    if (term === debounced) return undefined;
    const timer = window.setTimeout(() => setDebounced(term), SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [term, debounced]);

  const zones = useQuery({
    queryKey: ['palette-zones', debounced],
    queryFn: async () => {
      const page = await api<Page<Zone>>(`/zones?${listQueryString({ q: debounced }, null, PALETTE_ZONE_LIMIT)}`);
      if (!page || !Array.isArray(page.items)) throw new ListShapeError();
      return page.items;
    },
    enabled: debounced !== '',
    placeholderData: keepPreviousData,
    retry: false,
    gcTime: 0,
  });

  const groups = navGroupsFor(useAccess().zonesOnly);
  const lowered = term.toLowerCase();
  const pages: PaletteOption[] = groups.flatMap(group => group.items.map(item => ({ group, item })))
    .filter(({ item }) => lowered === '' || t(item.label).toLowerCase().includes(lowered))
    .map(({ group, item }) => ({ id: `${baseId}-page-${groups.flatMap(entry => entry.items).indexOf(item)}`, kind: 'page', label: t(item.label), detail: t(group.label), to: item.to, icon: item.icon }));
  const zoneOptions: PaletteOption[] = term === '' || debounced === '' ? [] : (zones.data ?? []).map(zone => ({
    id: `${baseId}-zone-${zone.id}`, kind: 'zone', label: zone.name, detail: `${t('paletteZoneKind')} · ${zone.active ? t('active') : t('inactive')}`, to: `/zones/${encodeURIComponent(zone.name)}`, icon: Globe,
  }));
  const options = [...pages, ...zoneOptions];
  const count = options.length;
  const activeIndex = count === 0 ? -1 : Math.min(active, count - 1);
  const activeOption = activeIndex >= 0 ? options[activeIndex] : undefined;
  const searching = term !== '' && (term !== debounced || zones.isFetching);
  const zoneError = term !== '' && term === debounced && zones.isError ? t('paletteZonesFailed', { message: listErrorText(zones.error, t('zonesUnavailable'), errorReport) }) : null;

  useEffect(() => {
    if (!activeOption) return;
    const element = document.getElementById(activeOption.id);
    if (typeof element?.scrollIntoView === 'function') element.scrollIntoView({ block: 'nearest' });
  }, [activeOption]);

  const choose = (option: PaletteOption) => {
    onClose();
    navigate(option.to);
  };

  const onKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      if (count === 0) return;
      setActive(event.key === 'ArrowDown' ? (activeIndex + 1) % count : (activeIndex - 1 + count) % count);
    } else if ((event.key === 'Home' || event.key === 'End') && count > 0) {
      event.preventDefault();
      setActive(event.key === 'Home' ? 0 : count - 1);
    } else if (event.key === 'Enter' && !event.nativeEvent.isComposing) {
      event.preventDefault();
      if (activeOption) choose(activeOption);
    }
  };

  const status = term === '' ? t('paletteIdle', { count: pages.length })
    : zoneError ?? (searching && zoneOptions.length === 0 ? t('paletteSearching')
      : count === 0 ? t('paletteNoResults')
        : count === 1 ? t('paletteResultOne') : t('paletteResultMany', { count }));

  const renderGroup = (key: 'pages' | 'zones', label: string, items: PaletteOption[], offset: number) => items.length === 0 ? null : (
    <div role="group" aria-labelledby={`${baseId}-${key}`} className="py-1">
      <div id={`${baseId}-${key}`} aria-hidden="true" className="px-2.5 pb-1 pt-1.5 text-[11px] font-semibold uppercase tracking-[0.04em] text-ink-muted">{label}</div>
      {items.map((option, index) => {
        const selected = offset + index === activeIndex;
        const Icon = option.icon;
        return <div key={option.id} id={option.id} role="option" aria-selected={selected} data-palette-option={option.kind}
          onMouseDown={event => event.preventDefault()} onMouseMove={() => { if (!selected) setActive(offset + index); }} onClick={() => choose(option)}
          className={`flex min-h-9 cursor-pointer items-center gap-2.5 rounded-control px-2.5 py-1.5 text-[13.5px] ${selected ? 'bg-accent-subtle text-accent' : 'text-ink'}`}>
          <Icon aria-hidden="true" className="h-4 w-4 shrink-0" />
          <span className={`min-w-0 flex-1 break-words ${option.kind === 'zone' ? 'font-mono' : 'font-medium'}`}>{option.kind === 'zone' ? <DnsName name={option.label} /> : option.label}</span>
          <span className={`shrink-0 text-xs ${selected ? 'text-accent' : 'text-ink-muted'}`}>{option.detail}</span>
        </div>;
      })}
    </div>
  );

  return createPortal(
    <div data-modal-layer data-command-palette className="fixed inset-0 z-[100] flex items-start justify-center bg-backdrop p-4 pt-[10vh] backdrop-blur-[2px]" onMouseDown={event => { if (event.target === event.currentTarget) onClose(); }}>
      <section ref={modalRef} role="dialog" aria-modal="true" aria-labelledby={titleId} tabIndex={-1} className="flex max-h-[min(72vh,520px)] w-full max-w-[640px] flex-col overflow-hidden rounded-panel border border-line-strong bg-surface text-ink shadow-overlay outline-none">
        <h2 id={titleId} className="sr-only">{t('paletteTitle')}</h2>
        <div className="flex items-center gap-2 border-b border-line px-3 py-2.5">
          <Search aria-hidden="true" className="h-4 w-4 shrink-0 text-ink-muted" />
          <input data-autofocus type="text" role="combobox" value={text} autoComplete="off" spellCheck={false}
            aria-label={t('paletteTrigger')} aria-describedby={hintId} aria-autocomplete="list"
            aria-expanded={count > 0} aria-controls={listId} aria-activedescendant={activeOption?.id}
            placeholder={t('palettePlaceholder')}
            onChange={event => { setText(event.target.value); setActive(0); }} onKeyDown={onKeyDown}
            className="h-9 min-w-0 flex-1 rounded-control bg-transparent px-2 text-[15px] text-ink outline-none focus-visible:ring-2 focus-visible:ring-accent" />
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto">
          <div id={listId} role="listbox" aria-label={t('paletteResults')} hidden={count === 0} className="p-1.5">
            {renderGroup('pages', t('palettePages'), pages, 0)}
            {renderGroup('zones', t('paletteZones'), zoneOptions, pages.length)}
          </div>
          {zoneError && <p data-palette-error className="px-4 pb-2 pt-1 text-sm text-danger">{zoneError}</p>}
          {count === 0 && !zoneError && <p data-palette-empty className="px-4 py-6 text-center text-sm text-ink-muted">{searching ? t('paletteSearching') : t('paletteNoResults')}</p>}
        </div>
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 border-t border-line px-3.5 py-2 text-xs text-ink-muted">
          <p role="status" aria-live="polite" data-palette-status>{status}</p>
          <p id={hintId}>{t('paletteHint')}</p>
        </div>
      </section>
    </div>,
    document.body,
  );
}

import { useEffect, useRef } from 'react';
import { ChevronsDown } from 'lucide-react';
import { Button } from './ui/Button';
import { QueryErrorNotice } from './ui/QueryErrorNotice';
import { useI18n } from '../i18n/I18nProvider';
import { isStaleCursor, listErrorText } from '../hooks/useServerList';
import { useErrorText } from '../i18n/apiErrors';

interface ListFooterProps {
  /** Rows loaded so far, across every page read. */
  loaded: number;
  hasMore: boolean;
  loadingMore: boolean;
  moreError: unknown;
  restartedNotice: boolean;
  /** Accessible name of the "Load more" button, such as "Load more records". */
  loadMoreLabel: string;
  fallbackError: string;
  onLoadMore: () => Promise<void>;
  onRestart: () => Promise<void>;
  /** Moves focus to the row at this index, once it is rendered. */
  focusRow: (index: number) => void;
}

/**
 * The end of a server-side table: how many rows are loaded (the API gives no
 * total, so none is claimed), a "Load more" button while the server has
 * another page, and what happened when a page could not be read.
 *
 * Focus: the button keeps focus while more pages remain. When the last page
 * arrives and the button goes away, focus moves to the first row that page
 * added, so it never falls back to the top of the document.
 */
export function ListFooter({ loaded, hasMore, loadingMore, moreError, restartedNotice, loadMoreLabel, fallbackError, onLoadMore, onRestart, focusRow }: ListFooterProps) {
  const { t } = useI18n();
  const { errorReport } = useErrorText();
  const button = useRef<HTMLButtonElement>(null);
  const pendingFocus = useRef<number | null>(null);

  useEffect(() => {
    const index = pendingFocus.current;
    if (index === null || loadingMore) return;
    pendingFocus.current = null;
    if (!hasMore && loaded > index) focusRow(index);
  }, [loaded, hasMore, loadingMore, focusRow]);

  const loadMore = async () => {
    // The button is never disabled while loading: a disabled button drops focus.
    if (loadingMore) return;
    pendingFocus.current = document.activeElement === button.current ? loaded : null;
    await onLoadMore();
  };
  const stale = isStaleCursor(moreError);

  return <div className="space-y-3 px-4 py-4 sm:px-5">
    <p data-list-count aria-live="polite" className="text-xs text-ink-subtle">{hasMore ? t('listLoadedMore', { count: loaded }) : t('listLoadedAll', { count: loaded })}</p>
    {restartedNotice && <p role="status" data-list-restarted className="rounded-control border border-line bg-surface-muted px-3 py-2 text-sm text-ink-muted">{t('listRestarted')}</p>}
    {moreError !== null && moreError !== undefined && <QueryErrorNotice compact message={stale ? t('listChangedAgain') : listErrorText(moreError, fallbackError, errorReport)} retryLabel={stale ? t('listStartAgain') : t('retryRequest')} retryingLabel={t('retryingRequest')} busy={loadingMore} onRetry={() => { void (stale ? onRestart() : loadMore()); }} />}
    {hasMore && !(moreError && stale) && <Button ref={button} data-load-more variant="secondary" icon={<ChevronsDown />} aria-busy={loadingMore} onClick={() => { void loadMore(); }}>{loadMoreLabel}</Button>}
  </div>;
}

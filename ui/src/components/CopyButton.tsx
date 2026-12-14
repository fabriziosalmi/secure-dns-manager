import { useEffect, useRef, useState } from 'react';
import { Check, Copy, X } from 'lucide-react';
import { useI18n } from '../i18n/I18nProvider';
import { announce } from '../lib/announce';
import { copyText } from '../lib/clipboard';
import { cn } from '../lib/utils';

/** How long the button shows that the copy worked (or did not), as in rustcd. */
export const COPY_FEEDBACK_MS = 1500;

/**
 * rustcd's copy button (ux.js `copyButton`): a small icon next to a value
 * that copies the value exactly. Its accessible name and tooltip say what it
 * copies ("Copy zone name example.com."). The result is announced in the
 * shared polite live region ("Copied ...", or "Could not copy ...") and shown
 * for a moment by the icon (a check, or a cross). The button holds no text,
 * so the text of the cell it sits in stays the value alone.
 */
export function CopyButton({ value, what, className }: { value: string; what: string; className?: string }) {
  const { t } = useI18n();
  const [result, setResult] = useState<'yes' | 'no' | null>(null);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  const label = t('copyLabel', { what });
  const copy = async () => {
    const ok = await copyText(value);
    setResult(ok ? 'yes' : 'no');
    announce(t(ok ? 'copiedLabel' : 'copyFailedLabel', { what }));
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setResult(null), COPY_FEEDBACK_MS);
  };
  const Icon = result === 'yes' ? Check : result === 'no' ? X : Copy;
  return <button type="button" data-copy-button data-copied={result ?? undefined} aria-label={label} title={label}
    onClick={event => { event.stopPropagation(); void copy(); }}
    className={cn('inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-[6px] align-middle text-ink-subtle hover:bg-surface-muted hover:text-ink focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-accent data-[copied=no]:text-danger data-[copied=yes]:text-success', className)}>
    <Icon aria-hidden="true" className="h-3.5 w-3.5" />
  </button>;
}

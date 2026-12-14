/**
 * PageHeader: the top of every page. An optional eyebrow names the
 * navigation group the page belongs to ("Traffic", "Protection"), the title
 * is the page's only h1, the description says in one sentence what the page
 * is for, and actions holds the page's buttons (at most one primary).
 */
import type { ReactNode } from 'react';
import { cn } from '../../lib/utils';

export interface PageHeaderProps {
  title: string;
  /** A small control next to the title, outside the heading (such as a copy button). */
  titleAction?: ReactNode;
  eyebrow?: string;
  description?: ReactNode;
  actions?: ReactNode;
  className?: string;
}

export function PageHeader({ title, titleAction, eyebrow, description, actions, className }: PageHeaderProps) {
  const heading = <h1 tabIndex={-1} data-modal-focus-fallback className="break-words text-2xl font-semibold leading-8 tracking-[-0.01em] text-ink">{title}</h1>;
  return (
    // The actions sit at the right of the title block, as in rustcd's page header: the title block starts at 28rem and
    // takes what is left, so its description wraps first; the actions drop below it only when 28rem does not fit next to them.
    <header className={cn('flex flex-wrap items-end justify-between gap-4', className)}>
      <div className="flex min-w-0 flex-1 basis-md flex-col gap-1">
        {eyebrow && <p className="text-[13px] text-ink-muted">{eyebrow}</p>}
        {titleAction ? <div className="flex min-w-0 items-center gap-1.5"><div className="min-w-0">{heading}</div>{titleAction}</div> : heading}
        {description && <p className="text-sm text-ink-muted">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}

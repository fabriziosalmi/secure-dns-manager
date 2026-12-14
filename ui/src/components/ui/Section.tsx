/**
 * Section: a titled card, the block every page is built from. The title is a
 * heading (h2 by default) that also names the region, the optional
 * description says what the block shows, and the optional action is a link
 * to where the full data lives ("View all", "Open access logs").
 *
 * The body is padded; pass flush for a table or list that runs edge to edge.
 */
import { useId, type ReactNode } from 'react';
import { cn } from '../../lib/utils';

export interface SectionProps {
  title: string;
  description?: ReactNode;
  /** Optional action control, supplied by the page without coupling this card to routing. */
  action?: ReactNode;
  /** Heading level of the title: 2 on a page, 3 inside another section. */
  level?: 2 | 3;
  /** Drop the body padding, for a table or list that runs edge to edge. */
  flush?: boolean;
  /** Danger zone: a red border, for the block that holds a destructive action. */
  tone?: 'default' | 'danger';
  className?: string;
  children?: ReactNode;
}

export function Section({ title, description, action, level = 2, flush, tone = 'default', className, children }: SectionProps) {
  const id = useId();
  const Heading = level === 2 ? 'h2' : 'h3';
  return (
    <section
      aria-labelledby={id}
      className={cn(
        'min-w-0 overflow-hidden rounded-panel border bg-surface text-ink',
        tone === 'danger' ? 'border-danger-line' : 'border-line',
        className,
      )}
    >
      {/* rustcd's panel-head (16 20 12) and panel-body (16 20 20). */}
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 pb-3 pt-4">
        <div className="flex min-w-0 flex-col gap-0.5">
          <Heading id={id} className={cn('font-semibold text-ink', level === 2 ? 'text-base' : 'text-sm')}>{title}</Heading>
          {description && <p className="text-[13px] text-ink-muted">{description}</p>}
        </div>
        {action && <div className="flex items-center">{action}</div>}
      </div>
      <div className={flush ? '' : 'px-5 pb-5 pt-4'}>{children}</div>
    </section>
  );
}

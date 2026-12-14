import { Fragment } from 'react';
import { CircleCheck, CircleX } from 'lucide-react';

/**
 * A DNS name that wraps only after a dot, never inside a label, unless one
 * label alone is wider than the line (break-words then breaks it as a last
 * resort, so nothing is ever clipped). The text content stays the name
 * exactly: <wbr> adds a break opportunity, no character.
 */
export function DnsName({ name }: { name: string }) {
  const labels = name.split('.');
  return <>{labels.map((label, index) => <Fragment key={index}>{label}{index < labels.length - 1 && <>.<wbr /></>}</Fragment>)}</>;
}

/**
 * The state of a zone or record (UX-25) in the shared vocabulary (UX-14),
 * written out as text next to its icon, so the state never rests on colour
 * or an icon alone. Both are pills, as rustcd's status badges: an active one
 * on the success tint, an inactive one with a dashed outline; the row that
 * holds an inactive one is muted (`inactiveRowClass`).
 */
export function StateLabel({ active, label }: { active: boolean; label: string }) {
  return <span data-state-label={active ? 'active' : 'inactive'} className={active
    ? 'inline-flex items-center gap-1 whitespace-nowrap rounded-full border border-transparent bg-success-subtle px-2 py-0.5 text-xs font-medium text-success'
    : 'inline-flex items-center gap-1 whitespace-nowrap rounded-full border border-dashed border-line-strong px-2 py-0.5 text-xs font-medium text-ink-muted'}>
    {active ? <CircleCheck aria-hidden="true" className="h-3.5 w-3.5 shrink-0" /> : <CircleX aria-hidden="true" className="h-3.5 w-3.5 shrink-0" />}{label}
  </span>;
}

/** The row style of an inactive zone or record: muted text on a tinted ground, next to its StateLabel. */
export const inactiveRowClass = 'bg-surface-muted/70 text-ink-muted';

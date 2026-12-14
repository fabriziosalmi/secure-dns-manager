import type { ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useModal } from '../../hooks/useModal';
import { SessionExpiredNotice } from '../SessionExpiredNotice';
import { Button } from './Button';
import { DialogAlert } from './DialogAlert';

export interface ConfirmOptions {
  title: string;
  /** A sentence, or a block (a list of what the action changes). */
  body?: ReactNode;
  confirmLabel?: string;
  pendingLabel?: string;
  cancelLabel?: string;
  destructive?: boolean;
  busy?: boolean;
  /** A failure of the confirmed action, shown inside the dialog. */
  error?: string | null;
}

/**
 * Accessible confirmation dialog (`role="alertdialog"`) with a focus trap, Escape
 * to cancel, and focus restored to the trigger on close. Driven by `useConfirm`.
 */
export function ConfirmDialog({
  title,
  body,
  confirmLabel = 'Confirm',
  pendingLabel,
  cancelLabel = 'Cancel',
  destructive,
  busy = false,
  error,
  onConfirm,
  onCancel,
}: ConfirmOptions & { onConfirm: () => void; onCancel: () => void }) {
  const cancel = () => { if (!busy) onCancel(); };
  // A failure of the confirmed action takes focus, so it is read before the next press.
  const ref = useModal<HTMLDivElement>(true, cancel, error);
  // Into document.body, so no transformed or filtered ancestor of the page
  // that opened it can confine the overlay to its own box.
  return createPortal(
    <div data-modal-layer className="fixed inset-0 z-120 flex items-center justify-center p-4">
      <div className="absolute inset-0 bg-backdrop backdrop-blur-[2px]" onClick={cancel} aria-hidden="true" />
      {/* rustcd's confirm-dialog: 460 px, strong border, panel radius, overlay shadow; padding 16 20 20, small footer buttons. */}
      <div
        ref={ref}
        role="alertdialog"
        aria-modal="true"
        tabIndex={-1}
        aria-labelledby="confirm-title"
        aria-describedby={body ? 'confirm-body' : undefined}
        className="relative w-full max-w-[460px] rounded-panel border border-line-strong bg-surface px-5 pb-5 pt-4 text-ink shadow-overlay"
      >
        <h2 id="confirm-title" className="text-base font-semibold text-ink">{title}</h2>
        {body && (typeof body === 'string'
          ? <p id="confirm-body" className="mt-1 text-sm text-ink-secondary">{body}</p>
          : <div id="confirm-body" className="mt-1 text-sm text-ink-secondary">{body}</div>)}
        <SessionExpiredNotice />
        {error && <div className="mt-4"><DialogAlert message={error} /></div>}
        <div className="mt-5 flex justify-end gap-2">
          <Button size="sm" disabled={busy} onClick={cancel}>{cancelLabel}</Button>
          <Button size="sm" disabled={busy} variant={destructive ? 'danger-outline' : 'primary'} onClick={onConfirm}>{busy ? pendingLabel ?? confirmLabel : confirmLabel}</Button>
        </div>
      </div>
    </div>,
    document.body,
  );
}

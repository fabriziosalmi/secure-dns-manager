import { RotateCw } from 'lucide-react';
import { Button } from './Button';

interface QueryErrorNoticeProps {
  message: string;
  retryLabel: string;
  retryingLabel: string;
  busy: boolean;
  onRetry: () => void;
  compact?: boolean;
}

/** Keeps query failures actionable and lets stale data remain visible. */
export function QueryErrorNotice({ message, retryLabel, retryingLabel, busy, onRetry, compact = false }: QueryErrorNoticeProps) {
  return (
    <div role="alert" aria-busy={busy} className={`flex flex-wrap items-center justify-between gap-3 rounded-control border border-danger-line bg-danger-subtle text-sm text-danger ${compact ? 'px-4 py-3' : 'p-4'}`}>
      <p className="min-w-0 flex-1 break-words">{message}</p>
      <Button variant="secondary" size="sm" icon={<RotateCw className={busy ? 'animate-spin' : undefined} />} disabled={busy} onClick={onRetry}>
        {busy ? retryingLabel : retryLabel}
      </Button>
    </div>
  );
}

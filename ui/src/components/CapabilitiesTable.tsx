import { useI18n, type MessageKey } from '../i18n/I18nProvider';
import type { ApiCapabilities, TransportDirectionCapability } from '../lib/api';
import { capabilityImplementationText, capabilityStateText } from '../lib/capabilityText';

/** The transports the server documents, in reading order; any other key the server sends follows, sorted. */
const KNOWN_TRANSPORTS = ['udp', 'tcp', 'dot', 'doh', 'doq'];

/** Translated names for the limits the server reports today; an unknown limit shows its own key. */
const LIMIT_LABELS: Record<string, MessageKey> = {
  udp_max_inflight: 'limit_udp_max_inflight',
  query_timeout_ms: 'limit_query_timeout_ms',
  process_stream_connections: 'limit_process_stream_connections',
  listener_connections: 'limit_listener_connections',
  idle_timeout_seconds: 'limit_idle_timeout_seconds',
  frame_read_timeout_seconds: 'limit_frame_read_timeout_seconds',
  handshake_timeout_seconds: 'limit_handshake_timeout_seconds',
};

function transportOrder(transports: ApiCapabilities['transports']): string[] {
  const names = Object.keys(transports);
  return [
    ...KNOWN_TRANSPORTS.filter(name => names.includes(name)),
    ...names.filter(name => !KNOWN_TRANSPORTS.includes(name)).sort(),
  ];
}

/** Effective per-transport capabilities exactly as GET /capabilities reports them. */
export function CapabilitiesTable({ capabilities }: { capabilities: ApiCapabilities }) {
  const { t } = useI18n();
  const limitLabel = (key: string) => (Object.hasOwn(LIMIT_LABELS, key) ? t(LIMIT_LABELS[key]) : key.replaceAll('_', ' '));
  // State and implementation in words (UX-12); listener addresses stay as configured.
  const direction = (capability: TransportDirectionCapability) => `${capabilityStateText(t, capability.state)} (${capabilityImplementationText(t, capability.implementation)})`;
  // The table scrolls sideways on a phone and holds no control: the region itself takes focus, so a keyboard can scroll it (WCAG 2.1.1).
  return <div role="region" aria-label={t('serverCapabilities')} tabIndex={0} className="overflow-x-auto rounded-control outline-none focus-visible:ring-2 focus-visible:ring-accent"><table className="w-full text-left text-sm"><thead><tr className="border-b border-line text-ink-muted"><th className="py-2 pr-4">{t('transport')}</th><th className="py-2 pr-4">{t('listener')}</th><th className="py-2 pr-4">{t('upstream')}</th><th className="py-2">{t('effectiveLimits')}</th></tr></thead><tbody>
    {transportOrder(capabilities.transports).map(name => {
      const transport = capabilities.transports[name];
      return <tr key={name} className="border-b border-line-subtle"><th scope="row" className="py-2 pr-4 font-mono uppercase">{name}</th><td data-direction="listener" className="py-2 pr-4">{direction(transport.listener)}{transport.listener.addresses?.length ? ` · ${transport.listener.addresses.join(', ')}` : ''}</td><td data-direction="upstream" className="py-2 pr-4">{direction(transport.upstream)}</td><td className="py-2"><dl aria-label={t('transportLimits', { name: name.toUpperCase() })} className="grid gap-1">{Object.entries(transport.limits ?? {}).sort(([left], [right]) => left.localeCompare(right)).map(([key, value]) => <div key={key} className="flex flex-wrap justify-between gap-x-3"><dt className="text-ink-secondary">{limitLabel(key)}</dt><dd className="font-mono tabular-nums">{value}</dd></div>)}</dl></td></tr>;
    })}
  </tbody></table></div>;
}

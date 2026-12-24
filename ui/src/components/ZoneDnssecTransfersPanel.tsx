import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { KeyRound, RefreshCw, Send, ShieldCheck } from 'lucide-react';
import toast from 'react-hot-toast';
import {
  getZoneDnssec,
  getZoneTransfers,
  listSecondaryZones,
  refreshSecondaryZone,
  runZoneDnssecAction,
  triggerZoneNotify,
  type ZoneDnssecActionKind,
  type ZoneNotifyResponse,
} from '../lib/api';
import { useI18n } from '../i18n/I18nProvider';
import { Badge } from './ui/Badge';
import { Button } from './ui/Button';
import { Section } from './ui/Section';
import { useAccess } from '../lib/access';
import { CopyButton } from './CopyButton';

interface Props {
  zoneName: string;
  demo: boolean;
}

export function ZoneDnssecTransfersPanel({ zoneName, demo }: Props) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const access = useAccess();
  const readOnly = !access.canWriteZone(zoneName);
  const [expanded, setExpanded] = useState(false);
  const [lastNotify, setLastNotify] = useState<ZoneNotifyResponse | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const dnssecQuery = useQuery({
    queryKey: ['zone-dnssec', zoneName],
    queryFn: () => getZoneDnssec(zoneName),
    enabled: expanded && !demo,
    retry: false,
  });

  const transfersQuery = useQuery({
    queryKey: ['zone-transfers', zoneName],
    queryFn: () => getZoneTransfers(zoneName),
    enabled: expanded && !demo,
    retry: false,
  });

  const secondaryQuery = useQuery({
    queryKey: ['secondary-zones'],
    queryFn: () => listSecondaryZones(),
    // The list covers the whole server.
    enabled: expanded && !demo && !access.zonesOnly,
    retry: false,
  });

  const dnssecAction = useMutation({
    mutationFn: ({ action, keepKeyTag }: { action: ZoneDnssecActionKind; keepKeyTag?: number }) =>
      runZoneDnssecAction(zoneName, action, keepKeyTag),
    onSuccess: (res) => {
      const msg = res.new_key_tag !== null
        ? t('zoneDnssecActionDoneTag', { action: res.action, tag: res.new_key_tag })
        : t('zoneDnssecActionDone', { action: res.action });
      setActionNotice(msg);
      toast.success(msg);
      void queryClient.invalidateQueries({ queryKey: ['zone-dnssec', zoneName] });
      void queryClient.invalidateQueries({ queryKey: ['zone', zoneName] });
    },
    onError: (err) => {
      const msg = err instanceof Error ? err.message : t('zoneDnssecActionFailed');
      setActionNotice(msg);
      toast.error(msg);
    },
  });

  const notifyMutation = useMutation({
    mutationFn: () => triggerZoneNotify(zoneName),
    onSuccess: (res) => {
      setLastNotify(res);
      toast.success(t('zoneTransfersNotifySent', { succeeded: res.targets_succeeded, attempted: res.targets_attempted }));
    },
    onError: (err) => {
      const msg = err instanceof Error ? err.message : t('zoneTransfersNotifyFailed');
      toast.error(msg);
    },
  });

  const secondaryRefreshMutation = useMutation({
    mutationFn: () => refreshSecondaryZone(zoneName),
    onSuccess: (res) => {
      const msg = t('zoneSecondaryRefreshed', { zone: res.zone });
      setActionNotice(msg);
      toast.success(msg);
      void queryClient.invalidateQueries({ queryKey: ['secondary-zones'] });
    },
    onError: (err) => {
      const msg = err instanceof Error ? err.message : t('zoneSecondaryRefreshFailed');
      toast.error(msg);
    },
  });

  if (demo) return null;

  if (!expanded) {
    return (
      <Section title={t('zoneOpsPanelTitle')} description={t('zoneOpsPanelDescription')}>
        <Button size="sm" icon={<ShieldCheck />} onClick={() => setExpanded(true)}>
          {t('zoneOpsLoadStatus')}
        </Button>
      </Section>
    );
  }

  const dnssec = dnssecQuery.data;
  const transfers = transfersQuery.data;
  const allowTransfer = Array.isArray(transfers?.allow_transfer) ? transfers.allow_transfer : [];
  const allowUpdate = Array.isArray(transfers?.allow_update) ? transfers.allow_update : [];
  const alsoNotify = Array.isArray(transfers?.also_notify) ? transfers.also_notify : [];
  const allowedTsig = Array.isArray(transfers?.allowed_tsig_keys) ? transfers.allowed_tsig_keys : [];
  const canonicalZone = zoneName.endsWith('.') ? zoneName.toLowerCase() : `${zoneName.toLowerCase()}.`;
  const secondaryEntry = (secondaryQuery.data?.secondary_zones ?? []).find(
    (s) => s.zone.toLowerCase() === canonicalZone,
  );
  const keys = Array.isArray(dnssec?.keys) ? dnssec.keys : [];
  const dsRecords = Array.isArray(dnssec?.ds_records) ? dnssec.ds_records : [];

  if ((dnssecQuery.isPending || transfersQuery.isPending) && !dnssec && !transfers) {
    return (
      <Section title={t('zoneOpsPanelTitle')} description={t('zoneOpsPanelDescription')}>
        <p role="status" className="text-sm text-ink-muted">{t('zoneOpsLoading')}</p>
      </Section>
    );
  }

  return (
    <div className="grid gap-6 lg:grid-cols-2" data-zone-ops-panels>
      {dnssec && (
        <Section title={t('zoneDnssecTitle')} description={t('zoneDnssecDescription')}>
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={dnssec.zone_signed ? 'success' : 'neutral'}>
                <ShieldCheck className="mr-1 inline h-3.5 w-3.5" aria-hidden="true" />
                {dnssec.zone_signed
                  ? t('zoneDnssecSignedOnline')
                  : dnssec.online_signing_enabled
                    ? t('zoneDnssecExcluded')
                    : t('zoneDnssecInactive')}
              </Badge>
              {dnssec.algorithm && <Badge tone="accent">{dnssec.algorithm}</Badge>}
              {dnssec.denial && <Badge tone="neutral">{dnssec.denial}</Badge>}
            </div>

            {dnssec.zone_signed && (
              <>
                {!readOnly && <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    icon={<RefreshCw />}
                    disabled={dnssecAction.isPending}
                    onClick={() => dnssecAction.mutate({ action: 'resign' })}
                  >
                    {t('zoneDnssecResign')}
                  </Button>
                  <Button
                    size="sm"
                    icon={<KeyRound />}
                    disabled={dnssecAction.isPending}
                    onClick={() => dnssecAction.mutate({ action: 'prepublish_zsk' })}
                  >
                    {t('zoneDnssecPrepublishZsk')}
                  </Button>
                  <Button
                    size="sm"
                    disabled={dnssecAction.isPending}
                    onClick={() => dnssecAction.mutate({ action: 'activate_zsk' })}
                  >
                    {t('zoneDnssecActivateZsk')}
                  </Button>
                  <Button
                    size="sm"
                    disabled={dnssecAction.isPending}
                    onClick={() => dnssecAction.mutate({ action: 'start_ksk_rollover' })}
                  >
                    {t('zoneDnssecStartKsk')}
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={dnssecAction.isPending}
                    onClick={() => dnssecAction.mutate({ action: 'purge_retired' })}
                  >
                    {t('zoneDnssecPurgeRetired')}
                  </Button>
                </div>}

                {actionNotice && (
                  <p role="status" className="text-xs text-ink-muted">
                    {actionNotice}
                  </p>
                )}

                {keys.length > 0 && (
                  <div className="space-y-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wide text-ink-muted">
                      {t('zoneDnssecPublicKeys', { count: keys.length })}
                    </h3>
                    <ul className="divide-y divide-line-subtle rounded-control border border-line text-xs">
                      {keys.map((k) => (
                        <li key={`${k.role}-${k.key_tag}`} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                          <span className="font-mono">
                            {t('zoneDnssecKeySummary', {
                              role: k.role.toUpperCase(),
                              tag: k.key_tag,
                              alg: k.algorithm_code,
                              flags: k.flags,
                            })}
                          </span>
                          <Badge tone={k.state === 'active' ? 'success' : k.state === 'published' ? 'accent' : 'neutral'}>
                            {k.state}
                          </Badge>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {dsRecords.length > 0 && (
                  <div className="space-y-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wide text-ink-muted">
                      {t('zoneDnssecDsRecords')}
                    </h3>
                    <ul className="space-y-1.5">
                      {dsRecords.map((ds) => (
                        <li
                          key={`${ds.key_tag}-${ds.digest_type}`}
                          className="flex items-start justify-between gap-2 rounded-control border border-line bg-surface-muted px-3 py-2 font-mono text-xs break-all"
                        >
                          <span>{ds.presentation}</span>
                          <CopyButton
                            value={ds.presentation}
                            what={t('zoneDnssecCopyDs', { tag: ds.key_tag, digest: ds.digest_type })}
                          />
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </>
            )}
          </div>
        </Section>
      )}

      {transfers && (
        <Section title={t('zoneTransfersTitle')} description={t('zoneTransfersDescription')}>
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={transfers.transfers_enabled ? 'success' : 'neutral'}>
                {transfers.transfers_enabled ? t('zoneTransfersActive') : t('zoneTransfersInactive')}
              </Badge>
              {!readOnly && transfers.transfers_enabled && (
                <Badge tone={transfers.require_tsig ? 'accent' : 'neutral'}>
                  {transfers.require_tsig ? t('zoneTransfersTsigRequired') : t('zoneTransfersTsigOptional')}
                </Badge>
              )}
              <Badge tone="neutral">
                {t('zoneTransfersIxfrJournal', { count: transfers.ixfr_journal_entries ?? 0 })}
              </Badge>
              <Badge tone={transfers.ddns_enabled ? 'success' : 'neutral'}>
                {transfers.ddns_enabled ? t('zoneTransfersDdnsActive') : t('zoneTransfersDdnsInactive')}
              </Badge>
            </div>

            <dl className="grid gap-3 text-xs sm:grid-cols-2">
              <div>
                <dt className="text-ink-muted">{t('zoneTransfersAllowTransfer')}</dt>
                <dd className="mt-1 font-mono">
                  {allowTransfer.length > 0 ? allowTransfer.join(', ') : t('zoneTransfersNone')}
                </dd>
              </div>
              <div>
                <dt className="text-ink-muted">{t('zoneTransfersAllowUpdate')}</dt>
                <dd className="mt-1 font-mono">
                  {allowUpdate.length > 0 ? allowUpdate.join(', ') : t('zoneTransfersNone')}
                </dd>
              </div>
              <div>
                <dt className="text-ink-muted">{t('zoneTransfersAlsoNotify')}</dt>
                <dd className="mt-1 font-mono">
                  {alsoNotify.length > 0 ? alsoNotify.join(', ') : t('zoneTransfersNone')}
                </dd>
              </div>
              <div>
                <dt className="text-ink-muted">{t('zoneTransfersAllowedTsig')}</dt>
                <dd className="mt-1 font-mono">
                  {allowedTsig.length > 0 ? allowedTsig.join(', ') : t('zoneTransfersNone')}
                </dd>
              </div>
              <div>
                <dt className="text-ink-muted">{t('zoneTransfersSerialSpan')}</dt>
                <dd className="mt-1 font-mono">
                  {transfers.ixfr_oldest_serial !== null && transfers.ixfr_newest_serial !== null
                    ? `${transfers.ixfr_oldest_serial} -> ${transfers.ixfr_newest_serial}`
                    : transfers.current_serial !== null
                      ? t('zoneTransfersSerialCurrent', { serial: transfers.current_serial })
                      : t('zoneTransfersNotAvailable')}
                </dd>
              </div>
            </dl>

            {!readOnly && transfers.transfers_enabled && (
              <div className="space-y-2">
                <Button
                  size="sm"
                  icon={<Send />}
                  disabled={notifyMutation.isPending || alsoNotify.length === 0}
                  onClick={() => notifyMutation.mutate()}
                >
                  {t('zoneTransfersSendNotify')}
                </Button>
                {lastNotify && (
                  <p role="status" className="text-xs text-ink-muted">
                    {t('zoneTransfersNotifySent', {
                      succeeded: lastNotify.targets_succeeded,
                      attempted: lastNotify.targets_attempted,
                    })}
                  </p>
                )}
              </div>
            )}
            {secondaryEntry && (
              <div className="space-y-2 border-t border-line pt-3">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-ink-muted">
                  {t('zoneSecondaryTitle')}
                </h3>
                <p className="font-mono text-xs">
                  {t('zoneSecondaryPrimaries')}: {secondaryEntry.primaries.join(', ')}
                </p>
                {!readOnly && <Button
                  size="sm"
                  icon={<RefreshCw />}
                  disabled={secondaryRefreshMutation.isPending}
                  onClick={() => secondaryRefreshMutation.mutate()}
                >
                  {t('zoneSecondaryRefresh')}
                </Button>}
              </div>
            )}
          </div>
        </Section>
      )}
    </div>
  );
}

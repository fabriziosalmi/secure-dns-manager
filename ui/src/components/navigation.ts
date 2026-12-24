import { Activity, ClipboardList, Database, FileUp, Forward, HeartPulse, Settings, type LucideIcon } from 'lucide-react';
import type { MessageKey } from '../i18n/I18nProvider';

export interface NavItem { to: string; label: MessageKey; icon: LucideIcon; /** Server-wide data: not for a caller limited to zones. */ server?: boolean }
export interface NavGroup { id: string; label: MessageKey; items: NavItem[] }


/**
 * The pages in groups under a small label, as in rustcd's sidebar. The
 * sidebar shows them, and the command palette offers them as its pages.
 */
export const NAV_GROUPS: readonly NavGroup[] = [
  { id: 'dns', label: 'navGroupDns', items: [{ to: '/', label: 'dnsZones', icon: Database }, { to: '/import', label: 'importZone', icon: FileUp, server: true }, { to: '/forward-zones', label: 'forwardZones', icon: Forward, server: true }] },
  { id: 'insights', label: 'navGroupInsights', items: [{ to: '/analytics', label: 'analytics', icon: Activity, server: true }, { to: '/audit', label: 'auditLog', icon: ClipboardList, server: true }, { to: '/status', label: 'serverStatus', icon: HeartPulse }] },
  { id: 'system', label: 'navGroupSystem', items: [{ to: '/settings', label: 'settings', icon: Settings }] },
];

/** The groups with the pages a caller can open. */
export const navGroupsFor = (zonesOnly: boolean): readonly NavGroup[] => zonesOnly
  ? NAV_GROUPS.map(group => ({ ...group, items: group.items.filter(item => !item.server) })).filter(group => group.items.length > 0)
  : NAV_GROUPS;

import { Activity, ClipboardList, Database, FileUp, Forward, HeartPulse, Settings, type LucideIcon } from 'lucide-react';
import type { MessageKey } from '../i18n/I18nProvider';

export interface NavItem { to: string; label: MessageKey; icon: LucideIcon }
export interface NavGroup { id: string; label: MessageKey; items: NavItem[] }

/**
 * The pages in groups under a small label, as in rustcd's sidebar. The
 * sidebar shows them, and the command palette offers them as its pages.
 */
export const NAV_GROUPS: readonly NavGroup[] = [
  { id: 'dns', label: 'navGroupDns', items: [{ to: '/', label: 'dnsZones', icon: Database }, { to: '/import', label: 'importZone', icon: FileUp }, { to: '/forward-zones', label: 'forwardZones', icon: Forward }] },
  { id: 'insights', label: 'navGroupInsights', items: [{ to: '/analytics', label: 'analytics', icon: Activity }, { to: '/audit', label: 'auditLog', icon: ClipboardList }, { to: '/status', label: 'serverStatus', icon: HeartPulse }] },
  { id: 'system', label: 'navGroupSystem', items: [{ to: '/settings', label: 'settings', icon: Settings }] },
];

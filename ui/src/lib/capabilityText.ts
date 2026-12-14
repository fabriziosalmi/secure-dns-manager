import { isMessageKey, type MessageKey } from '../i18n/I18nProvider';

type Translate = (key: MessageKey, values?: Record<string, string | number>) => string;

/**
 * The capability enums of GET /capabilities in the UI language (UX-12): the
 * server mode, a direction's state and its implementation status. A value
 * this UI does not know is shown as the server sent it.
 */
function enumText(t: Translate, prefix: string, value: string): string {
  const key = `${prefix}_${value}`;
  return isMessageKey(key) ? t(key) : value;
}

export const serverModeText = (t: Translate, mode: string) => enumText(t, 'serverMode', mode);
export const resolutionModeText = (t: Translate, mode: string) => enumText(t, 'resolutionMode', mode);
export const capabilityStateText = (t: Translate, state: string) => enumText(t, 'capabilityState', state);
export const capabilityImplementationText = (t: Translate, implementation: string) => enumText(t, 'capabilityImplementation', implementation);

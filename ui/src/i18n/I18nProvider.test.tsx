import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it } from 'vitest';
import { I18nProvider, useI18n } from './I18nProvider';

function I18nProbe() {
  const { locale, setLocale, t } = useI18n();
  return createElement('div', null,
    createElement('span', { 'data-testid': 'language' }, locale),
    createElement('span', { 'data-testid': 'settings' }, t('settings')),
    createElement('button', { onClick: () => setLocale('it') }, 'Italiano'),
  );
}

describe('internationalization provider', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;

  afterEach(async () => {
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    localStorage.clear();
  });

  it('loads the saved locale, translates labels, and updates the document language', async () => {
    localStorage.setItem('rdns_locale', 'en');
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(I18nProvider, null, createElement(I18nProbe))));
    expect(container.textContent).toContain('Settings');
    expect(document.documentElement.lang).toBe('en');
    await act(async () => container?.querySelector('button')?.click());
    expect(container.textContent).toContain('Impostazioni');
    expect(document.documentElement.lang).toBe('it');
  });
});

/**
 * Whether the browser runs on an Apple platform, where the command palette
 * opens with Cmd+K; elsewhere it is Ctrl+K. The same test as rustcd's app.js.
 * Read at call time, so a change of platform (a test) is seen.
 */
export function isApplePlatform(): boolean {
  if (typeof navigator === 'undefined') return false;
  return /Mac|iPhone|iPad|iPod/.test(navigator.platform || navigator.userAgent || '');
}

/** The palette shortcut: Cmd+K on Apple platforms, Ctrl+K elsewhere, with no other modifier. */
export function isPaletteShortcut(event: Pick<KeyboardEvent, 'key' | 'metaKey' | 'ctrlKey' | 'altKey' | 'shiftKey'>): boolean {
  if (event.key.toLowerCase() !== 'k' || event.altKey || event.shiftKey) return false;
  return isApplePlatform() ? event.metaKey && !event.ctrlKey : event.ctrlKey && !event.metaKey;
}

/** The value of aria-keyshortcuts for the palette shortcut on this platform. */
export function paletteKeyShortcuts(): string {
  return isApplePlatform() ? 'Meta+K' : 'Control+K';
}

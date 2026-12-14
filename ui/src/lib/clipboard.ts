/**
 * Copies `value` exactly, as rustcd's ux.js does: the Clipboard API when the
 * browser offers it (a secure context), else a hidden read-only textarea and
 * `document.execCommand('copy')`. Resolves true only when one of them reports
 * success; focus is put back where it was after the fallback.
 */
export async function copyText(value: string): Promise<boolean> {
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(value);
      return true;
    }
  } catch {
    // Refused or unavailable: fall through to the textarea fallback.
  }
  const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const area = document.createElement('textarea');
  try {
    area.value = value;
    area.setAttribute('readonly', '');
    area.setAttribute('aria-hidden', 'true');
    area.tabIndex = -1;
    area.style.position = 'fixed';
    area.style.top = '0';
    area.style.left = '0';
    area.style.opacity = '0';
    area.style.pointerEvents = 'none';
    document.body.append(area);
    area.select();
    return typeof document.execCommand === 'function' ? Boolean(document.execCommand('copy')) : false;
  } catch {
    return false;
  } finally {
    area.remove();
    if (previous?.isConnected && document.activeElement !== previous) previous.focus();
  }
}

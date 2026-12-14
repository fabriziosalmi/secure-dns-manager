/**
 * One polite live region for short status messages that have no place of
 * their own on the page, such as "Copied zone name example.com." (rustcd's
 * ux.js `announce`). It sits at the end of <body>, outside the React tree,
 * and is created when the shell mounts, so it is already on the page, empty,
 * before the first message changes it (WCAG 4.1.3).
 */
export const ANNOUNCER_ATTRIBUTE = 'data-announcer';

/** A no-break space (U+00A0). */
const NO_BREAK_SPACE = String.fromCharCode(0xa0);

let flip = false;

/** The live region, created on first use. */
export function ensureAnnouncer(): HTMLElement {
  let node = document.querySelector<HTMLElement>(`[${ANNOUNCER_ATTRIBUTE}]`);
  if (!node) {
    node = document.createElement('div');
    node.setAttribute(ANNOUNCER_ATTRIBUTE, '');
    node.setAttribute('role', 'status');
    node.setAttribute('aria-live', 'polite');
    node.setAttribute('aria-atomic', 'true');
    node.className = 'sr-only';
    document.body.append(node);
  }
  return node;
}

/** Announces `message` politely. The same message twice in a row is read twice. */
export function announce(message: string): void {
  const text = message.trim();
  if (!text) return;
  // A trailing no-break space makes an identical message a change, so it is read again.
  ensureAnnouncer().textContent = text + (flip ? NO_BREAK_SPACE : '');
  flip = !flip;
}

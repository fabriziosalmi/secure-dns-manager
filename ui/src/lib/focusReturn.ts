/**
 * The one focus rule of the interface (UI-006, WCAG 2.4.3): when a dialog
 * closes, or a control starts work that may re-render or remove it, keyboard
 * focus goes back to the control that started it while that control exists;
 * otherwise to a stable target:
 *
 * 1. the control itself, as soon as it is enabled again (a busy control stays
 *    the target while it is disabled);
 * 2. an explicit fallback the caller names (for example the search box after
 *    "Clear filters", which removes its own button);
 * 3. when the control sat in a table row or list item: that item if it still
 *    holds a target, else the item after it, else the one before it (a row
 *    is reached through its row header, tabIndex=-1);
 * 4. the page heading (the h1 marked `data-modal-focus-fallback`, tabIndex=-1).
 *
 * Writes re-read the page after the dialog has closed, so whether the control
 * still exists is only known later: a short-lived keeper applies the rule each
 * time the page changes while focus is lost (on <body>), until the operator
 * acts (a key or pointer press, or focus moving elsewhere) or it expires.
 */

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([type="hidden"]):not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
const CONTROL = 'a[href], button, input, select, textarea, [tabindex]';
export const HEADING_SELECTOR = '[data-modal-focus-fallback]';
/** How long the keeper waits for a write's re-read to settle. */
const KEEPER_LIFETIME_MS = 15_000;

let lastControl: HTMLElement | null = null;

// The control the operator last used: a button that turns busy (disabled)
// right after its click has already lost focus when its dialog opens.
if (typeof document !== 'undefined') {
  document.addEventListener('focusin', event => {
    if (event.target instanceof HTMLElement && event.target !== document.body) lastControl = event.target;
  }, true);
  document.addEventListener('click', event => {
    const control = event.target instanceof Element ? event.target.closest<HTMLElement>(CONTROL) : null;
    if (control) lastControl = control;
  }, true);
}

/** The control that is starting something now: the focused element, or the control just clicked. */
function currentOpener(): HTMLElement | null {
  const active = document.activeElement;
  if (active instanceof HTMLElement && active !== document.body) return active;
  return lastControl?.isConnected ? lastControl : null;
}

const isDisabled = (element: HTMLElement) => element.matches(':disabled') || element.closest('[inert]') !== null;
const focusLost = () => {
  const active = document.activeElement;
  return !active || active === document.body || !active.isConnected || (active instanceof HTMLElement && isDisabled(active));
};

/** The element inside an item (row or list entry) that takes focus for it. */
function itemTarget(item: Element): HTMLElement | null {
  if (!item.isConnected) return null;
  const header = item.querySelector<HTMLElement>('th[tabindex="-1"]');
  if (header) return header;
  return [...item.querySelectorAll<HTMLElement>(FOCUSABLE)].find(element => !isDisabled(element)) ?? null;
}

/**
 * Where focus returns to, captured when the work starts: the opener, and its
 * row or list item followed by the items after it and then those before it,
 * nearest first. Captured early because a write may remove the row (and its
 * neighbours' relation to it) before the dialog has finished closing.
 */
export interface FocusPlan {
  opener: HTMLElement | null;
  items: Element[];
}

function planFor(opener: HTMLElement | null): FocusPlan {
  const item = opener?.closest('tr, li') ?? null;
  const items: Element[] = [];
  if (item) {
    items.push(item);
    for (let next = item.nextElementSibling; next; next = next.nextElementSibling) items.push(next);
    for (let previous = item.previousElementSibling; previous; previous = previous.previousElementSibling) items.push(previous);
  }
  return { opener, items };
}

/** Captures the focus plan for the control starting something now (a dialog opening). */
export function captureFocusPlan(): FocusPlan {
  return planFor(currentOpener());
}

/** Where focus belongs now; null means "wait" (the opener is busy, or nothing is rendered yet). */
function resolve(plan: FocusPlan, fallbackTarget?: () => HTMLElement | null): HTMLElement | null {
  const { opener } = plan;
  if (opener?.isConnected) return isDisabled(opener) ? null : opener;
  const fallback = fallbackTarget?.();
  if (fallback?.isConnected && !isDisabled(fallback)) return fallback;
  for (const item of plan.items) {
    const target = itemTarget(item);
    if (target) return target;
  }
  return document.querySelector<HTMLElement>(HEADING_SELECTOR);
}

let stopKeeper: (() => void) | null = null;

/** Stops a pending focus return, as when a new dialog takes focus. */
export function cancelFocusReturn(): void {
  stopKeeper?.();
}

/**
 * Applies the focus rule now and keeps applying it while the page settles.
 * Takes the control that started the work, or a plan captured when a dialog
 * opened; null sends focus to the page heading once it is rendered (after
 * sign-in).
 */
export function returnFocus(start: HTMLElement | FocusPlan | null, options: { fallback?: () => HTMLElement | null } = {}): void {
  cancelFocusReturn();
  const captured = start instanceof HTMLElement || start === null ? planFor(start) : start;
  // An opener still on the page has current neighbours; a removed one keeps those it had.
  const plan = captured.opener?.isConnected ? planFor(captured.opener) : captured;
  let placed: HTMLElement | null = null;
  const apply = () => {
    if (!focusLost()) return;
    const target = resolve(plan, options.fallback);
    if (!target || target === document.activeElement) return;
    placed = target;
    target.focus();
  };
  const observer = new MutationObserver(apply);
  const stop = () => {
    observer.disconnect();
    window.clearTimeout(timer);
    document.removeEventListener('keydown', stop, true);
    document.removeEventListener('pointerdown', stop, true);
    document.removeEventListener('focusin', onFocusIn, true);
    if (stopKeeper === stop) stopKeeper = null;
  };
  // Focus moved somewhere the keeper did not put it: the operator or the page decided.
  const onFocusIn = (event: FocusEvent) => { if (event.target !== placed) stop(); };
  const timer = window.setTimeout(stop, KEEPER_LIFETIME_MS);
  stopKeeper = stop;
  observer.observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ['disabled', 'inert', 'hidden'] });
  document.addEventListener('keydown', stop, true);
  document.addEventListener('pointerdown', stop, true);
  document.addEventListener('focusin', onFocusIn, true);
  apply();
}

/**
 * Inside an open dialog after a failed submit: focus the first invalid field,
 * or else the dialog's alert, so the operator lands on what needs attention.
 */
export function focusFirstProblem(container: HTMLElement | null): void {
  if (!container) return;
  const invalid = [...container.querySelectorAll<HTMLElement>('[aria-invalid="true"]')].find(element => !isDisabled(element));
  if (invalid) { invalid.focus(); return; }
  const alert = container.querySelector<HTMLElement>('[role="alert"]');
  if (!alert) return;
  if (!alert.hasAttribute('tabindex')) alert.tabIndex = -1;
  alert.focus();
}

import { useEffect, useRef } from 'react';
import { cancelFocusReturn, captureFocusPlan, focusFirstProblem, returnFocus, type FocusPlan } from '../lib/focusReturn';

/** Marks the body-level container of the toast region, which a modal never inerts. */
export const TOAST_REGION_ATTRIBUTE = 'data-toast-region';

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([type="hidden"]):not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * Wires modal accessibility onto a dialog container: focuses the element marked
 * `data-autofocus` (else the first focusable element) on open, traps
 * Tab/Shift+Tab within it, closes on Escape, and on close returns focus by the
 * interface's focus rule (lib/focusReturn: the control that opened it while it
 * exists, else a stable target) (WCAG 2.4.3 / 2.1.2).
 *
 * `problem` is the dialog's current failure (a field error or an alert): each
 * time it changes to a new value, focus moves to the first invalid field, or
 * else to the dialog's alert.
 *
 * Attach the returned ref to the dialog's content element. Pass `onClose` to
 * enable Escape-to-close; omit it for a non-dismissible gate (e.g. first-run
 * wizard): focus is still trapped, Escape just does nothing.
 */
export function useModal<T extends HTMLElement>(isOpen: boolean, onClose?: () => void, problem?: unknown) {
  const ref = useRef<T>(null);
  const restoreRef = useRef<FocusPlan | null>(null);
  const onCloseRef = useRef(onClose);

  useEffect(() => {
    onCloseRef.current = onClose;
  }, [onClose]);

  useEffect(() => {
    if (!isOpen) return;
    const container = ref.current;
    const layer = container?.closest<HTMLElement>('[data-modal-layer]');
    cancelFocusReturn();
    // A dialog mounted again in place (React StrictMode runs effects twice)
    // finds focus already inside itself: it keeps the opener captured first.
    const plan = captureFocusPlan();
    if (!(restoreRef.current && plan.opener && layer?.contains(plan.opener))) restoreRef.current = plan;

    // Keep the dialog as the only operable and announced body-level surface.
    // Dialogs are portalled so this does not inert their own React root.
    // The toast region is exempt: a notice raised while a dialog is open must
    // still be announced and reachable.
    const inerted = Array.from(document.body.children)
      .filter((element): element is HTMLElement =>
        element instanceof HTMLElement && element !== layer && !element.hasAttribute(TOAST_REGION_ATTRIBUTE))
      .map(element => ({ element, wasInert: element.hasAttribute('inert') }));
    for (const { element } of inerted) element.setAttribute('inert', '');
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const focusable = () =>
      container
        ? Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE)).filter(
            el => !el.hidden && el.getAttribute('aria-hidden') !== 'true' && getComputedStyle(el).visibility !== 'hidden',
          )
        : [];

    (container?.querySelector<HTMLElement>('[data-autofocus]') ?? focusable()[0])?.focus();

    // Listen on document so Escape closes the open modal regardless of where
    // focus sits (and the Tab trap can pull focus back if it ever escapes the
    // container), rather than relying on the event bubbling up from inside.
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (onCloseRef.current) {
          e.preventDefault();
          onCloseRef.current();
        }
        return;
      }
      if (e.key !== 'Tab' || !container) return;
      const items = focusable();
      if (items.length === 0) {
        e.preventDefault();
        container.focus();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      if (!container.contains(document.activeElement)) {
        e.preventDefault();
        first.focus();
      } else if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      for (const { element, wasInert } of inerted) {
        if (!wasInert) element.removeAttribute('inert');
      }
      document.body.style.overflow = previousOverflow;
      returnFocus(restoreRef.current);
    };
  }, [isOpen]);

  useEffect(() => {
    if (isOpen && problem) focusFirstProblem(ref.current);
  }, [isOpen, problem]);

  return ref;
}

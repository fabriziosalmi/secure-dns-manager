import { useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import { Toaster, useToaster } from 'react-hot-toast';

/**
 * Renders toasts in their own body-level container, outside the React root, so
 * the inert background of an open dialog never hides them: useModal exempts
 * the `data-toast-region` container (TOAST_REGION_ATTRIBUTE).
 */
export function AppToaster() {
  // Toaster pauses the timers while the pointer is over a toast, but ignores a
  // pointer that leaves before the pause has rendered: the toasts would then
  // stay on screen and cover the page. End such a pause once it has rendered.
  const pointerInside = useRef(false);
  const { handlers: { endPause } } = useToaster();
  useEffect(() => {
    // endPause changes when the pause starts or ends, and does nothing without one.
    if (!pointerInside.current) endPause();
  }, [endPause]);

  // rustcd's toast: surface, border, control radius, 10 14 padding, 13 px, the overlay shadow.
  const style = { background: 'var(--ds-surface)', color: 'var(--ds-text)', border: '1px solid var(--ds-border)', borderRadius: '8px', padding: '10px 14px', fontSize: '0.8125rem', boxShadow: 'var(--ds-shadow-lg)' };
  return createPortal(
    <div data-toast-region="" onMouseEnter={() => { pointerInside.current = true; }} onMouseLeave={() => { pointerInside.current = false; }}>
      <Toaster position="bottom-right" toastOptions={{ style }} />
    </div>,
    document.body,
  );
}

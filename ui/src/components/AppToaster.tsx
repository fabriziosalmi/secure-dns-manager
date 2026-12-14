import { createPortal } from 'react-dom';
import { Toaster } from 'react-hot-toast';

/**
 * Renders toasts in their own body-level container, outside the React root, so
 * the inert background of an open dialog never hides them: useModal exempts
 * the `data-toast-region` container (TOAST_REGION_ATTRIBUTE).
 */
export function AppToaster() {
  // rustcd's toast: surface, border, control radius, 10 14 padding, 13 px, the overlay shadow.
  const style = { background: 'var(--ds-surface)', color: 'var(--ds-text)', border: '1px solid var(--ds-border)', borderRadius: '8px', padding: '10px 14px', fontSize: '0.8125rem', boxShadow: 'var(--ds-shadow-lg)' };
  return createPortal(<div data-toast-region=""><Toaster position="bottom-right" toastOptions={{ style }} /></div>, document.body);
}

import { act, StrictMode } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { createPortal } from 'react-dom';
import { afterEach, describe, expect, it } from 'vitest';
import { useModal } from './useModal';

function Dialog() {
  const ref = useModal<HTMLDivElement>(true);
  return createPortal(
    <div data-modal-layer>
      <div ref={ref} role="dialog" aria-modal="true" tabIndex={-1}>
        <button type="button">Continue</button>
      </div>
    </div>,
    document.body,
  );
}

function Harness({ open, showTrigger = true }: { open: boolean; showTrigger?: boolean }) {
  return <><h1 id="fallback" data-modal-focus-fallback tabIndex={-1}>Page title</h1>{showTrigger && <button type="button" id="trigger">Open dialog</button>}{open && <Dialog />}</>;
}

describe('useModal', () => {
  let root: Root | undefined;
  let mount: HTMLDivElement | undefined;
  const originalOverflow = document.body.style.overflow;

  afterEach(async () => {
    if (root) await act(async () => root?.unmount());
    mount?.remove();
    root = undefined;
    mount = undefined;
    document.body.style.overflow = originalOverflow;
  });

  it('inerts background content, traps focus, and restores state when closed', async () => {
    mount = document.createElement('div');
    document.body.append(mount);
    root = createRoot(mount);
    await act(async () => root?.render(<Harness open={false} />));
    const trigger = mount.querySelector<HTMLButtonElement>('#trigger')!;
    trigger.focus();

    await act(async () => root?.render(<Harness open />));
    const continueButton = document.body.querySelector<HTMLButtonElement>('[role="dialog"] button')!;
    expect(document.activeElement).toBe(continueButton);
    expect(mount.hasAttribute('inert')).toBe(true);
    expect(document.body.style.overflow).toBe('hidden');

    continueButton.focus();
    continueButton.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }));
    expect(document.activeElement).toBe(continueButton);

    await act(async () => root?.render(<Harness open={false} showTrigger={false} />));
    expect(mount.hasAttribute('inert')).toBe(false);
    expect(document.body.style.overflow).toBe(originalOverflow);
    expect(document.activeElement).toBe(mount.querySelector('#fallback'));
  });

  it('returns focus to the opener when the dialog effects run twice on mount (React StrictMode, the dev server)', async () => {
    mount = document.createElement('div');
    document.body.append(mount);
    root = createRoot(mount);
    await act(async () => root?.render(<StrictMode><Harness open={false} /></StrictMode>));
    const trigger = mount.querySelector<HTMLButtonElement>('#trigger')!;
    trigger.focus();

    await act(async () => root?.render(<StrictMode><Harness open /></StrictMode>));
    expect(document.activeElement).toBe(document.body.querySelector('[role="dialog"] button'));
    await act(async () => root?.render(<StrictMode><Harness open={false} /></StrictMode>));
    expect(document.activeElement).toBe(trigger);
  });
});

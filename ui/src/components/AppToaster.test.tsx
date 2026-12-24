import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import toast from 'react-hot-toast';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { AppToaster } from './AppToaster';

let root: Root;
let host: HTMLElement;

beforeEach(() => {
  vi.useFakeTimers();
  host = document.body.appendChild(document.createElement('div'));
  root = createRoot(host);
  act(() => root.render(<AppToaster />));
  act(() => { toast.success('Record saved'); });
});
afterEach(() => {
  act(() => { toast.remove(); });
  act(() => root.unmount());
  host.remove();
  vi.useRealTimers();
});

const message = () => document.querySelector('[data-toast-region] [role="status"]');
// React derives mouseenter and mouseleave from these two events.
const pointer = (type: 'mouseover' | 'mouseout') => message()!.dispatchEvent(new MouseEvent(type, { bubbles: true, relatedTarget: document.body }));
// In steps, because a timer set by an effect starts only when act() returns.
const wait = async (ms: number) => {
  for (let elapsed = 0; elapsed < ms; elapsed += 500) await act(async () => { await vi.advanceTimersByTimeAsync(500); });
};

it('a toast expires when the pointer leaves before the pause has rendered', async () => {
  expect(message()).not.toBeNull();
  act(() => { pointer('mouseover'); pointer('mouseout'); });
  await wait(5000);
  expect(message()).toBeNull();
});

it('a toast stays while the pointer is over it, and expires after it leaves', async () => {
  act(() => { pointer('mouseover'); });
  await wait(10000);
  expect(message()).not.toBeNull();
  act(() => { pointer('mouseout'); });
  await wait(5000);
  expect(message()).toBeNull();
});

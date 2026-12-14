import { useSyncExternalStore } from 'react';

/**
 * Whether the server has rejected the session's token (401), and how many open
 * dialogs hold a draft the operator has not sent yet.
 *
 * A rejected token never discards a draft: while a dialog is open it stays
 * open, says the session expired and offers to sign in again in place; the
 * operator then submits the draft again (writes are never resent on their own,
 * MGMT-024). With no dialog open, the app shows the sign-in screen with the
 * same "session expired" message.
 */
export interface SessionState { expired: boolean; openDrafts: number }

let state: SessionState = { expired: false, openDrafts: 0 };
const listeners = new Set<() => void>();

function update(next: Partial<SessionState>) {
  state = { ...state, ...next };
  for (const listener of listeners) listener();
}

export function markSessionExpired(): void {
  if (!state.expired) update({ expired: true });
}

export function clearSessionExpired(): void {
  if (state.expired) update({ expired: false });
}

/** Registers an open dialog holding a draft; returns its release. */
export function holdDraft(): () => void {
  update({ openDrafts: state.openDrafts + 1 });
  let released = false;
  return () => {
    if (released) return;
    released = true;
    update({ openDrafts: state.openDrafts - 1 });
  };
}

export function getSessionState(): SessionState {
  return state;
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

const expiredSnapshot = () => state.expired;
const signInSnapshot = () => state.expired && state.openDrafts === 0;

/** True while the server rejects the session's token. */
export function useSessionExpired(): boolean {
  return useSyncExternalStore(subscribe, expiredSnapshot, expiredSnapshot);
}

/** True when the token was rejected and no open dialog holds a draft: the sign-in screen is due. */
export function useSignInRequired(): boolean {
  return useSyncExternalStore(subscribe, signInSnapshot, signInSnapshot);
}

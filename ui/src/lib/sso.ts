import { api, type CompleteSignIn } from './api';
import { UiError } from './errors';
import { setToken } from './session';

/**
 * Sign-in through the identity provider (SEC-015): the authorization code flow
 * with PKCE. The browser makes `state`, `nonce` and the PKCE verifier and
 * keeps them; the server holds the client secret and redeems the code.
 *
 * From the sign-in page this tab goes to the provider and comes back to
 * /login/callback. From an open dialog a second window does, so that the
 * draft stays: its `state` starts with `popup.`, and it hands the code to the
 * window that opened it, which alone holds the verifier.
 */
export const SSO_CALLBACK_PATH = '/login/callback';
const PENDING_KEY = 'rdns_sso_pending';
const POPUP_PREFIX = 'popup.';
const channelName = (state: string) => `rdns-sso-${state}`;

interface Pending { state: string; nonce: string; verifier: string; returnTo: string }
interface CallbackParams { state: string; code: string; error: string }

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}
const random = () => base64url(crypto.getRandomValues(new Uint8Array(32)));

function newPending(prefix = ''): Pending {
  // Browsers offer SHA-256 (PKCE) only on HTTPS and on localhost.
  if (!globalThis.crypto?.subtle) throw new UiError('ssoNeedsHttps', 'sign-in needs HTTPS');
  return { state: prefix + random(), nonce: random(), verifier: random(), returnTo: window.location.pathname + window.location.search };
}

async function authorizationUrl({ state, nonce, verifier }: Pending): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  const { authorization_url: url } = await api<{ authorization_url: string }>('/auth/oidc/start', {
    method: 'POST',
    body: JSON.stringify({ state, nonce, code_challenge: base64url(new Uint8Array(digest)) }),
  });
  return url;
}

async function complete(pending: Pending, { code, error }: CallbackParams): Promise<void> {
  if (error === 'access_denied') throw new UiError('ssoDenied', 'the identity provider denied the sign-in');
  if (error || !code) throw new UiError('ssoFailed', 'the identity provider returned no code');
  const { token } = await api<CompleteSignIn>('/auth/oidc/complete', {
    method: 'POST',
    body: JSON.stringify({ code, code_verifier: pending.verifier, nonce: pending.nonce }),
  });
  setToken(token);
}

/** Leaves for the identity provider. Resolves only just before the page goes away. */
export async function startSignIn(navigate: (url: string) => void = url => window.location.assign(url)): Promise<void> {
  const pending = newPending();
  const url = await authorizationUrl(pending);
  try { sessionStorage.setItem(PENDING_KEY, JSON.stringify(pending)); } catch { throw new UiError('ssoStorage', 'session storage is disabled'); }
  navigate(url);
}

function takePending(): Pending | null {
  try {
    const stored = sessionStorage.getItem(PENDING_KEY);
    sessionStorage.removeItem(PENDING_KEY);
    return stored ? JSON.parse(stored) as Pending : null;
  } catch { return null; }
}

let returning: Promise<void> | null = null;

/**
 * On /login/callback, finishes the sign-in and puts the address of the page
 * the operator came from back; the code leaves the address and the history at
 * once. Null on every other page. React may ask twice: one code, one answer.
 */
export function finishSignIn(): Promise<void> | null {
  if (window.location.pathname !== SSO_CALLBACK_PATH) return returning;
  const query = new URLSearchParams(window.location.search);
  const params: CallbackParams = { state: query.get('state') ?? '', code: query.get('code') ?? '', error: query.get('error') ?? '' };
  const pending = takePending();
  const known = pending !== null && pending.state === params.state;
  window.history.replaceState(null, '', known ? pending.returnTo : '/');
  const result = known ? complete(pending, params) : Promise.reject(new UiError('ssoStateUnknown', 'this tab did not start the sign-in'));
  returning = result;
  const forget = () => { if (returning === result) returning = null; };
  result.then(forget, forget);
  return result;
}

/** In the second window: hands the answer to the window that asked, and closes. False on every other page. */
export function handOverPopupSignIn(): boolean {
  if (window.location.pathname !== SSO_CALLBACK_PATH) return false;
  const query = new URLSearchParams(window.location.search);
  const state = query.get('state') ?? '';
  if (!state.startsWith(POPUP_PREFIX)) return false;
  const channel = new BroadcastChannel(channelName(state));
  const params: CallbackParams = { state, code: query.get('code') ?? '', error: query.get('error') ?? '' };
  channel.postMessage(params);
  // Not at once: the message must leave before the window does.
  window.setTimeout(() => { channel.close(); window.close(); }, 100);
  return true;
}

/** Signs in through a second window. Call it from a click, or the browser blocks the window. */
export async function signInWithPopup(signal: AbortSignal): Promise<void> {
  const pending = newPending(POPUP_PREFIX);
  const popup = window.open('', '_blank', 'popup,width=520,height=680');
  if (!popup) throw new UiError('ssoPopupBlocked', 'the browser blocked the window');
  const channel = new BroadcastChannel(channelName(pending.state));
  try {
    const answer = new Promise<CallbackParams>((resolve, reject) => {
      channel.onmessage = event => resolve(event.data as CallbackParams);
      // `popup.closed` is no sign of the end: a provider that isolates its
      // window makes it true at once. The operator can start again instead.
      signal.addEventListener('abort', () => reject(new DOMException('sign-in abandoned', 'AbortError')), { once: true });
    });
    answer.catch(() => { /* reported by the await below, if it gets there */ });
    popup.location.href = await authorizationUrl(pending);
    await complete(pending, await answer);
  } catch (error) {
    popup.close();
    throw error;
  } finally { channel.close(); }
}

const TOKEN_KEY = 'rdns_api_token';
const DEMO_KEY = 'rdns_demo_mode';

export function getToken(): string {
  try { return sessionStorage.getItem(TOKEN_KEY) ?? ''; } catch { return ''; }
}

export function setToken(value: string): void {
  try { if (value) sessionStorage.setItem(TOKEN_KEY, value); else sessionStorage.removeItem(TOKEN_KEY); } catch { /* storage may be disabled */ }
}

/** The token of a person signed in through the identity provider, not a configured one. */
export const isSignInToken = (token: string) => token.startsWith('rdns_session_');

/** An audit name as people read it: `oidc:ada` is Ada's session. */
export const personName = (principal: string) => principal.replace(/^oidc:/, '');

export function isDemoMode(): boolean {
  try { return sessionStorage.getItem(DEMO_KEY) === 'true'; } catch { return false; }
}

export function setDemoMode(enabled: boolean): void {
  try { if (enabled) sessionStorage.setItem(DEMO_KEY, 'true'); else sessionStorage.removeItem(DEMO_KEY); } catch { /* storage may be disabled */ }
}

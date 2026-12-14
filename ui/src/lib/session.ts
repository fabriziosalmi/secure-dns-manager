const TOKEN_KEY = 'rdns_api_token';
const DEMO_KEY = 'rdns_demo_mode';

export function getToken(): string {
  try { return sessionStorage.getItem(TOKEN_KEY) ?? ''; } catch { return ''; }
}

export function setToken(value: string): void {
  try { if (value) sessionStorage.setItem(TOKEN_KEY, value); else sessionStorage.removeItem(TOKEN_KEY); } catch { /* storage may be disabled */ }
}

export function isDemoMode(): boolean {
  try { return sessionStorage.getItem(DEMO_KEY) === 'true'; } catch { return false; }
}

export function setDemoMode(enabled: boolean): void {
  try { if (enabled) sessionStorage.setItem(DEMO_KEY, 'true'); else sessionStorage.removeItem(DEMO_KEY); } catch { /* storage may be disabled */ }
}

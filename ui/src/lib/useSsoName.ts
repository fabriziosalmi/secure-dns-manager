import { useEffect, useState } from 'react';
import { getAuthMethods } from './api';

/** The name of the identity provider, or null while it is not known or when there is none. */
export function useSsoName(enabled = true): string | null {
  const [name, setName] = useState<string | null>(null);
  useEffect(() => {
    if (!enabled) return undefined;
    let current = true;
    getAuthMethods().then(
      methods => { if (current) setName(methods.oidc?.display_name ?? null); },
      () => { /* the token field still works, and says when the API does not answer */ },
    );
    return () => { current = false; };
  }, [enabled]);
  return name;
}

'use client';

import { useEffect } from 'react';

const SCRIPT_SCHEMES = new Set(['javascript:', 'data:', 'vbscript:']);

/**
 * Blocks clicks on links whose URL would run code in our page.
 *
 * Many links show URLs collected from scanned sites, which a hostile target
 * controls. React does not stop `href="javascript:..."`, and such a script could
 * read the session token, so every link click is checked in one place.
 * Downloads are left alone: `<a download href="data:...">` saves a file.
 */
export function SafeLinkGuard() {
  useEffect(() => {
    const guard = (event: MouseEvent) => {
      const link = event.target instanceof Element ? event.target.closest('a[href]') : null;
      if (!(link instanceof HTMLAnchorElement)) return;
      const scheme = link.protocol.toLowerCase();
      if (!SCRIPT_SCHEMES.has(scheme)) return;
      if (scheme === 'data:' && link.hasAttribute('download')) return;
      event.preventDefault();
      event.stopImmediatePropagation();
    };
    window.addEventListener('click', guard, true);
    window.addEventListener('auxclick', guard, true);
    return () => {
      window.removeEventListener('click', guard, true);
      window.removeEventListener('auxclick', guard, true);
    };
  }, []);
  return null;
}

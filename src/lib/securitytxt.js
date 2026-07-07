'use strict';

/**
 * Fetches security.txt (RFC 9116) — the well-known path is checked first,
 * per spec, with the legacy root-level location as a fallback.
 */
async function getSecurityTxt(domain) {
  const paths = ['/.well-known/security.txt', '/security.txt'];

  for (const proto of ['https', 'http']) {
    for (const path of paths) {
      try {
        const res = await fetch(`${proto}://${domain}${path}`, {
          redirect: 'follow',
          signal: AbortSignal.timeout(6000),
          headers: { 'User-Agent': 'Bogie/1.0 (+https://github.com/)' },
        });
        if (!res.ok) continue;

        const text = await res.text();
        if (!text.trim() || /<html/i.test(text)) continue; // skip soft-404 HTML pages

        const fields = {};
        for (const rawLine of text.split(/\r?\n/)) {
          const line = rawLine.split('#')[0].trim();
          if (!line) continue;
          const idx = line.indexOf(':');
          if (idx === -1) continue;
          const key = line.slice(0, idx).trim();
          const value = line.slice(idx + 1).trim();
          if (!key || !value) continue;
          if (!fields[key]) fields[key] = [];
          fields[key].push(value);
        }

        return { found: true, url: `${proto}://${domain}${path}`, raw: text, fields };
      } catch {
        // try next
      }
    }
  }

  return { found: false };
}

module.exports = { getSecurityTxt };

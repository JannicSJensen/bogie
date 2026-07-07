'use strict';

/**
 * Fetches and parses robots.txt (Robots Exclusion Protocol). Parses into
 * per-user-agent rule groups plus any Sitemap: directives, which we also
 * hand off to the sitemap lookup.
 */
async function getRobotsTxt(domain) {
  for (const proto of ['https', 'http']) {
    try {
      const res = await fetch(`${proto}://${domain}/robots.txt`, {
        redirect: 'follow',
        signal: AbortSignal.timeout(6000),
        headers: { 'User-Agent': 'Bogie/1.0 (+https://github.com/)' },
      });
      if (!res.ok) continue;

      const text = await res.text();
      if (!text.trim()) continue;

      const lines = text.split(/\r?\n/);
      const groups = [];
      const sitemaps = [];
      let current = null;

      for (const rawLine of lines) {
        const line = rawLine.split('#')[0].trim();
        if (!line) continue;
        const [rawKey, ...rest] = line.split(':');
        const key = rawKey.trim().toLowerCase();
        const value = rest.join(':').trim();

        if (key === 'user-agent') {
          if (!current || current.rules.length) {
            current = { userAgents: [value], rules: [] };
            groups.push(current);
          } else {
            current.userAgents.push(value);
          }
        } else if (key === 'sitemap') {
          sitemaps.push(value);
        } else if (['allow', 'disallow', 'crawl-delay'].includes(key) && current) {
          current.rules.push({ type: key, value });
        }
      }

      return { found: true, url: `${proto}://${domain}/robots.txt`, raw: text, groups, sitemaps };
    } catch {
      // try next protocol
    }
  }

  return { found: false };
}

module.exports = { getRobotsTxt };

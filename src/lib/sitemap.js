'use strict';

/**
 * Locates and parses a sitemap: prefers Sitemap: directives discovered in
 * robots.txt, falling back to the conventional /sitemap.xml path. Handles
 * one level of sitemap-index nesting (a sitemap of sitemaps).
 */
async function fetchXmlLocs(url, depth = 0) {
  if (depth > 1) return { urls: [], childSitemaps: [] };

  const res = await fetch(url, {
    redirect: 'follow',
    signal: AbortSignal.timeout(8000),
    headers: { 'User-Agent': 'Bogie/1.0 (+https://github.com/)' },
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);

  const text = await res.text();
  const locs = [...text.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)].map((m) => m[1]);
  const isIndex = /<sitemapindex/i.test(text);

  return { locs, isIndex };
}

async function getSitemap(domain, candidateUrls) {
  const urls = candidateUrls && candidateUrls.length ? candidateUrls : [`https://${domain}/sitemap.xml`, `http://${domain}/sitemap.xml`];

  for (const url of urls) {
    try {
      const { locs, isIndex } = await fetchXmlLocs(url);
      if (!locs.length) continue;

      if (isIndex) {
        // Sitemap index: fetch the first couple of child sitemaps to get an actual page sample.
        const childUrls = [];
        for (const childUrl of locs.slice(0, 3)) {
          try {
            const child = await fetchXmlLocs(childUrl, 1);
            childUrls.push(...child.locs);
          } catch {
            /* skip unreachable child sitemap */
          }
        }
        return {
          found: true,
          url,
          isIndex: true,
          childSitemapCount: locs.length,
          urls: childUrls.slice(0, 50),
          totalSampled: childUrls.length,
        };
      }

      return { found: true, url, isIndex: false, urls: locs.slice(0, 50), totalSampled: locs.length };
    } catch {
      // try next candidate
    }
  }

  return { found: false };
}

module.exports = { getSitemap };

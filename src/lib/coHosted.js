'use strict';

/**
 * Reverse-IP lookup via HackerTarget's free API (no key, but rate-limited
 * to a modest number of queries/day per source IP — fails soft past that).
 * Finding other domains parked on the very same IP is a classic pivot for
 * shared/dedicated hosting investigations (though on big shared-hosting
 * platforms it can also just mean "unrelated neighbors on the same box").
 */
async function getCoHostedDomains(ip) {
  try {
    const res = await fetch(`https://api.hackertarget.com/reverseiplookup/?q=${encodeURIComponent(ip)}`, {
      signal: AbortSignal.timeout(10000),
    });
    const text = (await res.text()).trim();

    if (!res.ok || /error|API count exceeded|invalid/i.test(text)) {
      return { error: text || `HTTP ${res.status}` };
    }

    const domains = text
      .split('\n')
      .map((d) => d.trim())
      .filter(Boolean);

    return { found: true, ip, count: domains.length, domains: domains.slice(0, 200) };
  } catch (err) {
    return { error: err.message };
  }
}

module.exports = { getCoHostedDomains };

'use strict';

// OpenPhish's free community feed of active phishing URLs (no key,
// updated periodically). We cache the parsed hostname set in memory for a
// while so repeated checks in a session don't re-download a multi-hundred
// entry feed every time.
const FEED_URL = 'https://openphish.com/feed.txt';
const CACHE_TTL_MS = 20 * 60 * 1000;

let cache = { hosts: null, fetchedAt: 0 };

async function getPhishingHostSet() {
  if (cache.hosts && Date.now() - cache.fetchedAt < CACHE_TTL_MS) {
    return cache.hosts;
  }

  const res = await fetch(FEED_URL, { signal: AbortSignal.timeout(15000) });
  if (!res.ok) throw new Error(`OpenPhish HTTP ${res.status}`);
  const text = await res.text();

  const hosts = new Set();
  for (const line of text.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      hosts.add(new URL(trimmed).hostname.toLowerCase());
    } catch {
      /* skip malformed lines */
    }
  }

  cache = { hosts, fetchedAt: Date.now() };
  return hosts;
}

/**
 * Checks whether a domain (or any of its subdomains) appears in
 * OpenPhish's active-phishing-URL feed. This is a point-in-time community
 * feed, not a comprehensive database — a "clean" result means "not
 * currently on this one free list," not "verified safe."
 */
async function checkThreatFeeds(domain) {
  try {
    const hosts = await getPhishingHostSet();
    const lowerDomain = domain.toLowerCase();
    const matches = [...hosts].filter((h) => h === lowerDomain || h.endsWith(`.${lowerDomain}`));

    return {
      checked: true,
      source: 'OpenPhish (community feed)',
      feedSize: hosts.size,
      flagged: matches.length > 0,
      matchedHosts: matches,
    };
  } catch (err) {
    return { checked: false, error: err.message };
  }
}

module.exports = { checkThreatFeeds };

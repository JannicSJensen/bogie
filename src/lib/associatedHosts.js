'use strict';

/**
 * Associated hosts via certificate transparency logs (crt.sh — a free,
 * public CT-log search backed by a Postgres DB that the community runs).
 * It's known to be occasionally slow or briefly down, so we use a longer
 * timeout and fail soft with a clear message rather than blowing up the
 * whole Footprint report.
 */
async function getAssociatedHosts(domain) {
  const url = `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`;

  let rows;
  try {
    const res = await fetch(url, {
      signal: AbortSignal.timeout(20000),
      headers: { 'User-Agent': 'Bogie/1.0 (+https://github.com/)' },
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    rows = await res.json();
  } catch (err) {
    return { error: `crt.sh didn't answer in time (it's a free community service and occasionally flaky): ${err.message}` };
  }

  const names = new Set();
  for (const row of rows) {
    const value = row.name_value || '';
    for (const name of value.split('\n')) {
      const clean = name.trim().toLowerCase();
      if (clean && !clean.startsWith('*.')) names.add(clean);
      else if (clean.startsWith('*.')) names.add(clean.slice(2));
    }
  }

  const sorted = [...names].sort();
  return {
    found: true,
    totalCertificates: rows.length,
    uniqueHosts: sorted.length,
    hosts: sorted.slice(0, 200),
  };
}

module.exports = { getAssociatedHosts };

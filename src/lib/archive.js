'use strict';

/**
 * Wayback Machine archive history via the public CDX API. We collapse by
 * year (timestamp:4) to get a lightweight one-snapshot-per-year sample
 * instead of downloading the full (potentially huge) capture list.
 */
async function getArchiveHistory(domain) {
  const url = `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}&output=json&collapse=timestamp:4&fl=timestamp,statuscode&limit=100`;

  let rows;
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(28000) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    rows = await res.json();
  } catch (err) {
    return { error: `Wayback Machine didn't answer in time: ${err.message}` };
  }

  if (!Array.isArray(rows) || rows.length <= 1) {
    return { found: false };
  }

  const [, ...dataRows] = rows; // first row is the column header
  const yearly = dataRows.map(([timestamp, statuscode]) => ({
    year: timestamp.slice(0, 4),
    date: `${timestamp.slice(0, 4)}-${timestamp.slice(4, 6)}-${timestamp.slice(6, 8)}`,
    statusCode: statuscode,
  }));

  return {
    found: true,
    firstCapture: yearly[0],
    lastCapture: yearly[yearly.length - 1],
    yearsArchived: yearly.length,
    snapshots: yearly,
    wayback: `https://web.archive.org/web/*/${domain}`,
  };
}

module.exports = { getArchiveHistory };

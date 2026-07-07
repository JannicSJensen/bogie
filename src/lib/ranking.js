'use strict';

/**
 * Global popularity ranking via the Tranco project's free lookup API
 * (aggregates Umbrella, Majestic, Quantcast, Chrome UX Report, and
 * Cloudflare Radar). Only covers roughly the top 1M sites — anything else
 * simply won't have a rank.
 */
async function getRanking(domain) {
  try {
    const res = await fetch(`https://tranco-list.eu/api/ranks/domain/${encodeURIComponent(domain)}`, {
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();

    const ranks = data.ranks || [];
    if (!ranks.length) {
      return { found: false };
    }

    const latest = ranks[0];
    const oldest = ranks[ranks.length - 1];
    return {
      found: true,
      currentRank: latest.rank,
      currentDate: latest.date,
      history: ranks,
      trend: oldest.rank === latest.rank ? 'steady' : oldest.rank > latest.rank ? 'rising' : 'falling',
    };
  } catch (err) {
    return { error: err.message };
  }
}

module.exports = { getRanking };

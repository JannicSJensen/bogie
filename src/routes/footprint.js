'use strict';

const express = require('express');
const { normalizeDomain } = require('../lib/validate');
const { getAssociatedHosts } = require('../lib/associatedHosts');
const { getArchiveHistory } = require('../lib/archive');
const { getRanking } = require('../lib/ranking');
const { getCarbonEstimate } = require('../lib/carbon');
const { scanPorts } = require('../lib/ports');
const { checkBlocklists } = require('../lib/blocklist');
const { checkThreatFeeds } = require('../lib/threatFeed');

const router = express.Router();

/**
 * GET /api/footprint?domain=example.com&bodyBytes=12345
 * Aggregates the slower "moderate tier" checks (cert-transparency associated
 * hosts, Wayback Machine history, Tranco ranking, carbon estimate, port
 * scan, and DNS blocklist detection). Kept as its own on-demand endpoint —
 * same pattern as /api/traceroute — since crt.sh and the Wayback CDX API in
 * particular can take 10-20+ seconds, which would otherwise slow down the
 * initial case-file load for every single search.
 */
router.get('/footprint', async (req, res) => {
  let domain;
  try {
    domain = normalizeDomain(req.query.domain);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }

  const bodyBytes = Number(req.query.bodyBytes) || null;

  const [assocResult, archiveResult, rankingResult, carbonResult, portsResult, blocklistResult, threatFeedResult] = await Promise.allSettled([
    getAssociatedHosts(domain),
    getArchiveHistory(domain),
    getRanking(domain),
    getCarbonEstimate(domain, bodyBytes),
    scanPorts(domain),
    checkBlocklists(domain),
    checkThreatFeeds(domain),
  ]);

  const pick = (result) => (result.status === 'fulfilled' ? result.value : { error: result.reason?.message });

  res.json({
    domain,
    associatedHosts: pick(assocResult),
    archive: pick(archiveResult),
    ranking: pick(rankingResult),
    carbon: pick(carbonResult),
    ports: pick(portsResult),
    blocklist: pick(blocklistResult),
    threatFeed: pick(threatFeedResult),
  });
});

module.exports = router;

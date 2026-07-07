'use strict';

const express = require('express');
const { normalizeDomain } = require('../lib/validate');
const { traceroute } = require('../lib/traceroute');

const router = express.Router();

/**
 * GET /api/traceroute?host=example.com
 * Runs the OS-native traceroute/tracert and returns parsed, geolocated hops.
 * Kept as its own endpoint (rather than folded into /api/analyze) since it
 * is by far the slowest check — the UI fires it independently so the rest
 * of the report can render immediately.
 */
router.get('/traceroute', async (req, res) => {
  let host;
  try {
    host = normalizeDomain(req.query.host);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }

  try {
    const result = await traceroute(host);
    res.json({ host, ...result });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;

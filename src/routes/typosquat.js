'use strict';

const express = require('express');
const { normalizeDomain } = require('../lib/validate');
const { scanTyposquats } = require('../lib/typosquat');

const router = express.Router();

/**
 * GET /api/typosquat?domain=example.com
 * On-demand (like traceroute/footprint) since it fans out dozens of DNS
 * lookups for lookalike-domain candidates — a brand-protection / phishing
 * infrastructure pivot, not something every search needs by default.
 */
router.get('/typosquat', async (req, res) => {
  let domain;
  try {
    domain = normalizeDomain(req.query.domain);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }

  try {
    res.json(await scanTyposquats(domain));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;

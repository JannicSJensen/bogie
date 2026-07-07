'use strict';

const express = require('express');
const { normalizeDomain } = require('../lib/validate');
const { captureScreenshot } = require('../lib/screenshot');

const router = express.Router();

/**
 * GET /api/screenshot?domain=example.com
 * On-demand — launches a headless browser, so it's slower and heavier
 * than everything else and is never part of the default case-file load.
 */
router.get('/screenshot', async (req, res) => {
  let domain;
  try {
    domain = normalizeDomain(req.query.domain);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }

  res.json(await captureScreenshot(domain));
});

module.exports = router;

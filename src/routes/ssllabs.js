'use strict';

const express = require('express');
const { normalizeDomain } = require('../lib/validate');
const { getSslLabsGrade } = require('../lib/sslLabs');

const router = express.Router();

/**
 * GET /api/ssllabs?domain=example.com
 * On-demand — a full SSL Labs assessment can take a couple of minutes on
 * a first-ever scan, so this is never part of the default case-file load.
 */
router.get('/ssllabs', async (req, res) => {
  let domain;
  try {
    domain = normalizeDomain(req.query.domain);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }

  res.json(await getSslLabsGrade(domain));
});

module.exports = router;

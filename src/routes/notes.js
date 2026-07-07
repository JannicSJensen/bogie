'use strict';

const express = require('express');
const { normalizeDomain } = require('../lib/validate');
const { addNote, deleteNote, getNotes } = require('../lib/casebook');

const router = express.Router();

/**
 * GET /api/notes?domain=example.com
 * POST /api/notes { domain, text }
 * DELETE /api/notes { domain, noteId }
 * Freeform investigator notes attached to a domain's local case file —
 * the "write down what you found" half of the case-history feature.
 */
router.get('/notes', async (req, res) => {
  let domain;
  try {
    domain = normalizeDomain(req.query.domain);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
  res.json({ domain, notes: await getNotes(domain) });
});

router.post('/notes', express.json(), async (req, res) => {
  let domain;
  try {
    domain = normalizeDomain(req.body.domain);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
  try {
    const note = await addNote(domain, req.body.text);
    res.json({ domain, note });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.delete('/notes', express.json(), async (req, res) => {
  let domain;
  try {
    domain = normalizeDomain(req.body.domain);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
  const removed = await deleteNote(domain, req.body.noteId);
  res.json({ domain, removed });
});

module.exports = router;

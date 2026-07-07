'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

// Local, file-based "case file" store — one JSON file per investigated
// domain under data/casebook/. Deliberately not a database: this is a
// single-user local tool, and plain JSON is trivial to inspect, back up,
// or delete by hand.
const DATA_DIR = path.join(__dirname, '..', '..', 'data', 'casebook');
const MAX_SNAPSHOTS = 50;

function safeFileName(domain) {
  return `${domain.replace(/[^a-z0-9.-]/gi, '_')}.json`;
}

async function ensureDataDir() {
  await fs.mkdir(DATA_DIR, { recursive: true });
}

async function loadCase(domain) {
  await ensureDataDir();
  const file = path.join(DATA_DIR, safeFileName(domain));
  try {
    const raw = await fs.readFile(file, 'utf-8');
    return JSON.parse(raw);
  } catch {
    return { domain, snapshots: [], notes: [] };
  }
}

async function saveCase(domain, record) {
  await ensureDataDir();
  const file = path.join(DATA_DIR, safeFileName(domain));
  await fs.writeFile(file, JSON.stringify(record, null, 2), 'utf-8');
}

/**
 * Trims a full /api/analyze response down to the handful of fields worth
 * diffing across runs — the stuff that meaningfully changes over the life
 * of a domain (infrastructure, ownership, trust signals), not noisy
 * per-request values like response time or TLS session details.
 */
function buildDiffableSnapshot(data) {
  return {
    at: new Date().toISOString(),
    ip: data.hosting?.ip || data.dns?.A?.[0] || null,
    asn: data.bgp?.asn || null,
    asHolder: data.bgp?.holder || null,
    hostingOrg: data.hosting?.org || null,
    registrar: data.whois?.registrar || null,
    whoisExpiry: data.whois?.expiryDate || null,
    nameServers: (data.dns?.NS || []).slice().sort(),
    cdn: (data.cdn?.providers || []).map((p) => p.name).sort(),
    certIssuer: data.ssl?.issuer?.O || data.ssl?.issuer?.CN || null,
    certSerial: data.ssl?.serialNumber || null,
    certValidTo: data.ssl?.validTo || null,
  };
}

const LABELS = {
  ip: 'Resolved IP',
  asn: 'ASN',
  asHolder: 'AS Holder',
  hostingOrg: 'Hosting Organization',
  registrar: 'Registrar',
  whoisExpiry: 'WHOIS Expiry',
  nameServers: 'Name Servers',
  cdn: 'CDN Provider(s)',
  certIssuer: 'TLS Certificate Issuer',
  certSerial: 'TLS Certificate Serial',
  certValidTo: 'TLS Certificate Valid To',
};

function diffSnapshots(previous, current) {
  if (!previous) return [];
  const changes = [];
  for (const key of Object.keys(LABELS)) {
    const before = JSON.stringify(previous[key] ?? null);
    const after = JSON.stringify(current[key] ?? null);
    if (before !== after) {
      changes.push({ field: LABELS[key], before: previous[key], after: current[key] });
    }
  }
  return changes;
}

/**
 * Records a new snapshot for this investigation and diffs it against the
 * previous one (if any). This is the "has anything changed since last
 * time I looked at this domain" feature — the whole point of keeping a
 * case file instead of treating every search as a one-off.
 */
async function recordSnapshotAndDiff(domain, analyzeData) {
  const record = await loadCase(domain);
  const current = buildDiffableSnapshot(analyzeData);
  const previous = record.snapshots[record.snapshots.length - 1] || null;
  const changes = diffSnapshots(previous, current);

  record.snapshots.push(current);
  if (record.snapshots.length > MAX_SNAPSHOTS) {
    record.snapshots = record.snapshots.slice(-MAX_SNAPSHOTS);
  }
  await saveCase(domain, record);

  return {
    firstSeen: record.snapshots[0]?.at || current.at,
    timesInvestigated: record.snapshots.length,
    previousSnapshotAt: previous?.at || null,
    changes,
    isFirstRun: !previous,
  };
}

async function getNotes(domain) {
  const record = await loadCase(domain);
  return record.notes || [];
}

async function addNote(domain, text) {
  const trimmed = (text || '').trim();
  if (!trimmed) throw new Error('Note text cannot be empty');
  if (trimmed.length > 2000) throw new Error('Note is too long (max 2000 characters)');

  const record = await loadCase(domain);
  const note = { id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`, text: trimmed, at: new Date().toISOString() };
  record.notes = record.notes || [];
  record.notes.push(note);
  await saveCase(domain, record);
  return note;
}

async function deleteNote(domain, noteId) {
  const record = await loadCase(domain);
  const before = (record.notes || []).length;
  record.notes = (record.notes || []).filter((n) => n.id !== noteId);
  await saveCase(domain, record);
  return before !== record.notes.length;
}

module.exports = { recordSnapshotAndDiff, getNotes, addNote, deleteNote };

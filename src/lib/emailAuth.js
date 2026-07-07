'use strict';

const dns = require('node:dns').promises;

// A handful of the most common DKIM selector names in the wild (Google
// Workspace, Microsoft 365, Mailchimp/Mandrill, and generic defaults).
// DKIM selectors aren't discoverable any other way without inside knowledge
// of the sending system, so this is inherently a best-effort probe.
const COMMON_DKIM_SELECTORS = ['default', 'selector1', 'selector2', 'google', 'k1', 's1'];

async function resolveTxtFlat(name) {
  try {
    const records = await dns.resolveTxt(name);
    return records.map((chunks) => chunks.join(''));
  } catch {
    return [];
  }
}

/**
 * Parses SPF from already-fetched domain TXT records, then does a few
 * additional targeted TXT lookups for DMARC, BIMI, and common DKIM
 * selectors — giving a readable email-authentication verdict instead of
 * making the user pick SPF out of a wall of raw TXT strings.
 */
async function getEmailAuth(domain, domainTxtRecords) {
  const spfRecord = (domainTxtRecords || []).find((t) => /^v=spf1/i.test(t)) || null;

  const [dmarcRecords, bimiRecords, ...dkimResults] = await Promise.all([
    resolveTxtFlat(`_dmarc.${domain}`),
    resolveTxtFlat(`default._bimi.${domain}`),
    ...COMMON_DKIM_SELECTORS.map((selector) => resolveTxtFlat(`${selector}._domainkey.${domain}`)),
  ]);

  const dmarcRecord = dmarcRecords.find((t) => /^v=dmarc1/i.test(t)) || null;
  const bimiRecord = bimiRecords.find((t) => /^v=bimi1/i.test(t)) || null;

  const foundDkim = COMMON_DKIM_SELECTORS.map((selector, i) => ({ selector, records: dkimResults[i] })).filter(
    (r) => r.records.length > 0
  );

  const parseKeyValues = (record) => {
    if (!record) return {};
    const out = {};
    for (const part of record.split(';')) {
      const [k, ...v] = part.trim().split('=');
      if (k && v.length) out[k.trim().toLowerCase()] = v.join('=').trim();
    }
    return out;
  };

  return {
    spf: spfRecord ? { record: spfRecord, ...parseKeyValues(spfRecord) } : null,
    dmarc: dmarcRecord ? { record: dmarcRecord, ...parseKeyValues(dmarcRecord) } : null,
    bimi: bimiRecord ? { record: bimiRecord, ...parseKeyValues(bimiRecord) } : null,
    dkim: {
      checkedSelectors: COMMON_DKIM_SELECTORS,
      found: foundDkim,
    },
  };
}

module.exports = { getEmailAuth };

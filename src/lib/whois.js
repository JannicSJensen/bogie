'use strict';

const whoiser = require('whoiser');
const psl = require('psl');

/**
 * WHOIS only has records for the registrable domain (e.g. "dr.dk"), never
 * for a subdomain or "www."-prefixed hostname — registries return "no
 * entries found" for anything else. We always resolve down to the
 * registrable domain (via the public suffix list) before querying.
 */
function registrableDomain(hostname) {
  const parsed = psl.parse(hostname);
  return parsed && parsed.domain ? parsed.domain : hostname;
}

/**
 * Fetches WHOIS data and trims it down to the handful of fields the UI
 * cares about. `whoiser` returns slightly different shapes per TLD/registrar,
 * so we defensively probe several common key spellings.
 */
async function lookupWhois(hostname) {
  const domain = registrableDomain(hostname);

  try {
    const result = await whoiser.whoisDomain(domain, { follow: 2, timeout: 8000 });
    const registryKey = Object.keys(result).find((k) => !/whois server/i.test(k)) || Object.keys(result)[0];
    const data = result[registryKey] || {};

    const pick = (...keys) => {
      for (const k of keys) {
        if (data[k]) return data[k];
      }
      return null;
    };

    const toList = (value) => {
      if (!value) return [];
      return Array.isArray(value) ? value : [value];
    };

    return {
      raw: data,
      queriedDomain: domain,
      registrar: pick('Registrar', 'Sponsoring Registrar', 'Registrar Name'),
      createdDate: pick('Created Date', 'Creation Date', 'Domain Registration Date', 'created', 'Record created'),
      updatedDate: pick('Updated Date', 'Last Updated On', 'Domain Last Updated Date', 'changed'),
      expiryDate: pick(
        'Registry Expiry Date',
        'Expiry Date',
        'Expiration Date',
        'Registrar Registration Expiration Date',
        'paid-till'
      ),
      nameServers: toList(pick('Name Server(s)', 'Name Server', 'nserver')),
      status: toList(pick('Domain Status', 'status')),
    };
  } catch (err) {
    return { error: err.message, queriedDomain: domain };
  }
}

module.exports = { lookupWhois };

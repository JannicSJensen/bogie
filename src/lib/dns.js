'use strict';

const dns = require('node:dns').promises;

/**
 * Resolves a broad set of DNS record types for a domain, tolerating
 * individual record-type failures (e.g. no MX records) gracefully.
 */
async function resolveAll(domain) {
  const types = [
    ['A', () => dns.resolve4(domain)],
    ['AAAA', () => dns.resolve6(domain)],
    ['CNAME', () => dns.resolveCname(domain)],
    ['MX', () => dns.resolveMx(domain)],
    ['TXT', () => dns.resolveTxt(domain)],
    ['NS', () => dns.resolveNs(domain)],
    ['SOA', () => dns.resolveSoa(domain)],
    ['CAA', () => dns.resolveCaa(domain)],
  ];

  const records = {};
  await Promise.all(
    types.map(async ([type, fn]) => {
      try {
        records[type] = await fn();
      } catch {
        records[type] = [];
      }
    })
  );

  // Flatten TXT (array of arrays of chunks) into plain strings.
  records.TXT = (records.TXT || []).map((chunks) => chunks.join(''));

  let reverse = [];
  if (records.A && records.A[0]) {
    try {
      reverse = await dns.reverse(records.A[0]);
    } catch {
      reverse = [];
    }
  }

  return { ...records, PTR: reverse };
}

/**
 * Follows the CNAME chain from a hostname until it bottoms out at an A/AAAA
 * record (or gives up after maxHops). Useful for CDN fingerprinting, since
 * CDNs are frequently identifiable by the CNAME target (e.g. *.cloudfront.net).
 */
async function resolveCnameChain(hostname, maxHops = 10) {
  const chain = [];
  let current = hostname;
  for (let i = 0; i < maxHops; i += 1) {
    try {
      const cnames = await dns.resolveCname(current);
      if (!cnames.length) break;
      chain.push(cnames[0]);
      current = cnames[0];
    } catch {
      break;
    }
  }
  return chain;
}

module.exports = { resolveAll, resolveCnameChain };

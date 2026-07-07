'use strict';

const signatures = require('./cdnSignatures');
const { resolveCnameChain } = require('./dns');

/**
 * Detects whether a domain sits behind a CDN by matching response headers
 * and the resolved CNAME chain against a signature database. Returns every
 * matching CDN with the evidence that triggered the match, since a site can
 * legitimately sit behind more than one edge network (e.g. Cloudflare in
 * front of CloudFront for assets).
 */
async function detectCdn(domain, headers = {}) {
  const lowerHeaders = {};
  for (const [key, value] of Object.entries(headers)) {
    lowerHeaders[key.toLowerCase()] = value;
  }

  const cnameChain = await resolveCnameChain(domain);
  const matches = [];

  for (const sig of signatures) {
    const evidence = [];

    for (const rule of sig.headers || []) {
      const value = lowerHeaders[rule.header.toLowerCase()];
      if (value && rule.match.test(value)) {
        evidence.push({ type: 'header', header: rule.header, value });
      }
    }

    for (const pattern of sig.cname || []) {
      const hit = cnameChain.find((host) => pattern.test(host));
      if (hit) {
        evidence.push({ type: 'cname', value: hit });
      }
    }

    if (evidence.length) {
      matches.push({ name: sig.name, evidence });
    }
  }

  return {
    detected: matches.length > 0,
    providers: matches,
    cnameChain,
  };
}

module.exports = { detectCdn };

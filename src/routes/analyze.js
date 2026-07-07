'use strict';

const express = require('express');
const { normalizeDomain } = require('../lib/validate');
const dnsLib = require('../lib/dns');
const { fetchSite } = require('../lib/headers');
const { getCertificate } = require('../lib/ssl');
const { detectCdn } = require('../lib/cdn');
const { detectHosting } = require('../lib/hosting');
const { lookupWhois } = require('../lib/whois');
const { getBgpInfo } = require('../lib/bgp');
const { parseCookies } = require('../lib/cookies');
const { getRobotsTxt } = require('../lib/robots');
const { getSecurityTxt } = require('../lib/securitytxt');
const { getSitemap } = require('../lib/sitemap');
const { parsePageContent } = require('../lib/pageContent');
const { getDnssecStatus } = require('../lib/dnssec');
const { getEmailAuth } = require('../lib/emailAuth');
const { evaluateSecurityHeaders } = require('../lib/securityHeaders');
const { getFaviconInfo } = require('../lib/favicon');
const { findTrackingIds } = require('../lib/trackingIds');
const { getCoHostedDomains } = require('../lib/coHosted');
const { recordSnapshotAndDiff, getNotes } = require('../lib/casebook');
const { detectTechStack } = require('../lib/techStack');

const router = express.Router();

/**
 * GET /api/analyze?domain=example.com
 * Aggregates DNS, HTTP headers, TLS certificate, CDN detection, hosting/ASN,
 * BGP routing, WHOIS, and a batch of content/security checks in one call.
 * Each sub-lookup is isolated with Promise.allSettled so one slow/failing
 * check (e.g. WHOIS for an obscure TLD) never blocks the rest of the report.
 */
router.get('/analyze', async (req, res) => {
  let domain;
  try {
    domain = normalizeDomain(req.query.domain);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }

  const [dnsResult, siteResult, whoisResult] = await Promise.allSettled([
    dnsLib.resolveAll(domain),
    fetchSite(domain),
    lookupWhois(domain),
  ]);

  const dnsRecords = dnsResult.status === 'fulfilled' ? dnsResult.value : { error: dnsResult.reason?.message };
  const site = siteResult.status === 'fulfilled' ? siteResult.value : { error: siteResult.reason?.message };
  const whois = whoisResult.status === 'fulfilled' ? whoisResult.value : { error: whoisResult.reason?.message };

  const [sslResult, cdnResult, hostingResult] = await Promise.allSettled([
    getCertificate(domain),
    detectCdn(domain, site.headers || {}),
    detectHosting(domain),
  ]);

  const hosting = hostingResult.status === 'fulfilled' ? hostingResult.value : { error: hostingResult.reason?.message };

  // BGP lookup needs the resolved IP from the hosting step, so it runs
  // as a quick follow-up rather than in the same parallel batch.
  let bgp = { error: 'No resolved IP to look up a route for.' };
  if (hosting && hosting.ip) {
    try {
      bgp = await getBgpInfo(hosting.ip);
    } catch (err) {
      bgp = { error: err.message };
    }
  }

  const [robotsResult, securityTxtResult, dnssecResult, emailAuthResult] = await Promise.allSettled([
    getRobotsTxt(domain),
    getSecurityTxt(domain),
    getDnssecStatus(domain),
    getEmailAuth(domain, dnsRecords.TXT || []),
  ]);

  const robots = robotsResult.status === 'fulfilled' ? robotsResult.value : { error: robotsResult.reason?.message };

  // Sitemap prefers whatever robots.txt pointed us at.
  let sitemap;
  try {
    sitemap = await getSitemap(domain, robots.found ? robots.sitemaps : []);
  } catch (err) {
    sitemap = { error: err.message };
  }

  const cookies = parseCookies(site.cookies);
  const pageContent = site.body ? parsePageContent(site.body, site.finalUrl || `https://${domain}`) : { error: 'No page content fetched' };
  const securityHeaders = evaluateSecurityHeaders(site.headers);

  const [faviconResult, coHostedResult] = await Promise.allSettled([
    getFaviconInfo(site.body, site.finalUrl || `https://${domain}`),
    hosting && hosting.ip ? getCoHostedDomains(hosting.ip) : Promise.resolve({ error: 'No resolved IP to reverse-lookup.' }),
  ]);

  const trackingIds = findTrackingIds(site.body);
  const techStack = detectTechStack(site.body, site.headers, cookies.map((c) => c.name));

  const result = {
    domain,
    dns: dnsRecords,
    site,
    whois,
    ssl: sslResult.status === 'fulfilled' ? sslResult.value : { error: sslResult.reason?.message },
    cdn: cdnResult.status === 'fulfilled' ? cdnResult.value : { error: cdnResult.reason?.message },
    hosting,
    bgp,
    cookies,
    robots,
    securityTxt: securityTxtResult.status === 'fulfilled' ? securityTxtResult.value : { error: securityTxtResult.reason?.message },
    sitemap,
    pageContent,
    dnssec: dnssecResult.status === 'fulfilled' ? dnssecResult.value : { error: dnssecResult.reason?.message },
    emailAuth: emailAuthResult.status === 'fulfilled' ? emailAuthResult.value : { error: emailAuthResult.reason?.message },
    securityHeaders,
    favicon: faviconResult.status === 'fulfilled' ? faviconResult.value : { error: faviconResult.reason?.message },
    trackingIds,
    coHosted: coHostedResult.status === 'fulfilled' ? coHostedResult.value : { error: coHostedResult.reason?.message },
    techStack,
  };

  // Case history: diff this run against the last saved snapshot for this
  // domain, then persist the new one. Local, file-based, best-effort — a
  // storage hiccup here should never break the rest of the report.
  try {
    result.history = await recordSnapshotAndDiff(domain, result);
    result.notes = await getNotes(domain);
  } catch (err) {
    result.history = { error: err.message };
    result.notes = [];
  }

  res.json(result);
});

module.exports = router;

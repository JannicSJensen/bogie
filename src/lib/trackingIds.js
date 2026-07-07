'use strict';

// Regex patterns for tracking/analytics IDs commonly reused across a single
// operator's whole portfolio of sites. Finding the *same* ID on two
// "unrelated" domains is one of the strongest OSINT signals that they're
// run by the same person or organization.
const PATTERNS = [
  { key: 'googleAnalyticsUA', label: 'Google Analytics (Universal)', re: /\bUA-\d{4,10}-\d{1,4}\b/g },
  { key: 'googleAnalyticsGA4', label: 'Google Analytics 4', re: /\bG-[A-Z0-9]{6,12}\b/g },
  { key: 'googleTagManager', label: 'Google Tag Manager', re: /\bGTM-[A-Z0-9]{4,10}\b/g },
  { key: 'googleAdsConversion', label: 'Google Ads Conversion ID', re: /\bAW-\d{6,12}\b/g },
  { key: 'facebookPixel', label: 'Facebook Pixel', re: /fbq\(\s*['"]init['"]\s*,\s*['"](\d{10,20})['"]/g },
  { key: 'googleAdsensePublisher', label: 'Google AdSense Publisher ID', re: /\bpub-\d{10,20}\b/g },
  { key: 'hotjar', label: 'Hotjar Site ID', re: /hjid\s*[:=]\s*(\d{5,10})/g },
  { key: 'mixpanel', label: 'Mixpanel Token', re: /mixpanel\.init\(\s*['"]([a-f0-9]{32})['"]/gi },
  { key: 'segment', label: 'Segment Write Key', re: /segment\.com\/analytics\.js\/v1\/([A-Za-z0-9]{20,40})\// },
  { key: 'tiktokPixel', label: 'TikTok Pixel', re: /ttq\.load\(\s*['"]([A-Z0-9]{15,25})['"]/g },
];

/**
 * Scans already-fetched HTML for tracking/analytics IDs. Pure/offline — no
 * extra network requests. Every match is deduplicated per ID type.
 */
function findTrackingIds(html) {
  if (!html) return [];

  const found = [];
  for (const { key, label, re } of PATTERNS) {
    const values = new Set();
    let match;
    const pattern = new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`);
    while ((match = pattern.exec(html)) !== null) {
      values.add(match[1] || match[0]);
      if (values.size > 5) break; // a handful is plenty of evidence; don't loop forever on huge pages
    }
    if (values.size) found.push({ key, label, values: [...values] });
  }

  return found;
}

module.exports = { findTrackingIds };

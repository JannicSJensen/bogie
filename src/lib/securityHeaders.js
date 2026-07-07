'use strict';

/**
 * Evaluates already-fetched response headers against the common HTTP
 * security header checklist (a pure function — no network calls). Each
 * check is pass/fail with a short explanation of what's missing.
 */
const CHECKS = [
  {
    key: 'strict-transport-security',
    name: 'HTTP Strict Transport Security (HSTS)',
    describe: (v) => (v ? `Enforced${/includesubdomains/i.test(v) ? ', includes subdomains' : ''}${/preload/i.test(v) ? ', preload-ready' : ''}` : 'Not set — HTTPS downgrade attacks and cookie hijacking are not mitigated'),
  },
  {
    key: 'content-security-policy',
    name: 'Content Security Policy (CSP)',
    describe: (v) => (v ? 'Present — constrains where scripts/styles/frames can load from' : 'Not set — no defense-in-depth against XSS/injection via resource loading'),
  },
  {
    key: 'x-content-type-options',
    name: 'X-Content-Type-Options',
    describe: (v) => (v && /nosniff/i.test(v) ? 'nosniff — MIME-sniffing disabled' : 'Not set to nosniff — browsers may MIME-sniff responses'),
  },
  {
    key: 'x-frame-options',
    name: 'X-Frame-Options',
    describe: (v) => (v ? `${v} — clickjacking via framing is restricted` : 'Not set — page can be framed by other sites (unless CSP frame-ancestors covers it)'),
  },
  {
    key: 'referrer-policy',
    name: 'Referrer-Policy',
    describe: (v) => (v ? `${v}` : 'Not set — full referrer URL (including paths/query strings) may leak to third parties'),
  },
  {
    key: 'permissions-policy',
    name: 'Permissions-Policy',
    describe: (v) => (v ? 'Present — restricts browser feature access (camera, geolocation, etc.)' : 'Not set — no explicit restriction on powerful browser features'),
  },
];

function evaluateSecurityHeaders(headers) {
  if (!headers) return { checks: [], score: 0, total: CHECKS.length };

  const lower = {};
  for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = v;

  const checks = CHECKS.map((c) => {
    const value = lower[c.key] || null;
    // CSP covers clickjacking too if it sets frame-ancestors, even without X-Frame-Options.
    const passes = c.key === 'x-frame-options' ? Boolean(value) || /frame-ancestors/i.test(lower['content-security-policy'] || '') : Boolean(value);

    return {
      name: c.name,
      header: c.key,
      present: Boolean(value),
      pass: passes,
      value,
      detail: c.describe(value),
    };
  });

  const score = checks.filter((c) => c.pass).length;
  return { checks, score, total: CHECKS.length };
}

module.exports = { evaluateSecurityHeaders };

'use strict';

// Public DoH resolvers that apply content filtering, compared against a
// plain unfiltered baseline. If a filtering resolver returns something
// different from the baseline (NXDOMAIN, a sinkhole IP, or a REFUSED
// status), that's a signal the domain is flagged by that service.
const RESOLVERS = [
  { name: 'Cloudflare (baseline, unfiltered)', host: 'cloudflare-dns.com', baseline: true },
  { name: 'Cloudflare Security (malware)', host: 'security.cloudflare-dns.com', category: 'malware' },
  { name: 'Cloudflare Family (malware + adult)', host: 'family.cloudflare-dns.com', category: 'malware + adult content' },
];

async function dohQuery(host, name) {
  const res = await fetch(`https://${host}/dns-query?name=${encodeURIComponent(name)}&type=A`, {
    headers: { Accept: 'application/dns-json' },
    signal: AbortSignal.timeout(6000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

/**
 * Checks whether a domain resolves differently through public
 * malware/adult-content filtering DNS resolvers vs. an unfiltered baseline
 * — the same idea as web-check's "block detection" against parental
 * control/privacy DNS services.
 */
async function checkBlocklists(domain) {
  const results = await Promise.all(
    RESOLVERS.map(async (r) => {
      try {
        const data = await dohQuery(r.host, domain);
        const answered = Array.isArray(data.Answer) && data.Answer.length > 0;
        return {
          resolver: r.name,
          category: r.category || null,
          baseline: Boolean(r.baseline),
          status: data.Status,
          resolved: answered,
          addresses: answered ? data.Answer.map((a) => a.data) : [],
        };
      } catch (err) {
        return { resolver: r.name, category: r.category || null, baseline: Boolean(r.baseline), error: err.message };
      }
    })
  );

  const baseline = results.find((r) => r.baseline);
  const flagged = results.filter((r) => !r.baseline && baseline && !r.error && (r.status !== baseline.status || r.resolved !== baseline.resolved));

  return {
    baseline,
    results,
    blockedBy: flagged.map((f) => ({ resolver: f.resolver, category: f.category })),
    appearsBlocked: flagged.length > 0,
  };
}

module.exports = { checkBlocklists };

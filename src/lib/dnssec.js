'use strict';

/**
 * DNSSEC check via Cloudflare's DoH JSON API. Node's stub resolver doesn't
 * expose the AD (Authenticated Data) flag or DNSSEC record types directly,
 * so we go over DNS-over-HTTPS instead, which returns a plain JSON view of
 * the raw DNS response including validation status.
 */
async function dohQuery(name, type) {
  const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, {
    headers: { Accept: 'application/dns-json' },
    signal: AbortSignal.timeout(6000),
  });
  if (!res.ok) throw new Error(`DoH HTTP ${res.status}`);
  return res.json();
}

async function getDnssecStatus(domain) {
  try {
    const [dnskey, ds, aRecord] = await Promise.all([
      dohQuery(domain, 'DNSKEY'),
      dohQuery(domain, 'DS'),
      dohQuery(domain, 'A'),
    ]);

    const hasDnskey = Array.isArray(dnskey.Answer) && dnskey.Answer.length > 0;
    const hasDs = Array.isArray(ds.Answer) && ds.Answer.length > 0;
    const validated = aRecord.AD === true;

    return {
      enabled: hasDnskey || hasDs,
      validated,
      hasDnskey,
      hasDs,
      dnskeyCount: hasDnskey ? dnskey.Answer.length : 0,
      dsCount: hasDs ? ds.Answer.length : 0,
    };
  } catch (err) {
    return { error: err.message };
  }
}

module.exports = { getDnssecStatus };

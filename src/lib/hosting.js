'use strict';

const dns = require('node:dns').promises;
const { lookupSingle } = require('./geo');

/**
 * Resolves the domain's primary IP and looks up hosting provider / ASN / geo
 * details via ip-api.com. This is a heuristic ("who owns this IP range"),
 * not a guarantee — CDNs and reverse proxies can mask the true origin host.
 */
async function detectHosting(domain) {
  let ip;
  try {
    const addresses = await dns.resolve4(domain);
    ip = addresses[0];
  } catch (err) {
    try {
      const addresses6 = await dns.resolve6(domain);
      ip = addresses6[0];
    } catch {
      return { error: `Could not resolve ${domain}: ${err.message}` };
    }
  }

  const geo = await lookupSingle(ip);
  if (geo.status !== 'success') {
    return { ip, error: geo.message || 'Geolocation lookup failed' };
  }

  return {
    ip,
    country: geo.country,
    countryCode: geo.countryCode,
    region: geo.regionName,
    city: geo.city,
    lat: geo.lat,
    lon: geo.lon,
    isp: geo.isp,
    org: geo.org,
    asn: geo.as,
    asnName: geo.asname,
  };
}

module.exports = { detectHosting };

'use strict';

/**
 * Thin wrapper around the free ip-api.com service for IP geolocation / ASN / ISP lookups.
 * No API key required. Rate limit: ~45 requests/minute per source IP.
 * We use the batch endpoint whenever possible to keep traceroute lookups cheap.
 */

const IPAPI_SINGLE = 'http://ip-api.com/json/';
const IPAPI_BATCH = 'http://ip-api.com/batch';
const FIELDS = 'status,message,country,countryCode,region,regionName,city,lat,lon,isp,org,as,asname,query';

const cache = new Map();

function isPrivateIp(ip) {
  return /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|::1$|fe80:|fc00:|fd00:)/.test(ip);
}

async function lookupSingle(ip) {
  if (!ip || isPrivateIp(ip)) return { query: ip, status: 'private' };
  if (cache.has(ip)) return cache.get(ip);
  try {
    const res = await fetch(`${IPAPI_SINGLE}${encodeURIComponent(ip)}?fields=${FIELDS}`, {
      signal: AbortSignal.timeout(5000),
    });
    const data = await res.json();
    cache.set(ip, data);
    return data;
  } catch (err) {
    return { query: ip, status: 'fail', message: err.message };
  }
}

async function lookupBatch(ips) {
  const unique = [...new Set(ips.filter((ip) => ip && !isPrivateIp(ip)))];
  const uncached = unique.filter((ip) => !cache.has(ip));

  if (uncached.length) {
    try {
      const res = await fetch(`${IPAPI_BATCH}?fields=${FIELDS}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(uncached.map((query) => ({ query }))),
        signal: AbortSignal.timeout(8000),
      });
      const data = await res.json();
      for (const entry of data) {
        if (entry && entry.query) cache.set(entry.query, entry);
      }
    } catch (err) {
      for (const ip of uncached) cache.set(ip, { query: ip, status: 'fail', message: err.message });
    }
  }

  const result = {};
  for (const ip of ips) {
    result[ip] = isPrivateIp(ip) ? { query: ip, status: 'private' } : cache.get(ip) || { query: ip, status: 'fail' };
  }
  return result;
}

async function lookupSelf() {
  try {
    const res = await fetch(`${IPAPI_SINGLE}?fields=${FIELDS}`, {
      signal: AbortSignal.timeout(5000),
    });
    return await res.json();
  } catch (err) {
    return { status: 'fail', message: err.message };
  }
}

module.exports = { lookupSingle, lookupBatch, lookupSelf, isPrivateIp };

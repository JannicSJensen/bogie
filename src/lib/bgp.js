'use strict';

/**
 * BGP / routing intelligence via RIPEstat's public data API (no key
 * required: https://stat.ripe.net/docs/data_api). Combines the announced
 * prefix + origin ASN for an IP with RIR allocation info, RPKI ROA
 * validation, and observed BGP neighbour relationships (upstreams/peers).
 */

const BASE = 'https://stat.ripe.net/data';

async function ripestat(endpoint, params) {
  const qs = new URLSearchParams({ sourceapp: 'bogie-web-detective', ...params });
  const res = await fetch(`${BASE}/${endpoint}/data.json?${qs.toString()}`, {
    signal: AbortSignal.timeout(8000),
  });
  const body = await res.json();
  if (body.status !== 'ok') {
    throw new Error(body.status_code ? `RIPEstat ${endpoint}: HTTP ${body.status_code}` : `RIPEstat ${endpoint} failed`);
  }
  return body.data;
}

const NEIGHBOUR_TYPE_LABEL = {
  left: 'Upstream',
  right: 'Downstream',
  uncertain: 'Peer (uncertain)',
};

async function getBgpInfo(ip) {
  let netInfo;
  try {
    netInfo = await ripestat('network-info', { resource: ip });
  } catch (err) {
    return { error: `Could not resolve a route for ${ip}: ${err.message}` };
  }

  const asn = netInfo.asns && netInfo.asns[0];
  const prefix = netInfo.prefix;

  if (!asn || !prefix) {
    return { error: `${ip} doesn't appear in the global routing table (no announced route found).` };
  }

  const [prefixResult, asResult, rpkiResult, neighboursResult] = await Promise.allSettled([
    ripestat('prefix-overview', { resource: prefix }),
    ripestat('as-overview', { resource: `AS${asn}` }),
    ripestat('rpki-validation', { resource: `AS${asn}`, prefix }),
    ripestat('asn-neighbours', { resource: `AS${asn}` }),
  ]);

  const prefixData = prefixResult.status === 'fulfilled' ? prefixResult.value : null;
  const asData = asResult.status === 'fulfilled' ? asResult.value : null;
  const rpkiData = rpkiResult.status === 'fulfilled' ? rpkiResult.value : null;
  const neighboursData = neighboursResult.status === 'fulfilled' ? neighboursResult.value : null;

  const holder =
    (prefixData && prefixData.asns && prefixData.asns[0] && prefixData.asns[0].holder) ||
    (asData && asData.holder) ||
    null;

  const neighbours = (neighboursData?.neighbours || [])
    .slice()
    .sort((a, b) => b.power - a.power)
    .slice(0, 15)
    .map((n) => ({
      asn: n.asn,
      relationship: NEIGHBOUR_TYPE_LABEL[n.type] || n.type,
      v4Peers: n.v4_peers,
      v6Peers: n.v6_peers,
      power: n.power,
    }));

  return {
    ip,
    asn,
    holder,
    prefix,
    announced: prefixData ? prefixData.announced : null,
    asRir: asData && asData.block ? asData.block.desc : null,
    prefixRir: prefixData && prefixData.block ? prefixData.block.desc : null,
    relatedPrefixes: (prefixData && prefixData.related_prefixes) || [],
    rpki: rpkiData
      ? {
          status: rpkiData.status,
          roas: rpkiData.validating_roas || [],
        }
      : null,
    neighbourCounts: neighboursData ? neighboursData.neighbour_counts : null,
    neighbours,
    ripeStatUrl: `https://stat.ripe.net/app/launchpad/AS${asn}`,
  };
}

module.exports = { getBgpInfo };

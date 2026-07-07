'use strict';

/**
 * CDN fingerprint database. Each entry may match on response headers
 * (name + value regex) and/or CNAME chain hostnames. Loosely inspired by
 * the public "is this a CDN" signature lists (e.g. WebPageTest's cdn.json).
 */
module.exports = [
  {
    name: 'Cloudflare',
    headers: [{ header: 'server', match: /cloudflare/i }, { header: 'cf-ray', match: /.+/ }],
    cname: [/\.cloudflare\.net$/i],
  },
  {
    name: 'Amazon CloudFront',
    headers: [{ header: 'x-amz-cf-id', match: /.+/ }, { header: 'via', match: /cloudfront/i }],
    cname: [/\.cloudfront\.net$/i],
  },
  {
    name: 'Akamai',
    headers: [
      { header: 'server', match: /akamai/i },
      { header: 'x-akamai-transformed', match: /.+/ },
    ],
    cname: [/\.akamai(edge|ized)?\.net$/i, /\.edgekey\.net$/i, /\.edgesuite\.net$/i, /\.akamaiedge\.net$/i],
  },
  {
    name: 'Fastly',
    headers: [{ header: 'x-served-by', match: /cache-/i }, { header: 'x-fastly-request-id', match: /.+/ }],
    cname: [/\.fastly\.net$/i, /\.fastlylb\.net$/i],
  },
  {
    name: 'Microsoft Azure CDN / Front Door',
    headers: [{ header: 'x-azure-ref', match: /.+/ }, { header: 'x-cache', match: /azure/i }],
    cname: [/\.azureedge\.net$/i, /\.azurefd\.net$/i, /\.trafficmanager\.net$/i],
  },
  {
    name: 'Google Cloud CDN',
    headers: [{ header: 'server', match: /gws|google frontend/i }, { header: 'via', match: /google/i }],
    cname: [/\.googleusercontent\.com$/i, /\.ghs\.google(usercontent)?\.com$/i],
  },
  {
    name: 'Imperva / Incapsula',
    headers: [{ header: 'x-cdn', match: /incapsula/i }, { header: 'x-iinfo', match: /.+/ }],
    cname: [/\.incapdns\.net$/i, /\.impervadns\.net$/i],
  },
  {
    name: 'Sucuri Firewall',
    headers: [{ header: 'server', match: /sucuri/i }, { header: 'x-sucuri-id', match: /.+/ }],
    cname: [/\.sucuri\.net$/i],
  },
  {
    name: 'KeyCDN',
    headers: [{ header: 'server', match: /keycdn/i }],
    cname: [/\.kxcdn\.com$/i],
  },
  {
    name: 'StackPath',
    headers: [{ header: 'server', match: /stackpath/i }, { header: 'x-hw', match: /.+/ }],
    cname: [/\.stackpathdns\.com$/i, /\.stackpathcdn\.com$/i],
  },
  {
    name: 'CDN77',
    headers: [{ header: 'server', match: /cdn77/i }],
    cname: [/\.cdn77\.org$/i, /\.cdn77-ssl\.net$/i],
  },
  {
    name: 'BunnyCDN',
    headers: [{ header: 'server', match: /bunnycdn/i }],
    cname: [/\.b-cdn\.net$/i],
  },
  {
    name: 'Edgio / Limelight',
    headers: [{ header: 'server', match: /ecacc|limelight/i }],
    cname: [/\.llnwd\.net$/i, /\.edgecastcdn\.net$/i, /\.systemcdn\.net$/i],
  },
  {
    name: 'Netlify',
    headers: [{ header: 'server', match: /netlify/i }, { header: 'x-nf-request-id', match: /.+/ }],
    cname: [/\.netlify\.app$/i, /netlifyglobalcdn\.com$/i],
  },
  {
    name: 'Vercel',
    headers: [{ header: 'server', match: /vercel/i }, { header: 'x-vercel-id', match: /.+/ }],
    cname: [/\.vercel-dns\.com$/i, /\.vercel\.app$/i],
  },
  {
    name: 'GitHub Pages',
    headers: [],
    cname: [/\.github\.io$/i, /githubusercontent\.com$/i],
  },
  {
    name: 'Cachefly',
    headers: [{ header: 'server', match: /cachefly/i }],
    cname: [/\.cachefly\.net$/i],
  },
  {
    name: 'Tencent Cloud CDN',
    headers: [],
    cname: [/\.cdntip\.com$/i, /\.dnsv1\.com$/i],
  },
  {
    name: 'Alibaba Cloud CDN',
    headers: [],
    cname: [/\.kunlun[a-z]*\.com$/i, /\.alikunlun\.com$/i],
  },
  {
    name: 'jsDelivr',
    headers: [],
    cname: [/\.jsdelivr\.net$/i],
  },
];

'use strict';

const MAX_BODY_BYTES = 3 * 1024 * 1024; // 3MB cap so a pathologically huge page can't hang the request
const MAX_REDIRECTS = 10;

/**
 * Reads a Response body up to a byte cap, returning whatever text was
 * collected even if the cap was hit (good enough for meta-tag / link
 * extraction, which live early in the document anyway).
 */
async function readBodyCapped(res, maxBytes) {
  if (!res.body) return { text: await res.text(), truncated: false };

  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      truncated = true;
      const remaining = maxBytes - (total - value.byteLength);
      if (remaining > 0) chunks.push(value.subarray(0, remaining));
      try {
        await reader.cancel();
      } catch {
        /* ignore cancel errors */
      }
      break;
    }
    chunks.push(value);
  }

  const text = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf-8');
  return { text, truncated };
}

/**
 * Fetches a URL, manually following redirects (so we can record the full
 * chain rather than just the final landing page), and captures status,
 * headers, cookies, timing, and the response body (capped) for downstream
 * content parsing (social tags, links, carbon estimate).
 * Tries https first, then falls back to http if https fails outright.
 */
async function fetchSite(domain) {
  const attempts = [`https://${domain}`, `http://${domain}`];
  let lastError = null;

  for (const startUrl of attempts) {
    const start = Date.now();
    try {
      const redirectChain = [];
      let currentUrl = startUrl;
      let res;

      for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
        res = await fetch(currentUrl, {
          redirect: 'manual',
          signal: AbortSignal.timeout(10000),
          headers: { 'User-Agent': 'Bogie/1.0 (+https://github.com/)' },
        });

        if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
          const location = new URL(res.headers.get('location'), currentUrl).toString();
          redirectChain.push({ url: currentUrl, status: res.status, to: location });
          currentUrl = location;
          continue;
        }
        break;
      }

      const elapsedMs = Date.now() - start;
      const headers = {};
      res.headers.forEach((value, key) => {
        headers[key] = value;
      });

      const cookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
      const { text: body, truncated: bodyTruncated } = await readBodyCapped(res, MAX_BODY_BYTES);

      return {
        requestedUrl: startUrl,
        finalUrl: currentUrl,
        redirected: redirectChain.length > 0,
        redirectChain,
        status: res.status,
        statusText: res.statusText,
        headers,
        cookies,
        body,
        bodyBytes: Buffer.byteLength(body, 'utf-8'),
        bodyTruncated,
        elapsedMs,
        protocol: startUrl.startsWith('https') ? 'https' : 'http',
      };
    } catch (err) {
      lastError = err;
    }
  }

  return { error: lastError ? lastError.message : 'Unable to reach site' };
}

module.exports = { fetchSite };

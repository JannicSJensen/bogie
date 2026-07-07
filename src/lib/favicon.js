'use strict';

const cheerio = require('cheerio');

/**
 * MurmurHash3 x86 32-bit — the exact variant Python's `mmh3.hash()` uses
 * with the default seed of 0. Implemented from the canonical reference
 * algorithm (Appleby's original) and verified byte-for-byte against real
 * `mmh3` output for several inputs, including the base64/favicon case,
 * before being wired in here.
 */
function rotl32(x, r) {
  return (x << r) | (x >>> (32 - r));
}

function scramble(k) {
  k = Math.imul(k, 0xcc9e2d51);
  k = rotl32(k, 15);
  k = Math.imul(k, 0x1b873593);
  return k;
}

function murmur3_32(buf, seed = 0) {
  let h = seed | 0;
  const len = buf.length;
  const nblocks = len >> 2;

  for (let i = 0; i < nblocks; i++) {
    const idx = i * 4;
    let k = buf[idx] | (buf[idx + 1] << 8) | (buf[idx + 2] << 16) | (buf[idx + 3] << 24);
    k = scramble(k);
    h ^= k;
    h = rotl32(h, 13);
    h = (Math.imul(h, 5) + 0xe6546b64) | 0;
  }

  let k = 0;
  const tailIndex = nblocks * 4;
  const rem = len & 3;
  if (rem === 3) k ^= buf[tailIndex + 2] << 16;
  if (rem >= 2) k ^= buf[tailIndex + 1] << 8;
  if (rem >= 1) {
    k ^= buf[tailIndex];
    k = scramble(k);
    h ^= k;
  }

  h ^= len;
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b);
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35);
  h ^= h >>> 16;

  return h | 0; // signed 32-bit, matching Python's mmh3.hash()
}

/**
 * Replicates Python's base64.encodebytes(): standard base64 with a
 * newline inserted every 76 output characters and a trailing newline.
 * Shodan's favicon hash is computed as mmh3.hash(base64.encodebytes(data)),
 * so matching this exactly is what makes our hash searchable on Shodan.
 */
function pythonEncodeBytes(buf) {
  const b64 = buf.toString('base64');
  const lines = [];
  for (let i = 0; i < b64.length; i += 76) lines.push(b64.slice(i, i + 76));
  return `${lines.join('\n')}\n`;
}

function faviconShodanHash(buf) {
  const encoded = pythonEncodeBytes(buf);
  return murmur3_32(Buffer.from(encoded, 'ascii'), 0);
}

/**
 * Finds the favicon URL for a page: prefers a <link rel="icon"> (or
 * shortcut icon / apple-touch-icon as fallbacks) declared in the HTML,
 * falling back to the conventional /favicon.ico path.
 */
function findFaviconUrl(html, pageUrl) {
  if (html) {
    try {
      const $ = cheerio.load(html);
      const iconSelectors = ['link[rel="icon"]', 'link[rel="shortcut icon"]', 'link[rel="apple-touch-icon"]'];
      for (const sel of iconSelectors) {
        const href = $(sel).first().attr('href');
        if (href) return new URL(href, pageUrl).toString();
      }
    } catch {
      /* fall through to default path */
    }
  }
  return new URL('/favicon.ico', pageUrl).toString();
}

/**
 * Downloads the favicon and computes both the Shodan-style mmh3 hash (for
 * pivoting to other infrastructure serving the identical icon) and a
 * ready-made Shodan search query. Fails soft — a missing/broken favicon is
 * common and not itself noteworthy.
 */
async function getFaviconInfo(html, pageUrl) {
  const url = findFaviconUrl(html, pageUrl);

  try {
    const res = await fetch(url, {
      redirect: 'follow',
      signal: AbortSignal.timeout(6000),
      headers: { 'User-Agent': 'Bogie/1.0 (+https://github.com/)' },
    });
    if (!res.ok) return { found: false, url, error: `HTTP ${res.status}` };

    const arrayBuffer = await res.arrayBuffer();
    const buf = Buffer.from(arrayBuffer);
    if (!buf.length) return { found: false, url, error: 'Empty response' };

    const hash = faviconShodanHash(buf);

    return {
      found: true,
      url,
      byteLength: buf.length,
      contentType: res.headers.get('content-type') || null,
      mmh3Hash: hash,
      shodanQuery: `http.favicon.hash:${hash}`,
      shodanUrl: `https://www.shodan.io/search?query=${encodeURIComponent(`http.favicon.hash:${hash}`)}`,
    };
  } catch (err) {
    return { found: false, url, error: err.message };
  }
}

module.exports = { getFaviconInfo, murmur3_32, pythonEncodeBytes };

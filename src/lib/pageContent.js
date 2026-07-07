'use strict';

const cheerio = require('cheerio');

const SOCIAL_PREFIXES = ['og:', 'twitter:', 'fb:', 'article:'];

/**
 * Parses social/meta tags (Open Graph, Twitter Cards, standard meta) and
 * extracts internal vs. external links from an already-fetched HTML body.
 * Pure/offline — no extra network requests.
 */
function parsePageContent(html, pageUrl) {
  if (!html) return { socialTags: {}, standardMeta: {}, links: { internal: [], external: [] } };

  let $;
  try {
    $ = cheerio.load(html);
  } catch (err) {
    return { error: `Could not parse page HTML: ${err.message}` };
  }

  const socialTags = {};
  const standardMeta = {};

  $('meta').each((_, el) => {
    const name = $(el).attr('property') || $(el).attr('name');
    const content = $(el).attr('content');
    if (!name || content == null) return;

    if (SOCIAL_PREFIXES.some((p) => name.toLowerCase().startsWith(p))) {
      socialTags[name] = content;
    } else if (['description', 'keywords', 'author', 'theme-color', 'viewport'].includes(name.toLowerCase())) {
      standardMeta[name] = content;
    }
  });

  const title = $('title').first().text().trim() || null;

  let baseHost = null;
  try {
    baseHost = new URL(pageUrl).hostname;
  } catch {
    /* leave null */
  }

  const seen = new Set();
  const internal = [];
  const external = [];

  $('a[href]').each((_, el) => {
    const href = $(el).attr('href');
    if (!href || href.startsWith('#') || href.startsWith('javascript:') || href.startsWith('mailto:') || href.startsWith('tel:')) {
      return;
    }
    let resolved;
    try {
      resolved = new URL(href, pageUrl).toString();
    } catch {
      return;
    }
    if (seen.has(resolved)) return;
    seen.add(resolved);

    let host = null;
    try {
      host = new URL(resolved).hostname;
    } catch {
      /* ignore */
    }

    const text = $(el).text().trim().slice(0, 80) || null;
    const entry = { url: resolved, text };

    if (host && baseHost && (host === baseHost || host.endsWith(`.${baseHost}`))) {
      internal.push(entry);
    } else {
      external.push(entry);
    }
  });

  return {
    title,
    socialTags,
    standardMeta,
    links: {
      internal: internal.slice(0, 100),
      external: external.slice(0, 100),
      internalCount: internal.length,
      externalCount: external.length,
    },
  };
}

module.exports = { parsePageContent };

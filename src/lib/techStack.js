'use strict';

// Signature list for lightweight tech-stack fingerprinting — same shape as
// cdnSignatures.js. Each signature can match on response headers, HTML
// body patterns (script/link src, meta generator tags, inline markers),
// or cookie names. A category groups related tools for display.
const SIGNATURES = [
  // CMS / site builders
  { name: 'WordPress', category: 'CMS', html: [/wp-content\//i, /wp-includes\//i, /<meta[^>]+name=["']generator["'][^>]+content=["']WordPress/i] },
  { name: 'Shopify', category: 'CMS', html: [/cdn\.shopify\.com/i, /Shopify\.theme/i], headers: [{ header: 'x-shopid', match: /.+/ }] },
  { name: 'Wix', category: 'CMS', html: [/static\.wixstatic\.com/i, /wix\.com/i] },
  { name: 'Squarespace', category: 'CMS', html: [/static1\.squarespace\.com/i, /squarespace-cdn\.com/i] },
  { name: 'Webflow', category: 'CMS', html: [/webflow\.com/i, /data-wf-site=/i] },
  { name: 'Drupal', category: 'CMS', html: [/sites\/(all|default)\/(themes|modules)\//i, /<meta[^>]+name=["']generator["'][^>]+content=["']Drupal/i] },
  { name: 'Joomla', category: 'CMS', html: [/<meta[^>]+name=["']generator["'][^>]+content=["']Joomla/i, /\/media\/jui\//i] },
  { name: 'Ghost', category: 'CMS', html: [/<meta[^>]+name=["']generator["'][^>]+content=["']Ghost/i] },
  { name: 'Contentful', category: 'CMS', html: [/images\.ctfassets\.net/i] },

  // JS frameworks / meta-frameworks
  { name: 'Next.js', category: 'Framework', html: [/__NEXT_DATA__/i, /_next\/static\//i] },
  { name: 'Nuxt', category: 'Framework', html: [/__NUXT__/i, /_nuxt\//i] },
  { name: 'React', category: 'Framework', html: [/data-reactroot/i, /react-dom/i] },
  { name: 'Vue.js', category: 'Framework', html: [/data-v-app/i, /__vue__/i, /vue\.runtime/i] },
  { name: 'Angular', category: 'Framework', html: [/ng-version=/i, /\bng-app\b/i] },
  { name: 'Svelte/SvelteKit', category: 'Framework', html: [/__sveltekit/i, /svelte-[a-z0-9]{6,}/i] },

  // Analytics / tag management (kept distinct from trackingIds.js, which
  // extracts the *IDs* — this just flags the tool's presence generically)
  { name: 'Google Analytics', category: 'Analytics', html: [/google-analytics\.com\/(analytics|ga)\.js/i, /googletagmanager\.com\/gtag\/js/i] },
  { name: 'Segment', category: 'Analytics', html: [/cdn\.segment\.com/i] },
  { name: 'Hotjar', category: 'Analytics', html: [/static\.hotjar\.com/i] },
  { name: 'Mixpanel', category: 'Analytics', html: [/cdn\.mxpnl\.com/i] },
  { name: 'Amplitude', category: 'Analytics', html: [/cdn\.amplitude\.com/i] },
  { name: 'Plausible', category: 'Analytics', html: [/plausible\.io\/js/i] },
  { name: 'Fathom Analytics', category: 'Analytics', html: [/usefathom\.com\/script/i] },

  // Payments
  { name: 'Stripe', category: 'Payments', html: [/js\.stripe\.com/i] },
  { name: 'PayPal', category: 'Payments', html: [/paypal\.com\/sdk\/js/i] },
  { name: 'Braintree', category: 'Payments', html: [/js\.braintreegateway\.com/i] },

  // Cookie consent / privacy tooling
  { name: 'OneTrust', category: 'Consent Management', html: [/cdn\.cookielaw\.org/i, /onetrust/i] },
  { name: 'Cookiebot', category: 'Consent Management', html: [/consent\.cookiebot\.com/i] },
  { name: 'Osano', category: 'Consent Management', html: [/cmp\.osano\.com/i] },
  { name: 'TrustArc', category: 'Consent Management', html: [/consent\.trustarc\.com/i] },

  // Live chat / support widgets
  { name: 'Intercom', category: 'Chat/Support', html: [/widget\.intercom\.io/i] },
  { name: 'Zendesk', category: 'Chat/Support', html: [/static\.zdassets\.com/i] },
  { name: 'Drift', category: 'Chat/Support', html: [/js\.driftt\.com/i] },
  { name: 'Crisp', category: 'Chat/Support', html: [/client\.crisp\.chat/i] },

  // Server / language signatures from headers
  { name: 'Nginx', category: 'Web Server', headers: [{ header: 'server', match: /nginx/i }] },
  { name: 'Apache', category: 'Web Server', headers: [{ header: 'server', match: /apache/i }] },
  { name: 'Microsoft IIS', category: 'Web Server', headers: [{ header: 'server', match: /microsoft-iis/i }] },
  { name: 'PHP', category: 'Language', headers: [{ header: 'x-powered-by', match: /php/i }] },
  { name: 'ASP.NET', category: 'Language', headers: [{ header: 'x-powered-by', match: /asp\.net/i }, { header: 'x-aspnet-version', match: /.+/ }] },
  { name: 'Express (Node.js)', category: 'Language', headers: [{ header: 'x-powered-by', match: /express/i }] },
];

/**
 * Matches already-fetched HTML + response headers + cookies against the
 * signature list above. Pure/offline — no extra network requests. A site
 * can match multiple signatures at once (e.g. Next.js + Stripe + GA).
 */
function detectTechStack(html, headers, cookieNames) {
  const lowerHeaders = {};
  for (const [k, v] of Object.entries(headers || {})) lowerHeaders[k.toLowerCase()] = v;

  const matches = [];
  for (const sig of SIGNATURES) {
    let hit = false;

    if (!hit && sig.html && html) {
      hit = sig.html.some((re) => re.test(html));
    }
    if (!hit && sig.headers) {
      hit = sig.headers.some((rule) => {
        const value = lowerHeaders[rule.header.toLowerCase()];
        return value && rule.match.test(value);
      });
    }
    if (!hit && sig.cookies && cookieNames) {
      hit = sig.cookies.some((name) => cookieNames.includes(name));
    }

    if (hit) matches.push({ name: sig.name, category: sig.category });
  }

  const byCategory = {};
  for (const m of matches) {
    if (!byCategory[m.category]) byCategory[m.category] = [];
    byCategory[m.category].push(m.name);
  }

  return { matches, byCategory };
}

module.exports = { detectTechStack };

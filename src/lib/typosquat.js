'use strict';

const dns = require('node:dns').promises;
const psl = require('psl');

// Adjacent keys on a QWERTY keyboard — used to generate realistic
// "fat-finger" typo permutations (dnstwist calls this class "replacement").
const ADJACENT = {
  a: 'qwsz', b: 'vghn', c: 'xdfv', d: 'ersfcx', e: 'wsdr', f: 'drtgvc', g: 'ftyhbv', h: 'gyujnb',
  i: 'ujko', j: 'huikmn', k: 'jiolm', l: 'kop', m: 'njk', n: 'bhjm', o: 'iklp', p: 'ol',
  q: 'wa', r: 'edft', s: 'awedxz', t: 'rfgy', u: 'yhji', v: 'cfgb', w: 'qase', x: 'zsdc',
  y: 'tghu', z: 'asx',
};

// A handful of visually-confusable Unicode homoglyphs for common Latin
// letters — the classic IDN-homograph phishing trick (e.g. Cyrillic a for
// Latin a). Kept small and high-confidence rather than exhaustive.
const HOMOGLYPHS = {
  a: ['\u0430'], // Cyrillic a
  e: ['\u0435'], // Cyrillic ie
  o: ['\u043e'], // Cyrillic o
  c: ['\u0441'], // Cyrillic es
  p: ['\u0440'], // Cyrillic er
  i: ['\u0456', '1', 'l'],
  l: ['1', 'i'],
  m: ['rn'],
  vv: ['w'],
};

const COMMON_TLDS = ['com', 'net', 'org', 'info', 'co', 'io', 'biz'];

/**
 * Generates a bounded, deduplicated set of lookalike-domain candidates
 * across the classic dnstwist permutation classes: character omission,
 * doubling, adjacent-key substitution, transposition, homoglyphs, hyphen
 * insertion, and TLD swaps. Capped well below "every possible typo" to
 * keep the DNS-lookup fan-out reasonable.
 */
function generateCandidates(domain) {
  const parsed = psl.parse(domain);
  const tld = parsed.tld || '';
  const label = (parsed.sld || domain.split('.')[0] || '').toLowerCase();
  const rest = tld ? `.${tld}` : '';

  const candidates = new Set();
  const add = (word) => {
    if (word && word !== label) candidates.add(`${word}${rest}`);
  };

  // Omission: drop one character.
  for (let i = 0; i < label.length; i++) {
    add(label.slice(0, i) + label.slice(i + 1));
  }

  // Doubling: repeat one character.
  for (let i = 0; i < label.length; i++) {
    add(label.slice(0, i + 1) + label[i] + label.slice(i + 1));
  }

  // Adjacent-key substitution (fat-finger typos).
  for (let i = 0; i < label.length; i++) {
    const neighbors = ADJACENT[label[i]] || '';
    for (const n of neighbors) {
      add(label.slice(0, i) + n + label.slice(i + 1));
    }
  }

  // Transposition: swap two adjacent characters.
  for (let i = 0; i < label.length - 1; i++) {
    add(label.slice(0, i) + label[i + 1] + label[i] + label.slice(i + 2));
  }

  // Homoglyphs: swap a character (or short sequence) for a lookalike.
  for (const [needle, glyphs] of Object.entries(HOMOGLYPHS)) {
    let idx = label.indexOf(needle);
    while (idx !== -1) {
      for (const g of glyphs) {
        add(label.slice(0, idx) + g + label.slice(idx + needle.length));
      }
      idx = label.indexOf(needle, idx + 1);
    }
  }

  // Hyphenation: insert a hyphen between two characters.
  for (let i = 1; i < label.length; i++) {
    add(`${label.slice(0, i)}-${label.slice(i)}`);
  }

  // TLD swap: same label, different common TLD.
  for (const t of COMMON_TLDS) {
    if (t !== tld) candidates.add(`${label}.${t}`);
  }

  return [...candidates].slice(0, 60);
}

async function resolves(hostname) {
  try {
    await dns.resolve4(hostname);
    return true;
  } catch {
    try {
      await dns.resolveNs(hostname);
      return true;
    } catch {
      return false;
    }
  }
}

/**
 * Checks a bounded set of lookalike-domain candidates for the given domain
 * and reports which ones are actually registered/resolving — the
 * brand-protection / phishing-infrastructure use case (dnstwist-style).
 */
async function scanTyposquats(domain, { concurrency = 10 } = {}) {
  const candidates = generateCandidates(domain);
  const results = [];

  let cursor = 0;
  async function worker() {
    while (cursor < candidates.length) {
      const candidate = candidates[cursor++];
      const registered = await resolves(candidate);
      if (registered) results.push(candidate);
    }
  }

  await Promise.all(Array.from({ length: concurrency }, worker));

  return {
    domain,
    checked: candidates.length,
    registered: results.sort(),
  };
}

module.exports = { scanTyposquats, generateCandidates };

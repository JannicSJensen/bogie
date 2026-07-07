# Bogie

*Private eye for the World Wide Web.*

A local Node.js/Express web app, styled like a 1940s film-noir detective office, for
inspecting any website or domain: DNS records, CDN detection, hosting/ASN lookup, TLS
certificate details, HTTP response headers, WHOIS data, and a geolocated network
traceroute — all in one case file.

Inspired by [geotraceroute.com](https://geotraceroute.com/), [cdnplanet.com/tools/cdnfinder](https://www.cdnplanet.com/tools/cdnfinder/), [hostingchecker.com](https://hostingchecker.com/) — and, of course, Humphrey Bogart.

## Features

- **Landing page** — a full-screen noir splash with the big "Give me a name…" search front
  and center. The first successful investigation collapses it into the compact topbar+tabs
  layout for the rest of the session.
- **Executive Summary** — every case file opens with a synthesized verdict (Clean / Mostly
  Clean / Some Red Flags / Trouble) plus a plain-English "in its favor" / "worth a second
  look" breakdown, built from a deterministic rules pass over everything else on the page
  (HTTPS, TLS validity/trust, security headers, DNSSEC, SPF/DMARC, RPKI, WHOIS expiry, cookie
  flags). Not a live model call — just a summary of data Bogie already pulled.
- **Overview** — at-a-glance summary: resolved IP, hosting org, HTTPS/TLS status, CDN, registrar.
- **DNS** — A, AAAA, CNAME, MX, NS, TXT, CAA, and reverse DNS (PTR) records.
- **CDN** — detects 20+ CDNs/edge networks (Cloudflare, CloudFront, Akamai, Fastly, Azure
  CDN/Front Door, Google Cloud CDN, Imperva, Sucuri, KeyCDN, StackPath, CDN77, BunnyCDN,
  Edgio/Limelight, Netlify, Vercel, GitHub Pages, Cachefly, Tencent/Alibaba Cloud CDN,
  jsDelivr) by matching response headers and the resolved CNAME chain, with evidence shown.
- **Hosting** — resolves the origin IP and looks up organization/ISP/ASN/geo via ip-api.com.
- **BGP** — origin ASN, AS holder, announced prefix, RIR allocation, RPKI ROA validation, and
  observed BGP neighbour relationships (upstreams/peers), all via RIPEstat's public data API.
- **Pivot** — attribution & investigation-pivoting tools: a Shodan-compatible favicon mmh3
  hash (find other infrastructure serving the identical icon), shared analytics/tracking IDs
  (GA/GTM/FB Pixel/AdSense — the same ID on two "unrelated" sites is a strong same-operator
  signal), co-hosted domains (reverse-IP lookup), and an on-demand typosquat/lookalike-domain
  scanner (dnstwist-style permutations, checked for actual registration).
- **SSL/TLS** — certificate subject, issuer, validity window, protocol, cipher, SANs, and
  chain-trust status, plus an on-demand full TLS configuration grade (A–F) via Qualys SSL Labs.
- **Headers** — full HTTP response header dump, status, full redirect chain (every hop), response time.
- **Security** — HTTP security header audit (HSTS/CSP/X-Frame-Options/etc. pass-fail), DNSSEC
  status, parsed email authentication (SPF/DMARC/BIMI/common DKIM selectors), and security.txt.
- **The Page** — tech-stack fingerprinting (CMS, JS frameworks, analytics, payments, cookie
  consent, chat widgets, server/language), cookies (with Secure/HttpOnly/SameSite flags),
  robots.txt rules, sitemap (including sitemap-index support), Open Graph/Twitter Card social
  tags, and a sample of internal vs. external links found on the page.
- **WHOIS** — registrar, creation/expiry/updated dates, name servers, domain status.
- **Footprint** — certificate-transparency associated hosts (crt.sh), Wayback Machine archive
  history, Tranco global ranking, an estimated carbon footprint + green-hosting check, a
  common-port scan, DNS blocklist detection, and a check against OpenPhish's active-phishing feed.
- **Case Log** — a local, file-based case history for every domain you investigate: each run is
  diffed against the last one (IP, ASN, registrar, name servers, CDN, TLS cert issuer/serial/
  expiry), so you can see exactly what changed since you last looked. Also holds freeform
  investigator notes you can pin to the case and delete later.
- **Snapshot** — an on-demand full-page screenshot of the site, captured headlessly.
- **Traceroute** — runs the OS-native `tracert`/`traceroute`, geolocates every hop, and plots
  the path as glowing arcs on a draggable, spinning 3D globe (drag to rotate, scroll to zoom).
  If the network blocks ICMP outright (common on corporate firewalls/VPNs), it falls back to
  a direct "you → the mark" arc built from IP geolocation instead of showing a blank result.

Footprint and Traceroute are the two slow checks that were already part of the default flow
(crt.sh, Wayback, and a live traceroute can each take up to a minute) — both kick off
automatically in the background the moment you submit a domain, so their tabs are already
populated (or filling in) by the time you click over. The "Pull the File" / "Follow the
Trail" buttons still work too, for re-running either one on demand. Pivot's typosquat scan,
SSL Labs' full grade, and the Snapshot screenshot stay manual/on-demand — they're either
slower still or not something every investigation needs.

## Getting started

```powershell
cd "C:\Development\humphrey-bogart"
npm install
npm start
```

Then open http://localhost:3000 and enter a domain (e.g. `example.com` or a full URL).

`npm run dev` restarts the server automatically on file changes (uses Node's built-in `--watch`).

## Notes & limitations

- **Executive Summary is a rules engine, not AI.** It's a fixed set of weighted checks over
  data Bogie already fetched (HTTPS, TLS, security headers, DNSSEC, email auth, RPKI, WHOIS
  expiry, cookies) — deterministic and instant, but it won't catch anything outside that
  checklist, and "Clean" means "clean on these checks," not "definitely safe."
- **Traceroute needs ICMP.** Corporate firewalls, VPNs, and many cloud/sandboxed networks
  block outbound ICMP entirely. When every hop times out, Bogie automatically falls back to
  a single direct arc (your public IP's location → the destination's), so you still get a
  picture instead of a blank globe — but it's a straight line, not the real hop-by-hop path.
  That's the network, not a bug in the app.
- **Geolocation/hosting data** comes from the free [ip-api.com](https://ip-api.com) service
  (no API key, ~45 requests/minute limit). It's a solid approximation, not a legal source of
  truth.
- **CDN detection** is signature-based (response headers + CNAME chain) — it can miss CDNs
  not yet in the signature list (`src/lib/cdnSignatures.js`), and origin IPs shown under
  "Hosting" may actually be the CDN edge, not the true backend host.
- **WHOIS** format varies a lot by TLD/registrar; some fields may be blank for privacy-
  protected or less common TLDs. Lookups always resolve to the registrable domain first
  (`www.dr.dk` → `dr.dk`), since registries don't hold records for subdomains.
- **BGP data** comes from [RIPEstat](https://stat.ripe.net) (no key required). Neighbour
  "power" is RIPEstat's own score for how central that ASN is in the observed paths — higher
  usually means a bigger transit provider. Relationship direction (upstream/downstream/peer)
  is inferred from routing data, not authoritative contracts, so treat it as a strong hint.
- **Associated Hosts** uses [crt.sh](https://crt.sh) (certificate transparency logs) — it's a
  free community-run service and is occasionally slow or briefly down (502s); Bogie fails
  soft with a clear message when that happens rather than breaking the rest of the report.
- **Carbon footprint** is a rough, clearly-labeled *estimate* based only on the HTML document's
  byte size (not images/scripts/styles) using a simplified Sustainable Web Design-style
  formula, plus a real green-hosting check via the Green Web Foundation. Treat it as a lower
  bound, not a measurement.
- **Open port scan** only checks a curated list of ~19 common ports with a short per-port
  timeout — it's a quick signal, not a full port scanner, and "filtered" just means no
  response came back in time (could be closed, could be a firewall dropping the probe).
- **Block detection** currently compares against Cloudflare's baseline/Security/Family DoH
  resolvers (Quad9 and CleanBrowsing's public endpoints weren't reliably reachable during
  testing and were left out rather than shipping something flaky).
- **DKIM** selectors can't be discovered — there's no DNS record that lists them. Bogie probes
  a handful of very common selector names (Google Workspace, Microsoft 365, Mailchimp, generic
  defaults); a domain can have valid DKIM under a selector we don't check and still show "none
  found" here.
- **Favicon hash** is computed to be byte-compatible with Shodan's `http.favicon.hash` search
  (verified against a real `mmh3` computation) — paste the hash straight into a Shodan search
  to find other infrastructure serving the identical icon. A match is a strong signal, not
  proof; plenty of legitimate software reuses the same default favicon.
- **Co-hosted domains** uses HackerTarget's free reverse-IP API, which is rate-limited per
  source IP per day. On large shared-hosting platforms (Cloudflare, big CDNs, etc.) a long
  neighbor list mostly reflects "many unrelated customers on the same edge," not a real link.
- **Typosquat scan** checks a bounded, curated set of ~60 permutations (omission, doubling,
  adjacent-key substitution, transposition, a handful of homoglyphs, hyphenation, common TLD
  swaps) — not an exhaustive list. A registered lookalike isn't automatically malicious; big
  brands often register their own defensive variants.
- **Case history** is stored locally as plain JSON under `data/casebook/` (gitignored) — one
  file per domain, capped at the last 50 snapshots. There's no cloud sync; back it up yourself
  if it matters to you.
- **SSL Labs grade** can take 1-3 minutes on a domain's first-ever scan; Bogie polls for up to
  45 seconds and returns whatever it has, with a note to check back. SSL Labs caches completed
  results for 24h server-side, so a follow-up click usually resolves instantly.
- **Screenshot** launches a headless copy of your system's installed Microsoft Edge (via
  Playwright's `msedge` channel) rather than bundling a separate Chromium download — so it
  requires Edge to be installed, but keeps `npm install` lightweight.
- **Threat feed check** uses OpenPhish's free community feed of currently-active phishing
  URLs — a point-in-time snapshot, not a comprehensive database. "Clean" means "not on this
  one free list right now," not "verified safe."

## Project structure

```
server.js                    Express entrypoint
src/lib/                      Core inspection logic (DNS, WHOIS, SSL, CDN, hosting, BGP,
                               cookies, robots.txt, security.txt, sitemap, page content,
                               DNSSEC, email auth, security headers, favicon hash, tracking
                               IDs, co-hosted domains, typosquat scan, case history/notes,
                               tech stack, SSL Labs grade, threat feed, screenshot,
                               associated hosts, archive history, ranking, carbon, ports,
                               blocklist, traceroute, geo)
src/routes/                   Express routes: /api/analyze, /api/traceroute, /api/footprint,
                               /api/notes, /api/typosquat, /api/ssllabs, /api/screenshot
public/                        Static frontend (vanilla HTML/CSS/JS + globe.gl/Three.js + cheerio server-side)
data/casebook/                 Local per-domain case history + notes (gitignored)
```

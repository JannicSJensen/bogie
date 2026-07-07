'use strict';

const state = { domain: null, data: null, globe: null, lastTraceroute: null, hasRunOnce: false };

const el = (id) => document.getElementById(id);
const escapeHtml = (s) =>
  String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// ---------- Tab switching ----------

document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.tab-panel').forEach((p) => (p.hidden = true));
    btn.classList.add('active');
    el(`tab-${btn.dataset.tab}`).hidden = false;
    if (btn.dataset.tab === 'traceroute') {
      setTimeout(() => {
        const globe = ensureGlobe();
        const wrap = el('globe-wrap');
        globe.width(wrap.clientWidth);
        globe.height(wrap.clientHeight);
      }, 30);
    }
  });
});

// ---------- Search ----------

el('search-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const raw = el('domain-input').value.trim();
  if (!raw) return;
  await runAnalysis(raw);
});

/**
 * Moves the search form from the big landing hero into the compact topbar
 * (a real DOM reparent, not a clone — event listeners stay attached), and
 * reveals the topbar/tabs layout the user already knows. Runs once, the
 * first time an analysis succeeds; after that we're in "app mode" for the
 * rest of the session.
 */
function transitionToAppLayout() {
  if (state.hasRunOnce) return;
  state.hasRunOnce = true;
  el('topbar-search-slot').appendChild(el('search-form'));
  el('landing-hero').hidden = true;
  el('topbar').hidden = false;
}

async function runAnalysis(rawDomain) {
  setLoading(true);
  hideError();
  el('tabs').hidden = true;

  try {
    const res = await fetch(`/api/analyze?domain=${encodeURIComponent(rawDomain)}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Analysis failed');

    state.domain = data.domain;
    state.data = data;
    transitionToAppLayout();
    el('tabs').hidden = false;
    resetTracerouteTab();
    resetFootprintTab();
    resetPivotTab();
    resetScreenshotTab();
    renderOverview(data);
    renderDns(data.dns);
    renderCdn(data.cdn);
    renderHosting(data.hosting);
    renderBgp(data.bgp);
    renderPivot(data);
    renderSsl(data.ssl);
    renderSecurity(data);
    renderContent(data);
    renderHeaders(data.site);
    renderWhois(data.whois);
    renderCaseLog(data);
    showActiveTab();

    // Footprint and Traceroute are the two slow, on-demand checks (crt.sh,
    // Wayback, and a live tracert/traceroute can each take up to a minute).
    // Kick them off automatically in the background so both tabs are
    // populated by the time the user clicks over, but don't await them here
    // — the main case file above should never wait on these.
    runFootprint();
    runTraceroute();
  } catch (err) {
    showError(err.message);
  } finally {
    setLoading(false);
  }
}

function setLoading(isLoading) {
  el('loading').hidden = !isLoading;
  el('inspect-btn').disabled = isLoading;
  if (isLoading) {
    document.querySelectorAll('.tab-panel').forEach((p) => (p.hidden = true));
  }
}

function showActiveTab() {
  const activeBtn = document.querySelector('.tab-btn.active') || document.querySelector('.tab-btn');
  document.querySelectorAll('.tab-panel').forEach((p) => (p.hidden = true));
  if (activeBtn) el(`tab-${activeBtn.dataset.tab}`).hidden = false;
}

function showError(msg) {
  const banner = el('error-banner');
  banner.textContent = msg;
  banner.hidden = false;
}
function hideError() {
  el('error-banner').hidden = true;
}

// ---------- Overview ----------

function badgeFor(ok, textGood, textBad) {
  return ok ? `<span class="badge good">${textGood}</span>` : `<span class="badge bad">${textBad}</span>`;
}

/**
 * Synthesizes a plain-English "executive summary" verdict from everything
 * we already fetched for this domain — a deterministic rules pass over the
 * aggregated /api/analyze response, not a live model call. Returns a risk
 * rating plus short strengths/concerns lists and a one-paragraph narrative.
 */
function buildExecutiveSummary(data) {
  const { site, ssl, securityHeaders, dnssec, emailAuth, cdn, bgp, whois, cookies } = data;
  const strengths = [];
  const concerns = [];
  let riskPoints = 0;

  if (site && !site.error && site.protocol === 'https') {
    strengths.push('Serves over HTTPS');
  } else {
    concerns.push('Not serving over HTTPS');
    riskPoints += 2;
  }

  if (ssl && ssl.supported) {
    if (ssl.isExpired) {
      concerns.push('TLS certificate has expired');
      riskPoints += 3;
    } else if (ssl.daysRemaining < 14) {
      concerns.push(`TLS certificate expires in ${ssl.daysRemaining} day(s)`);
      riskPoints += 1;
    } else {
      strengths.push(`Valid TLS certificate (${ssl.daysRemaining}d remaining)`);
    }
    if (!ssl.trustedChain) {
      concerns.push('TLS certificate chain is not trusted');
      riskPoints += 2;
    }
  } else {
    concerns.push('No TLS certificate presented');
    riskPoints += 2;
  }

  if (securityHeaders && securityHeaders.total) {
    const { score, total } = securityHeaders;
    if (score === total) strengths.push('All recommended HTTP security headers present');
    else if (score <= total / 2) {
      concerns.push(`Only ${score} of ${total} recommended security headers present`);
      riskPoints += 2;
    } else {
      concerns.push(`${total - score} recommended security header(s) missing`);
      riskPoints += 1;
    }
  }

  if (dnssec && !dnssec.error) {
    if (dnssec.validated) strengths.push('DNSSEC signed and validated');
    else {
      concerns.push('DNSSEC not enabled');
      riskPoints += 1;
    }
  }

  if (emailAuth) {
    if (emailAuth.spf && emailAuth.dmarc) strengths.push('SPF and DMARC configured for email');
    else {
      concerns.push('Missing SPF and/or DMARC — email spoofing risk');
      riskPoints += 1;
    }
  }

  if (cdn && cdn.detected) {
    strengths.push(`Fronted by ${cdn.providers.map((p) => p.name).join(', ')}`);
  }

  if (bgp && bgp.rpki) {
    if (bgp.rpki.status === 'valid') strengths.push('Route covered by a valid RPKI ROA');
    else if (bgp.rpki.status === 'invalid') {
      concerns.push('Route fails RPKI validation');
      riskPoints += 2;
    }
  }

  if (whois && whois.expiryDate) {
    const daysToExpiry = (new Date(whois.expiryDate) - Date.now()) / 86400000;
    if (Number.isFinite(daysToExpiry) && daysToExpiry < 30) {
      concerns.push(`Domain registration expires in ~${Math.max(0, Math.round(daysToExpiry))} day(s)`);
      riskPoints += 2;
    }
  }

  if (cookies && cookies.length) {
    const insecure = cookies.filter((c) => !c.secure);
    if (insecure.length) {
      concerns.push(`${insecure.length} cookie(s) missing the Secure flag`);
      riskPoints += 1;
    }
  }

  let rating;
  if (riskPoints === 0) rating = { label: 'Clean', badge: 'good' };
  else if (riskPoints <= 3) rating = { label: 'Mostly Clean', badge: 'good' };
  else if (riskPoints <= 6) rating = { label: 'Some Red Flags', badge: 'warn' };
  else rating = { label: 'Trouble', badge: 'bad' };

  const domain = state.domain;
  const openingByRating = {
    Clean: `Ran the numbers on ${domain}. Nothing sticks out.`,
    'Mostly Clean': `Ran the numbers on ${domain}. Mostly straight, a couple of loose threads.`,
    'Some Red Flags': `Ran the numbers on ${domain}. A few things don't add up.`,
    Trouble: `Ran the numbers on ${domain}. This one's got a record.`,
  };
  const narrative = `${openingByRating[rating.label]} ${strengths.length} thing${strengths.length === 1 ? '' : 's'} in its favor, ${concerns.length} thing${concerns.length === 1 ? '' : 's'} worth a second look.`;

  return { rating, strengths, concerns, narrative, riskPoints };
}

function renderExecutiveSummary(data) {
  const summary = buildExecutiveSummary(data);

  return `
    <div class="card exec-summary">
      <div class="exec-summary-header">
        <h3>Executive Summary</h3>
        <span class="badge ${summary.rating.badge} exec-rating">${escapeHtml(summary.rating.label)}</span>
      </div>
      <p class="exec-narrative">${escapeHtml(summary.narrative)}</p>
      <div class="grid">
        <div>
          <span class="label" style="font-family:var(--type); font-size:11px; text-transform:uppercase; color:var(--muted);">In its favor</span>
          <ul class="evidence-list" style="margin-top:8px;">
            ${summary.strengths.length ? summary.strengths.map((s) => `<li>&#10003; ${escapeHtml(s)}</li>`).join('') : '<li class="muted">Nothing notable.</li>'}
          </ul>
        </div>
        <div>
          <span class="label" style="font-family:var(--type); font-size:11px; text-transform:uppercase; color:var(--muted);">Worth a second look</span>
          <ul class="evidence-list" style="margin-top:8px;">
            ${summary.concerns.length ? summary.concerns.map((s) => `<li>&#33; ${escapeHtml(s)}</li>`).join('') : '<li class="muted">Nothing notable.</li>'}
          </ul>
        </div>
      </div>
    </div>
  `;
}

function renderOverview(data) {
  const { site, ssl, cdn, hosting, dns, whois } = data;
  const httpsOk = site && !site.error && site.protocol === 'https' && site.status < 400;
  const cdnBadge = cdn && cdn.detected
    ? `<span class="badge good">${cdn.providers.map((p) => escapeHtml(p.name)).join(', ')}</span>`
    : `<span class="badge neutral">None detected</span>`;
  const sslBadge = ssl && ssl.supported
    ? ssl.isExpired
      ? `<span class="badge bad">Expired</span>`
      : ssl.daysRemaining < 14
      ? `<span class="badge warn">${ssl.daysRemaining}d left</span>`
      : `<span class="badge good">Valid, ${ssl.daysRemaining}d left</span>`
    : `<span class="badge bad">Not available</span>`;

  el('tab-overview').innerHTML = `
    ${renderExecutiveSummary(data)}
    <div class="card">
      <h3>The Lowdown</h3>
      <div class="grid">
        <div class="stat"><span class="label">Domain</span><span class="value">${escapeHtml(state.domain)}</span></div>
        <div class="stat"><span class="label">Resolved IP</span><span class="value mono">${escapeHtml(hosting?.ip || dns?.A?.[0] || '—')}</span></div>
        <div class="stat"><span class="label">Hosting / ISP</span><span class="value">${escapeHtml(hosting?.org || hosting?.isp || hosting?.error || '—')}</span></div>
        <div class="stat"><span class="label">Location</span><span class="value">${escapeHtml([hosting?.city, hosting?.country].filter(Boolean).join(', ') || '—')}</span></div>
        <div class="stat"><span class="label">HTTP Status</span><span class="value">${site?.error ? 'Unreachable' : `${site.status} ${escapeHtml(site.statusText || '')}`}</span></div>
        <div class="stat"><span class="label">Response time</span><span class="value">${site?.elapsedMs != null ? `${site.elapsedMs} ms` : '—'}</span></div>
        <div class="stat"><span class="label">HTTPS</span><span class="value">${badgeFor(httpsOk, 'Enabled', site?.error ? 'Unreachable' : 'Not used')}</span></div>
        <div class="stat"><span class="label">TLS Certificate</span><span class="value">${sslBadge}</span></div>
        <div class="stat"><span class="label">CDN</span><span class="value">${cdnBadge}</span></div>
        <div class="stat"><span class="label">Registrar</span><span class="value">${escapeHtml(whois?.registrar || '—')}</span></div>
      </div>
    </div>
    <div class="card">
      <h3>Notes from the Field</h3>
      <ul class="evidence-list">
        <li>DNS A records: ${(dns?.A || []).map(escapeHtml).join(', ') || 'none'}</li>
        <li>Name servers: ${(dns?.NS || []).map(escapeHtml).join(', ') || 'none'}</li>
        <li>Mail exchangers: ${(dns?.MX || []).map((m) => escapeHtml(`${m.exchange} (priority ${m.priority})`)).join(', ') || 'none'}</li>
        <li>Domain expires: ${escapeHtml(whois?.expiryDate || 'unknown')}</li>
      </ul>
    </div>
  `;
}

// ---------- DNS ----------

function renderDns(dns) {
  if (!dns || dns.error) {
    el('tab-dns').innerHTML = `<div class="card"><p class="muted">Could not fetch DNS records: ${escapeHtml(dns?.error || 'unknown error')}</p></div>`;
    return;
  }

  const section = (title, rows) => `
    <div class="card">
      <h3>${title}</h3>
      ${rows.length ? `<div class="pill-row">${rows.map((r) => `<span class="pill mono">${escapeHtml(r)}</span>`).join('')}</div>` : '<p class="muted">No records found</p>'}
    </div>`;

  el('tab-dns').innerHTML = [
    section('A (IPv4)', dns.A || []),
    section('AAAA (IPv6)', dns.AAAA || []),
    section('CNAME', dns.CNAME || []),
    section('MX', (dns.MX || []).map((m) => `${m.exchange} (priority ${m.priority})`)),
    section('NS', dns.NS || []),
    section('TXT', dns.TXT || []),
    section('CAA', (dns.CAA || []).map((c) => `${c.critical ? 'critical ' : ''}${c.iodef || c.issue || c.issuewild || JSON.stringify(c)}`)),
    section('Reverse DNS (PTR)', dns.PTR || []),
  ].join('');
}

// ---------- CDN ----------

function renderCdn(cdn) {
  if (!cdn || cdn.error) {
    el('tab-cdn').innerHTML = `<div class="card"><p class="muted">CDN detection failed: ${escapeHtml(cdn?.error || 'unknown error')}</p></div>`;
    return;
  }

  const providersHtml = cdn.detected
    ? cdn.providers
        .map(
          (p) => `
      <div class="card">
        <h3>${escapeHtml(p.name)}</h3>
        <ul class="evidence-list">
          ${p.evidence
            .map((e) =>
              e.type === 'header'
                ? `<li>Header <code>${escapeHtml(e.header)}</code> = <code>${escapeHtml(e.value)}</code></li>`
                : `<li>CNAME chain includes <code>${escapeHtml(e.value)}</code></li>`
            )
            .join('')}
        </ul>
      </div>`
        )
        .join('')
    : `<div class="card"><p class="muted">No known CDN signature matched. The site may be served directly from its origin, or use a CDN not yet in our signature list.</p></div>`;

  const chainHtml = cdn.cnameChain && cdn.cnameChain.length
    ? `<div class="card"><h3>CNAME chain</h3><div class="pill-row">${cdn.cnameChain.map((c) => `<span class="pill mono">${escapeHtml(c)}</span>`).join('')}</div></div>`
    : '';

  el('tab-cdn').innerHTML = `
    <div class="card">
      <h3>Detection result</h3>
      <p>${cdn.detected ? `<span class="badge good">CDN detected</span>` : `<span class="badge neutral">No CDN detected</span>`}</p>
    </div>
    ${providersHtml}
    ${chainHtml}
  `;
}

// ---------- Hosting ----------

// ---------- BGP ----------

function rpkiBadge(status) {
  if (status === 'valid') return '<span class="badge good">Valid</span>';
  if (status === 'invalid') return '<span class="badge bad">Invalid</span>';
  return `<span class="badge neutral">${escapeHtml(status || 'Unknown')}</span>`;
}

function renderBgp(bgp) {
  if (!bgp || bgp.error) {
    el('tab-bgp').innerHTML = `<div class="card"><p class="muted">BGP lookup failed: ${escapeHtml(bgp?.error || 'unknown error')}</p></div>`;
    return;
  }

  const related = (bgp.relatedPrefixes || []).filter((p) => p !== bgp.prefix);
  const neighbourRows = (bgp.neighbours || [])
    .map(
      (n) => `<tr>
        <td class="mono">AS${n.asn}</td>
        <td>${escapeHtml(n.relationship)}</td>
        <td>${n.v4Peers ?? '—'}</td>
        <td>${n.v6Peers ?? '—'}</td>
        <td>${n.power ?? '—'}</td>
      </tr>`
    )
    .join('');

  el('tab-bgp').innerHTML = `
    <div class="card">
      <h3>Route Announcement</h3>
      <div class="grid">
        <div class="stat"><span class="label">Origin ASN</span><span class="value mono">AS${escapeHtml(bgp.asn)}</span></div>
        <div class="stat"><span class="label">AS Holder</span><span class="value">${escapeHtml(bgp.holder || '—')}</span></div>
        <div class="stat"><span class="label">Announced Prefix</span><span class="value mono">${escapeHtml(bgp.prefix)}</span></div>
        <div class="stat"><span class="label">Announced?</span><span class="value">${bgp.announced ? '<span class="badge good">Yes</span>' : '<span class="badge bad">No</span>'}</span></div>
        <div class="stat"><span class="label">Prefix RIR</span><span class="value">${escapeHtml(bgp.prefixRir || '—')}</span></div>
        <div class="stat"><span class="label">ASN RIR</span><span class="value">${escapeHtml(bgp.asRir || '—')}</span></div>
      </div>
      <p class="muted" style="margin-top:14px;">
        <a href="${escapeHtml(bgp.ripeStatUrl)}" target="_blank" rel="noopener" style="color:var(--accent);">Full route history on RIPEstat &rarr;</a>
      </p>
    </div>

    <div class="card">
      <h3>RPKI Validation</h3>
      <p>${rpkiBadge(bgp.rpki?.status)}</p>
      ${
        bgp.rpki && bgp.rpki.roas.length
          ? `<ul class="evidence-list">${bgp.rpki.roas
              .map((r) => `<li>ROA: AS${r.origin} may announce <code>${escapeHtml(r.prefix)}</code> up to /${r.max_length} &mdash; ${escapeHtml(r.validity)}</li>`)
              .join('')}</ul>`
          : '<p class="muted">No ROAs found for this route.</p>'
      }
    </div>

    ${
      related.length
        ? `<div class="card">
      <h3>Related Prefixes</h3>
      <div class="pill-row">${related.map((p) => `<span class="pill mono">${escapeHtml(p)}</span>`).join('')}</div>
    </div>`
        : ''
    }

    <div class="card">
      <h3>BGP Neighbours</h3>
      ${
        bgp.neighbourCounts
          ? `<p class="muted" style="margin-bottom:12px;">${bgp.neighbourCounts.left} upstream &middot; ${bgp.neighbourCounts.right} downstream &middot; ${bgp.neighbourCounts.uncertain} peers of uncertain direction (observed via RIS route collectors)</p>`
          : ''
      }
      ${
        neighbourRows
          ? `<table>
        <thead><tr><th>Neighbour</th><th>Relationship</th><th>v4 Peers</th><th>v6 Peers</th><th>Power</th></tr></thead>
        <tbody>${neighbourRows}</tbody>
      </table>`
          : '<p class="muted">No neighbour data available.</p>'
      }
    </div>
  `;
}

function renderHosting(hosting) {
  if (!hosting || hosting.error) {
    el('tab-hosting').innerHTML = `<div class="card"><p class="muted">Hosting lookup failed: ${escapeHtml(hosting?.error || 'unknown error')}</p></div>`;
    return;
  }

  el('tab-hosting').innerHTML = `
    <div class="card">
      <h3>Origin server</h3>
      <div class="grid">
        <div class="stat"><span class="label">IP address</span><span class="value mono">${escapeHtml(hosting.ip)}</span></div>
        <div class="stat"><span class="label">Organization</span><span class="value">${escapeHtml(hosting.org || '—')}</span></div>
        <div class="stat"><span class="label">ISP</span><span class="value">${escapeHtml(hosting.isp || '—')}</span></div>
        <div class="stat"><span class="label">ASN</span><span class="value mono">${escapeHtml(hosting.asn || '—')}</span></div>
        <div class="stat"><span class="label">Country</span><span class="value">${escapeHtml(hosting.country || '—')}</span></div>
        <div class="stat"><span class="label">Region / City</span><span class="value">${escapeHtml([hosting.region, hosting.city].filter(Boolean).join(', ') || '—')}</span></div>
      </div>
      <p class="muted" style="margin-top:14px;">Note: if this site sits behind a CDN or reverse proxy, this may show the edge/proxy location rather than the true origin server.</p>
    </div>
  `;
}

// ---------- SSL ----------

function renderSsl(ssl) {
  if (!ssl || !ssl.supported) {
    el('ssl-basic-results').innerHTML = `<div class="card"><p class="muted">No TLS certificate available: ${escapeHtml(ssl?.error || 'site does not serve HTTPS')}</p></div>`;
    return;
  }

  const statusBadge = ssl.isExpired
    ? '<span class="badge bad">Expired</span>'
    : ssl.isNotYetValid
    ? '<span class="badge warn">Not yet valid</span>'
    : ssl.daysRemaining < 14
    ? `<span class="badge warn">Expiring in ${ssl.daysRemaining} days</span>`
    : `<span class="badge good">Valid (${ssl.daysRemaining} days remaining)</span>`;

  el('ssl-basic-results').innerHTML = `
    <div class="card">
      <h3>Certificate</h3>
      <div class="grid">
        <div class="stat"><span class="label">Status</span><span class="value">${statusBadge}</span></div>
        <div class="stat"><span class="label">Protocol</span><span class="value mono">${escapeHtml(ssl.protocol || '—')}</span></div>
        <div class="stat"><span class="label">Cipher</span><span class="value mono">${escapeHtml(ssl.cipher || '—')}</span></div>
        <div class="stat"><span class="label">Trusted chain</span><span class="value">${badgeFor(ssl.trustedChain, 'Trusted', 'Untrusted')}</span></div>
        <div class="stat"><span class="label">Subject (CN)</span><span class="value">${escapeHtml(ssl.subject?.CN || '—')}</span></div>
        <div class="stat"><span class="label">Issuer</span><span class="value">${escapeHtml(ssl.issuer?.O || ssl.issuer?.CN || '—')}</span></div>
        <div class="stat"><span class="label">Valid from</span><span class="value">${escapeHtml(ssl.validFrom)}</span></div>
        <div class="stat"><span class="label">Valid to</span><span class="value">${escapeHtml(ssl.validTo)}</span></div>
      </div>
      ${ssl.authorizationError ? `<p class="muted" style="margin-top:12px;">Chain warning: ${escapeHtml(ssl.authorizationError)}</p>` : ''}
    </div>
    <div class="card">
      <h3>Subject alternative names</h3>
      <div class="pill-row">${(ssl.altNames || []).map((n) => `<span class="pill mono">${escapeHtml(n)}</span>`).join('') || '<span class="muted">None</span>'}</div>
    </div>
  `;
}

async function runSslLabs() {
  if (!state.domain) return;
  const requestedDomain = state.domain;
  const btn = el('run-ssllabs');
  const status = el('ssllabs-status');
  btn.disabled = true;
  status.textContent = 'Kicking off the full battery of TLS tests… first-ever scans can take a couple of minutes.';
  el('ssllabs-results').innerHTML = '';

  try {
    const res = await fetch(`/api/ssllabs?domain=${encodeURIComponent(requestedDomain)}`);
    const data = await res.json();
    if (state.domain !== requestedDomain) return;
    if (data.error) throw new Error(data.error);

    const rows = (data.endpoints || [])
      .map(
        (e) => `<tr>
          <td class="mono">${escapeHtml(e.ipAddress)}</td>
          <td><span class="badge ${e.grade && e.grade.startsWith('A') ? 'good' : e.grade && e.grade.startsWith('B') ? 'warn' : 'bad'}">${escapeHtml(e.grade || e.statusMessage || 'Pending')}</span></td>
          <td>${e.hasWarnings ? '<span class="badge warn">Warnings</span>' : '<span class="badge good">Clean</span>'}</td>
          <td>${e.isExceptional ? '<span class="badge good">Exceptional</span>' : '—'}</td>
        </tr>`
      )
      .join('');

    status.textContent = data.complete ? 'Assessment complete.' : 'Still in progress — check back shortly.';
    el('ssllabs-results').innerHTML = `
      ${data.note ? `<p class="muted" style="margin-bottom:12px;">${escapeHtml(data.note)}</p>` : ''}
      <table><thead><tr><th>Endpoint</th><th>Grade</th><th>Warnings</th><th>Notes</th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="muted">No endpoint data yet.</td></tr>'}</tbody></table>
    `;
  } catch (err) {
    if (state.domain !== requestedDomain) return;
    status.textContent = '';
    el('ssllabs-results').innerHTML = `<p class="muted">${escapeHtml(err.message)}</p>`;
  } finally {
    if (state.domain === requestedDomain) btn.disabled = false;
  }
}

el('run-ssllabs').addEventListener('click', () => runSslLabs());

// ---------- Security ----------

function renderSecurity(data) {
  const { securityHeaders, dnssec, emailAuth, securityTxt } = data;

  const headerRows = (securityHeaders?.checks || [])
    .map(
      (c) => `<tr>
        <td>${escapeHtml(c.name)}</td>
        <td>${c.pass ? '<span class="badge good">Pass</span>' : '<span class="badge bad">Missing</span>'}</td>
        <td class="muted">${escapeHtml(c.detail)}</td>
      </tr>`
    )
    .join('');

  const dnssecBadge = !dnssec || dnssec.error
    ? `<span class="badge neutral">Unknown</span>`
    : dnssec.validated
    ? '<span class="badge good">Signed &amp; validated</span>'
    : dnssec.enabled
    ? '<span class="badge warn">Signed, not validated by resolver</span>'
    : '<span class="badge bad">Not signed</span>';

  const spf = emailAuth?.spf;
  const dmarc = emailAuth?.dmarc;
  const bimi = emailAuth?.bimi;
  const dkimFound = emailAuth?.dkim?.found || [];

  el('tab-security').innerHTML = `
    <div class="card">
      <h3>HTTP Security Headers</h3>
      <p class="muted" style="margin-bottom:12px;">${securityHeaders?.score ?? 0} of ${securityHeaders?.total ?? 0} recommended headers present</p>
      <table>
        <thead><tr><th>Header</th><th>Status</th><th>Notes</th></tr></thead>
        <tbody>${headerRows}</tbody>
      </table>
    </div>

    <div class="card">
      <h3>DNSSEC</h3>
      <p>${dnssecBadge}</p>
      ${dnssec && !dnssec.error ? `<p class="muted" style="margin-top:8px;">${dnssec.dnskeyCount} DNSKEY record(s), ${dnssec.dsCount} DS record(s) found.</p>` : ''}
    </div>

    <div class="card">
      <h3>Email Authentication</h3>
      <div class="grid">
        <div class="stat"><span class="label">SPF</span><span class="value">${spf ? '<span class="badge good">Present</span>' : '<span class="badge bad">Missing</span>'}</span></div>
        <div class="stat"><span class="label">DMARC</span><span class="value">${dmarc ? `<span class="badge good">${escapeHtml(dmarc.p || 'present')}</span>` : '<span class="badge bad">Missing</span>'}</span></div>
        <div class="stat"><span class="label">BIMI</span><span class="value">${bimi ? '<span class="badge good">Present</span>' : '<span class="badge neutral">Not set</span>'}</span></div>
        <div class="stat"><span class="label">DKIM (common selectors)</span><span class="value">${dkimFound.length ? `<span class="badge good">${dkimFound.length} found</span>` : '<span class="badge neutral">None of the common selectors matched</span>'}</span></div>
      </div>
      ${spf ? `<p class="muted mono" style="margin-top:12px; word-break:break-word;">${escapeHtml(spf.record)}</p>` : ''}
      ${dmarc ? `<p class="muted mono" style="margin-top:8px; word-break:break-word;">${escapeHtml(dmarc.record)}</p>` : ''}
      ${dkimFound.length ? `<div class="pill-row" style="margin-top:10px;">${dkimFound.map((d) => `<span class="pill mono">${escapeHtml(d.selector)}</span>`).join('')}</div>` : ''}
    </div>

    <div class="card">
      <h3>Security.txt</h3>
      ${
        securityTxt && securityTxt.found
          ? `<ul class="evidence-list">${Object.entries(securityTxt.fields)
              .map(([k, values]) => `<li>${escapeHtml(k)}: ${values.map(escapeHtml).join(', ')}</li>`)
              .join('')}</ul>`
          : '<p class="muted">No security.txt found at /.well-known/security.txt or /security.txt.</p>'
      }
    </div>
  `;
}

// ---------- Content (cookies, robots, sitemap, social tags, links) ----------

function renderContent(data) {
  const { cookies, robots, sitemap, pageContent, techStack } = data;

  const cookieRows = (cookies || [])
    .map(
      (c) => `<tr>
        <td class="mono">${escapeHtml(c.name)}</td>
        <td>${c.secure ? '<span class="badge good">Secure</span>' : '<span class="badge bad">Not Secure</span>'}</td>
        <td>${c.httpOnly ? '<span class="badge good">HttpOnly</span>' : '<span class="badge neutral">No HttpOnly</span>'}</td>
        <td>${c.sameSite ? escapeHtml(c.sameSite) : '<span class="muted">—</span>'}</td>
        <td>${c.session ? 'Session' : 'Persistent'}</td>
      </tr>`
    )
    .join('');

  const robotsGroups = (robots?.groups || [])
    .map(
      (g) => `<div style="margin-bottom:10px;">
        <span class="pill mono">${g.userAgents.map(escapeHtml).join(', ')}</span>
        <ul class="evidence-list">${g.rules.map((r) => `<li><code>${escapeHtml(r.type)}</code>: ${escapeHtml(r.value || '/')}</li>`).join('')}</ul>
      </div>`
    )
    .join('');

  const sitemapUrls = sitemap?.urls || [];
  const social = pageContent?.socialTags || {};
  const standardMeta = pageContent?.standardMeta || {};
  const internalLinks = pageContent?.links?.internal || [];
  const externalLinks = pageContent?.links?.external || [];

  el('tab-content').innerHTML = `
    <div class="card">
      <h3>Tech Stack</h3>
      ${
        techStack && techStack.matches.length
          ? Object.entries(techStack.byCategory)
              .map(
                ([category, names]) => `<div style="margin-bottom:10px;">
                  <span class="label" style="font-family:var(--type); font-size:11px; text-transform:uppercase; color:var(--muted);">${escapeHtml(category)}</span>
                  <div class="pill-row" style="margin-top:6px;">${names.map((n) => `<span class="pill mono">${escapeHtml(n)}</span>`).join('')}</div>
                </div>`
              )
              .join('')
          : '<p class="muted">No recognizable tech-stack fingerprints found in the page or headers.</p>'
      }
    </div>

    <div class="card">
      <h3>Cookies</h3>
      ${
        cookieRows
          ? `<table><thead><tr><th>Name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Type</th></tr></thead><tbody>${cookieRows}</tbody></table>`
          : '<p class="muted">No cookies set on the initial response.</p>'
      }
    </div>

    <div class="card">
      <h3>Robots.txt</h3>
      ${
        robots && robots.found
          ? `${robotsGroups}${robots.sitemaps.length ? `<p class="muted" style="margin-top:10px;">Sitemap(s): ${robots.sitemaps.map(escapeHtml).join(', ')}</p>` : ''}`
          : '<p class="muted">No robots.txt found.</p>'
      }
    </div>

    <div class="card">
      <h3>Sitemap</h3>
      ${
        sitemap && sitemap.found
          ? `<p class="muted" style="margin-bottom:10px;">${sitemap.isIndex ? `Sitemap index with ${sitemap.childSitemapCount} child sitemaps &mdash; showing a sample of ${sitemap.totalSampled} pages` : `${sitemap.totalSampled} pages listed`} &middot; <a href="${escapeHtml(sitemap.url)}" target="_blank" rel="noopener" style="color:var(--accent);">${escapeHtml(sitemap.url)}</a></p>
             <div class="pill-row">${sitemapUrls.slice(0, 20).map((u) => `<span class="pill mono">${escapeHtml(u)}</span>`).join('')}${sitemapUrls.length > 20 ? `<span class="pill">+${sitemapUrls.length - 20} more</span>` : ''}</div>`
          : '<p class="muted">No sitemap found.</p>'
      }
    </div>

    <div class="card">
      <h3>Social &amp; Meta Tags</h3>
      <div class="grid" style="margin-bottom:10px;">
        <div class="stat"><span class="label">Title</span><span class="value">${escapeHtml(pageContent?.title || '—')}</span></div>
        <div class="stat"><span class="label">Description</span><span class="value">${escapeHtml(standardMeta.description || '—')}</span></div>
      </div>
      ${
        Object.keys(social).length
          ? `<ul class="evidence-list">${Object.entries(social)
              .map(([k, v]) => `<li><code>${escapeHtml(k)}</code>: ${escapeHtml(v)}</li>`)
              .join('')}</ul>`
          : '<p class="muted">No Open Graph / Twitter Card tags found.</p>'
      }
    </div>

    <div class="card">
      <h3>Linked Pages</h3>
      <p class="muted" style="margin-bottom:10px;">${pageContent?.links?.internalCount ?? 0} internal &middot; ${pageContent?.links?.externalCount ?? 0} external links found on the page</p>
      <div class="grid">
        <div>
          <span class="label" style="font-family:var(--type); font-size:11px; text-transform:uppercase; color:var(--muted);">Internal (sample)</span>
          <div class="pill-row" style="margin-top:8px;">${internalLinks.slice(0, 15).map((l) => `<span class="pill mono">${escapeHtml(l.url)}</span>`).join('') || '<span class="muted">None</span>'}</div>
        </div>
        <div>
          <span class="label" style="font-family:var(--type); font-size:11px; text-transform:uppercase; color:var(--muted);">External (sample)</span>
          <div class="pill-row" style="margin-top:8px;">${externalLinks.slice(0, 15).map((l) => `<span class="pill mono">${escapeHtml(l.url)}</span>`).join('') || '<span class="muted">None</span>'}</div>
        </div>
      </div>
    </div>
  `;
}

// ---------- Headers ----------

function renderHeaders(site) {
  if (!site || site.error) {
    el('tab-headers').innerHTML = `<div class="card"><p class="muted">Could not fetch site: ${escapeHtml(site?.error || 'unknown error')}</p></div>`;
    return;
  }

  const rows = Object.entries(site.headers || {})
    .map(([k, v]) => `<tr><td class="mono">${escapeHtml(k)}</td><td class="mono">${escapeHtml(v)}</td></tr>`)
    .join('');

  const chainRows = (site.redirectChain || [])
    .map(
      (hop, i) => `<tr>
        <td>${i + 1}</td>
        <td><span class="badge neutral">${hop.status}</span></td>
        <td class="mono">${escapeHtml(hop.url)}</td>
        <td class="mono">${escapeHtml(hop.to)}</td>
      </tr>`
    )
    .join('');

  el('tab-headers').innerHTML = `
    <div class="card">
      <h3>Request</h3>
      <div class="grid">
        <div class="stat"><span class="label">Requested URL</span><span class="value mono">${escapeHtml(site.requestedUrl)}</span></div>
        <div class="stat"><span class="label">Final URL</span><span class="value mono">${escapeHtml(site.finalUrl)}</span></div>
        <div class="stat"><span class="label">Redirected</span><span class="value">${site.redirected ? `Yes (${site.redirectChain.length} hop${site.redirectChain.length === 1 ? '' : 's'})` : 'No'}</span></div>
        <div class="stat"><span class="label">Status</span><span class="value">${site.status} ${escapeHtml(site.statusText || '')}</span></div>
        <div class="stat"><span class="label">Response time</span><span class="value">${site.elapsedMs} ms</span></div>
      </div>
    </div>
    ${
      chainRows
        ? `<div class="card">
      <h3>Redirect Chain</h3>
      <table><thead><tr><th>Hop</th><th>Status</th><th>From</th><th>To</th></tr></thead><tbody>${chainRows}</tbody></table>
    </div>`
        : ''
    }
    <div class="card">
      <h3>Response headers</h3>
      <table><thead><tr><th>Header</th><th>Value</th></tr></thead><tbody>${rows}</tbody></table>
    </div>  `;
}

// ---------- WHOIS ----------

function renderWhois(whois) {
  if (!whois || whois.error) {
    el('tab-whois').innerHTML = `<div class="card"><p class="muted">WHOIS lookup failed: ${escapeHtml(whois?.error || 'unknown error')}</p></div>`;
    return;
  }

  const ns = Array.isArray(whois.nameServers) ? whois.nameServers : [whois.nameServers].filter(Boolean);
  const status = Array.isArray(whois.status) ? whois.status : [whois.status].filter(Boolean);
  const queriedNote =
    whois.queriedDomain && whois.queriedDomain !== state.domain
      ? `<p class="muted" style="margin-bottom:14px;">WHOIS only keeps records on the registrable domain, so this is the file for <code>${escapeHtml(whois.queriedDomain)}</code>, not the subdomain you searched.</p>`
      : '';

  el('tab-whois').innerHTML = `
    ${queriedNote}
    <div class="card">
      <h3>Registration</h3>
      <div class="grid">
        <div class="stat"><span class="label">Registrar</span><span class="value">${escapeHtml(whois.registrar || '—')}</span></div>
        <div class="stat"><span class="label">Created</span><span class="value">${escapeHtml(whois.createdDate || '—')}</span></div>
        <div class="stat"><span class="label">Last updated</span><span class="value">${escapeHtml(whois.updatedDate || '—')}</span></div>
        <div class="stat"><span class="label">Expires</span><span class="value">${escapeHtml(whois.expiryDate || '—')}</span></div>
      </div>
    </div>
    <div class="card">
      <h3>Name servers</h3>
      <div class="pill-row">${ns.map((n) => `<span class="pill mono">${escapeHtml(n)}</span>`).join('') || '<span class="muted">None</span>'}</div>
    </div>
    <div class="card">
      <h3>Domain status</h3>
      <div class="pill-row">${status.map((s) => `<span class="pill">${escapeHtml(s)}</span>`).join('') || '<span class="muted">None</span>'}</div>
    </div>
  `;
}

// ---------- Pivot (favicon hash, tracking IDs, co-hosted, typosquat) ----------

function resetPivotTab() {
  el('typosquat-status').textContent = '';
  el('typosquat-results').innerHTML = '';
}

function renderPivot(data) {
  const { favicon, trackingIds, coHosted } = data;

  const faviconCard = favicon && favicon.found
    ? `<div class="card">
        <h3>Favicon Hash</h3>
        <div class="grid">
          <div class="stat"><span class="label">mmh3 Hash</span><span class="value mono">${favicon.mmh3Hash}</span></div>
          <div class="stat"><span class="label">Favicon Size</span><span class="value">${favicon.byteLength} bytes</span></div>
        </div>
        <p class="muted" style="margin-top:12px;">Same hash, different domain, usually means the same operator or template/kit. <a href="${escapeHtml(favicon.shodanUrl)}" target="_blank" rel="noopener" style="color:var(--accent);">Search this hash on Shodan &rarr;</a></p>
      </div>`
    : `<div class="card"><h3>Favicon Hash</h3><p class="muted">No favicon found (${escapeHtml(favicon?.error || 'unreachable')}).</p></div>`;

  const trackingCard = trackingIds && trackingIds.length
    ? `<div class="card">
        <h3>Shared Tracking IDs</h3>
        <p class="muted" style="margin-bottom:10px;">The same ID showing up on another "unrelated" site is one of the strongest signals they share an owner.</p>
        <ul class="evidence-list">${trackingIds.map((t) => `<li>${escapeHtml(t.label)}: ${t.values.map((v) => `<code>${escapeHtml(v)}</code>`).join(', ')}</li>`).join('')}</ul>
      </div>`
    : `<div class="card"><h3>Shared Tracking IDs</h3><p class="muted">No recognizable analytics/tracking IDs found in the page.</p></div>`;

  const coHostedCard = coHosted && coHosted.found
    ? `<div class="card">
        <h3>Co-Hosted Domains</h3>
        <p class="muted" style="margin-bottom:10px;">${coHosted.count} domain(s) sharing IP <code>${escapeHtml(coHosted.ip)}</code>. On big shared hosts this can just mean unrelated neighbors &mdash; on a dedicated/small host it's a much stronger link.</p>
        <div class="pill-row">${coHosted.domains.slice(0, 40).map((d) => `<span class="pill mono">${escapeHtml(d)}</span>`).join('')}${coHosted.domains.length > 40 ? `<span class="pill">+${coHosted.domains.length - 40} more</span>` : ''}</div>
      </div>`
    : `<div class="card"><h3>Co-Hosted Domains</h3><p class="muted">${escapeHtml(coHosted?.error || 'No co-hosted domains found.')}</p></div>`;

  el('pivot-results').innerHTML = `${faviconCard}${trackingCard}${coHostedCard}`;
}

async function runTyposquat() {
  if (!state.domain) return;
  const requestedDomain = state.domain;
  const btn = el('run-typosquat');
  const status = el('typosquat-status');
  btn.disabled = true;
  status.textContent = 'Checking lookalike domains… this runs a batch of DNS lookups, give it a moment.';
  el('typosquat-results').innerHTML = '';

  try {
    const res = await fetch(`/api/typosquat?domain=${encodeURIComponent(requestedDomain)}`);
    const data = await res.json();
    if (state.domain !== requestedDomain) return;
    if (!res.ok || data.error) throw new Error(data.error || 'Typosquat scan failed');

    status.textContent = `Checked ${data.checked} candidates &middot; ${data.registered.length} registered`;
    el('typosquat-results').innerHTML = `
      <div class="card">
        <h3>Lookalike Domains</h3>
        ${
          data.registered.length
            ? `<p class="muted" style="margin-bottom:10px;">These lookalikes of <code>${escapeHtml(data.domain)}</code> are actually registered. Some may be the brand's own defensive registrations; others may not be.</p>
               <div class="pill-row">${data.registered.map((d) => `<span class="pill mono">${escapeHtml(d)}</span>`).join('')}</div>`
            : '<p class="muted">None of the checked lookalike candidates are registered.</p>'
        }
      </div>
    `;
  } catch (err) {
    if (state.domain !== requestedDomain) return;
    status.textContent = '';
    el('typosquat-results').innerHTML = `<div class="card"><p class="muted">${escapeHtml(err.message)}</p></div>`;
  } finally {
    if (state.domain === requestedDomain) btn.disabled = false;
  }
}

el('run-typosquat').addEventListener('click', () => runTyposquat());

// ---------- Case Log (history diff + investigator notes) ----------

function renderCaseLog(data) {
  const { history, notes } = data;

  const changeRows = (history?.changes || [])
    .map(
      (c) => `<tr>
        <td>${escapeHtml(c.field)}</td>
        <td class="mono">${escapeHtml(JSON.stringify(c.before))}</td>
        <td class="mono">${escapeHtml(JSON.stringify(c.after))}</td>
      </tr>`
    )
    .join('');

  const historyCard = !history || history.error
    ? `<div class="card"><h3>Case History</h3><p class="muted">${escapeHtml(history?.error || 'No history available.')}</p></div>`
    : `<div class="card">
        <h3>Case History</h3>
        <div class="grid" style="margin-bottom:12px;">
          <div class="stat"><span class="label">First Investigated</span><span class="value">${escapeHtml(history.firstSeen)}</span></div>
          <div class="stat"><span class="label">Times Investigated</span><span class="value">${history.timesInvestigated}</span></div>
        </div>
        ${
          history.isFirstRun
            ? '<p class="muted">This is the first time Bogie has looked into this domain &mdash; nothing to compare against yet. Come back later and it\'ll flag anything that changed.</p>'
            : changeRows
            ? `<p class="muted" style="margin-bottom:10px;">Changed since the last look (${escapeHtml(history.previousSnapshotAt)}):</p>
               <table><thead><tr><th>Field</th><th>Before</th><th>After</th></tr></thead><tbody>${changeRows}</tbody></table>`
            : `<p class="muted">Nothing's changed since the last time we looked (${escapeHtml(history.previousSnapshotAt)}).</p>`
        }
      </div>`;

  const notesRows = (notes || [])
    .slice()
    .reverse()
    .map(
      (n) => `<div class="note-row" data-note-id="${escapeHtml(n.id)}">
        <div class="note-text">${escapeHtml(n.text)}</div>
        <div class="note-meta">
          <span class="muted">${escapeHtml(n.at)}</span>
          <button class="note-delete" data-note-id="${escapeHtml(n.id)}" title="Delete note">&times;</button>
        </div>
      </div>`
    )
    .join('');

  el('tab-caselog').innerHTML = `
    ${historyCard}
    <div class="card">
      <h3>Investigator's Notes</h3>
      <form id="note-form" class="note-form">
        <textarea id="note-input" placeholder="Jot down what you found, a hunch, a follow-up..." rows="3"></textarea>
        <button type="submit" class="secondary-btn">Pin to the Case</button>
      </form>
      <div class="note-list">${notesRows || '<p class="muted">No notes yet.</p>'}</div>
    </div>
  `;
}

// Notes are re-rendered on every search, so the form/delete buttons are
// bound via event delegation on the (stable) tab container rather than
// direct listeners, which would otherwise be lost each time the innerHTML
// above gets replaced.
el('tab-caselog').addEventListener('submit', async (e) => {
  if (e.target.id !== 'note-form') return;
  e.preventDefault();
  if (!state.domain) return;

  const textarea = el('note-input');
  const text = textarea.value.trim();
  if (!text) return;

  try {
    const res = await fetch('/api/notes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: state.domain, text }),
    });
    const data = await res.json();
    if (!res.ok || data.error) throw new Error(data.error || 'Could not save note');

    const notesRes = await fetch(`/api/notes?domain=${encodeURIComponent(state.domain)}`);
    const notesData = await notesRes.json();
    renderCaseLog({ ...state.data, notes: notesData.notes });
  } catch (err) {
    showError(err.message);
  }
});

el('tab-caselog').addEventListener('click', async (e) => {
  const btn = e.target.closest('.note-delete');
  if (!btn || !state.domain) return;

  try {
    const res = await fetch('/api/notes', {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: state.domain, noteId: btn.dataset.noteId }),
    });
    const data = await res.json();
    if (!res.ok || data.error) throw new Error(data.error || 'Could not delete note');

    const notesRes = await fetch(`/api/notes?domain=${encodeURIComponent(state.domain)}`);
    const notesData = await notesRes.json();
    renderCaseLog({ ...state.data, notes: notesData.notes });
  } catch (err) {
    showError(err.message);
  }
});

// ---------- Screenshot ----------

function resetScreenshotTab() {
  el('screenshot-status').textContent = '';
  el('screenshot-results').innerHTML = '';
}

async function runScreenshot() {
  if (!state.domain) return;
  const requestedDomain = state.domain;
  const btn = el('run-screenshot');
  const status = el('screenshot-status');
  btn.disabled = true;
  status.textContent = 'Setting up the camera… launching a headless browser to grab the shot.';
  el('screenshot-results').innerHTML = '';

  try {
    const res = await fetch(`/api/screenshot?domain=${encodeURIComponent(requestedDomain)}`);
    const data = await res.json();
    if (state.domain !== requestedDomain) return;
    if (!data.captured) throw new Error(data.error || 'Could not capture a screenshot');

    status.textContent = `Captured ${escapeHtml(data.finalUrl)} at ${escapeHtml(data.capturedAt)}`;
    el('screenshot-results').innerHTML = `
      <div class="card">
        <h3>What the Place Looks Like</h3>
        <img src="${data.dataUrl}" alt="Screenshot of ${escapeHtml(requestedDomain)}" style="width:100%; border-radius:var(--radius); border:1px solid var(--border);" />
      </div>
    `;
  } catch (err) {
    if (state.domain !== requestedDomain) return;
    status.textContent = '';
    el('screenshot-results').innerHTML = `<div class="card"><p class="muted">${escapeHtml(err.message)}</p></div>`;
  } finally {
    if (state.domain === requestedDomain) btn.disabled = false;
  }
}

el('run-screenshot').addEventListener('click', () => runScreenshot());

// ---------- Footprint (on-demand, moderate-tier checks) ----------

function resetFootprintTab() {
  el('footprint-status').textContent = '';
  el('footprint-results').innerHTML = '';
}

async function runFootprint() {
  if (!state.domain) return;
  const requestedDomain = state.domain;
  const btn = el('run-footprint');
  const status = el('footprint-status');
  btn.disabled = true;
  status.textContent = 'Pulling the file… crt.sh and the Wayback Machine can be slow, give it a minute.';
  el('footprint-results').innerHTML = '';

  try {
    const bodyBytes = state.data?.site?.bodyBytes || '';
    const res = await fetch(`/api/footprint?domain=${encodeURIComponent(requestedDomain)}&bodyBytes=${bodyBytes}`);
    const data = await res.json();
    if (!res.ok || data.error) throw new Error(data.error || 'Footprint lookup failed');

    if (state.domain !== requestedDomain) return; // a newer search has since started; discard stale results

    status.textContent = 'Dossier complete.';
    renderFootprint(data);
  } catch (err) {
    if (state.domain !== requestedDomain) return;
    status.textContent = '';
    el('footprint-results').innerHTML = `<div class="card"><p class="muted">${escapeHtml(err.message)}</p></div>`;
  } finally {
    if (state.domain === requestedDomain) btn.disabled = false;
  }
}

el('run-footprint').addEventListener('click', () => {
  runFootprint();
});

function renderFootprint(data) {
  const { associatedHosts, archive, ranking, carbon, ports, blocklist, threatFeed } = data;

  // Associated hosts
  const assocCard = associatedHosts && associatedHosts.error
    ? `<div class="card"><h3>Associated Hosts</h3><p class="muted">${escapeHtml(associatedHosts.error)}</p></div>`
    : associatedHosts && associatedHosts.found
    ? `<div class="card">
        <h3>Associated Hosts</h3>
        <p class="muted" style="margin-bottom:10px;">${associatedHosts.uniqueHosts} unique hostname(s) across ${associatedHosts.totalCertificates} certificate(s), via certificate-transparency logs.</p>
        <div class="pill-row">${associatedHosts.hosts.slice(0, 40).map((h) => `<span class="pill mono">${escapeHtml(h)}</span>`).join('')}${associatedHosts.hosts.length > 40 ? `<span class="pill">+${associatedHosts.hosts.length - 40} more</span>` : ''}</div>
      </div>`
    : `<div class="card"><h3>Associated Hosts</h3><p class="muted">None found.</p></div>`;

  // Archive history
  const archiveCard = archive && archive.error
    ? `<div class="card"><h3>Archive History</h3><p class="muted">${escapeHtml(archive.error)}</p></div>`
    : archive && archive.found
    ? `<div class="card">
        <h3>Archive History</h3>
        <div class="grid">
          <div class="stat"><span class="label">First seen</span><span class="value">${escapeHtml(archive.firstCapture.date)}</span></div>
          <div class="stat"><span class="label">Last seen</span><span class="value">${escapeHtml(archive.lastCapture.date)}</span></div>
          <div class="stat"><span class="label">Years archived</span><span class="value">${archive.yearsArchived}</span></div>
        </div>
        <p class="muted" style="margin-top:12px;"><a href="${escapeHtml(archive.wayback)}" target="_blank" rel="noopener" style="color:var(--accent);">Browse full history on the Wayback Machine &rarr;</a></p>
      </div>`
    : `<div class="card"><h3>Archive History</h3><p class="muted">No snapshots found.</p></div>`;

  // Global ranking
  const rankingCard = ranking && ranking.error
    ? `<div class="card"><h3>Global Ranking</h3><p class="muted">${escapeHtml(ranking.error)}</p></div>`
    : ranking && ranking.found
    ? `<div class="card">
        <h3>Global Ranking</h3>
        <div class="grid">
          <div class="stat"><span class="label">Tranco Rank</span><span class="value mono">#${ranking.currentRank.toLocaleString()}</span></div>
          <div class="stat"><span class="label">Trend (last ${ranking.history.length} days)</span><span class="value">${ranking.trend === 'rising' ? '<span class="badge good">Rising</span>' : ranking.trend === 'falling' ? '<span class="badge warn">Falling</span>' : '<span class="badge neutral">Steady</span>'}</span></div>
        </div>
      </div>`
    : `<div class="card"><h3>Global Ranking</h3><p class="muted">Not in the Tranco top-1M list.</p></div>`;

  // Carbon
  const carbonCard = carbon && carbon.error && !carbon.hosting
    ? `<div class="card"><h3>Carbon Footprint</h3><p class="muted">${escapeHtml(carbon.error)}</p></div>`
    : `<div class="card">
        <h3>Carbon Footprint</h3>
        <div class="grid">
          <div class="stat"><span class="label">Green hosting</span><span class="value">${carbon.hosting?.checked ? (carbon.hosting.green ? '<span class="badge good">Renewable</span>' : '<span class="badge neutral">Not confirmed green</span>') : '<span class="badge neutral">Unknown</span>'}</span></div>
          <div class="stat"><span class="label">Est. CO2 / page load</span><span class="value">${carbon.estimatedCo2Grams != null ? `${carbon.estimatedCo2Grams} g` : '—'}</span></div>
        </div>
        ${carbon.methodology ? `<p class="muted" style="margin-top:12px;">${escapeHtml(carbon.methodology)}</p>` : ''}
      </div>`;

  // Ports
  const portRow = (p) => `<span class="pill mono">${p.port} ${escapeHtml(p.name)}</span>`;
  const portsCard = ports && ports.error
    ? `<div class="card"><h3>Open Ports</h3><p class="muted">${escapeHtml(ports.error)}</p></div>`
    : `<div class="card">
        <h3>Open Ports</h3>
        <p class="muted" style="margin-bottom:10px;">${ports.open.length} open &middot; ${ports.closed.length} closed &middot; ${ports.filtered.length} filtered/no response (of ${ports.all.length} checked)</p>
        <div class="pill-row">${ports.open.length ? ports.open.map(portRow).join('') : '<span class="muted">No open ports found among those checked.</span>'}</div>
      </div>`;

  // Blocklist
  const blockRows = (blocklist?.results || [])
    .map(
      (r) => `<tr>
        <td>${escapeHtml(r.resolver)}</td>
        <td>${escapeHtml(r.category || 'baseline')}</td>
        <td>${r.error ? `<span class="badge neutral">No answer</span>` : r.resolved ? '<span class="badge good">Resolves</span>' : '<span class="badge bad">Blocked / NXDOMAIN</span>'}</td>
      </tr>`
    )
    .join('');
  const blocklistCard = blocklist && blocklist.error
    ? `<div class="card"><h3>Block Detection</h3><p class="muted">${escapeHtml(blocklist.error)}</p></div>`
    : `<div class="card">
        <h3>Block Detection</h3>
        <p style="margin-bottom:10px;">${blocklist.appearsBlocked ? '<span class="badge bad">Flagged by at least one filtering resolver</span>' : '<span class="badge good">Clean across checked resolvers</span>'}</p>
        <table><thead><tr><th>Resolver</th><th>Category</th><th>Result</th></tr></thead><tbody>${blockRows}</tbody></table>
      </div>`;

  // Threat intelligence feed
  const threatFeedCard = threatFeed && threatFeed.checked
    ? `<div class="card">
        <h3>Threat Intelligence</h3>
        <p style="margin-bottom:10px;">${threatFeed.flagged ? '<span class="badge bad">Flagged as active phishing infrastructure</span>' : '<span class="badge good">Not on this list</span>'}</p>
        <p class="muted">Checked against ${escapeHtml(threatFeed.source)} (${threatFeed.feedSize} active entries at last refresh). A "clean" result means "not currently on this one free community feed" &mdash; not a guarantee of safety.</p>
        ${threatFeed.matchedHosts?.length ? `<div class="pill-row" style="margin-top:10px;">${threatFeed.matchedHosts.map((h) => `<span class="pill mono">${escapeHtml(h)}</span>`).join('')}</div>` : ''}
      </div>`
    : `<div class="card"><h3>Threat Intelligence</h3><p class="muted">${escapeHtml(threatFeed?.error || 'Could not check threat feeds.')}</p></div>`;

  el('footprint-results').innerHTML = `${assocCard}${archiveCard}${rankingCard}${carbonCard}${portsCard}${blocklistCard}${threatFeedCard}`;
}

// ---------- Traceroute ----------

function resetTracerouteTab() {
  el('traceroute-status').textContent = '';
  el('traceroute-table-wrap').innerHTML = '';
  state.lastTraceroute = null;
  if (state.globe) {
    state.globe.arcsData([]).pointsData([]).ringsData([]);
  }
}

/**
 * Lazily constructs the globe.gl instance. Must only run once the
 * #globe-wrap container is visible (non-zero size) — WebGL canvases sized
 * at 0x0 stay broken even after the container is later shown.
 */
function ensureGlobe() {
  if (state.globe) return state.globe;

  const wrap = el('globe-wrap');
  const globe = Globe()(el('globe'))
    .width(wrap.clientWidth || 800)
    .height(wrap.clientHeight || 480)
    .backgroundColor('rgba(0,0,0,0)')
    .globeImageUrl('https://unpkg.com/three-globe/example/img/earth-dark.jpg')
    .bumpImageUrl('https://unpkg.com/three-globe/example/img/earth-topology.png')
    .showAtmosphere(true)
    .atmosphereColor('#f2ede0')
    .atmosphereAltitude(0.2)
    .pointColor(() => '#f2ede0')
    .pointAltitude(0.012)
    .pointRadius(0.4)
    .pointLabel((d) => `<div class="globe-tooltip"><b>${d.title}</b><br/>${d.subtitle || ''}</div>`)
    .arcColor(() => ['rgba(242,237,224,0.9)', 'rgba(143,139,127,0.5)'])
    .arcDashLength(0.4)
    .arcDashGap(0.15)
    .arcDashAnimateTime(2200)
    .arcStroke(0.55)
    .arcAltitudeAutoScale(0.4)
    .ringColor(() => (t) => `rgba(242,237,224,${1 - t})`)
    .ringMaxRadius(3.5)
    .ringPropagationSpeed(2)
    .ringRepeatPeriod(1400);

  const controls = globe.controls();
  controls.autoRotate = true;
  controls.autoRotateSpeed = 0.6;
  controls.enableZoom = true;
  controls.minDistance = 150;
  controls.maxDistance = 800;

  // Any manual drag should stop the idle auto-spin so the user stays in
  // control of the "ball" until the next traceroute result recenters it.
  const globeEl = el('globe');
  globeEl.addEventListener('pointerdown', () => {
    controls.autoRotate = false;
  });

  globe.pointOfView({ lat: 20, lng: 0, altitude: 2.6 }, 0);

  window.addEventListener('resize', () => {
    const w = el('globe-wrap');
    globe.width(w.clientWidth);
    globe.height(w.clientHeight);
  });

  state.globe = globe;
  return globe;
}

async function runTraceroute() {
  if (!state.domain) return;
  const requestedDomain = state.domain;
  const btn = el('run-traceroute');
  const status = el('traceroute-status');
  const globe = ensureGlobe();

  btn.disabled = true;
  status.textContent = 'Tailing the packets across town… this can take up to a minute.';
  el('traceroute-table-wrap').innerHTML = '';
  globe.arcsData([]).pointsData([]).ringsData([]);

  try {
    const res = await fetch(`/api/traceroute?host=${encodeURIComponent(requestedDomain)}`);
    const data = await res.json();
    if (!res.ok || data.error) throw new Error(data.error || 'Traceroute failed');

    if (state.domain !== requestedDomain) return; // a newer search has since started; discard stale results

    state.lastTraceroute = data;
    renderTracerouteTable(data);
    renderTracerouteGlobe(data);

    if (data.icmpBlocked) {
      status.textContent = data.fallback
        ? `ICMP is blocked on this network — showing the direct line from you to the mark instead of a hop-by-hop trail.`
        : `${data.hops.length} hops, every one gone quiet · ${data.command}`;
    } else {
      status.textContent = `${data.hops.length} hops · ${data.command}`;
    }
  } catch (err) {
    if (state.domain !== requestedDomain) return;
    status.textContent = '';
    el('traceroute-table-wrap').innerHTML = `<div class="card"><p class="muted">${escapeHtml(err.message)}</p></div>`;
  } finally {
    if (state.domain === requestedDomain) btn.disabled = false;
  }
}

el('run-traceroute').addEventListener('click', () => {
  runTraceroute();
});

function renderTracerouteTable(data) {
  const { hops, icmpBlocked, fallback } = data;

  const rows = hops
    .map((h) => {
      if (h.timeout || !h.ip) {
        return `<tr><td>${h.hop}</td><td class="hop-timeout" colspan="4">Request timed out</td></tr>`;
      }
      const geo = h.geo;
      const location = geo && geo.status === 'success' ? [geo.city, geo.country].filter(Boolean).join(', ') : '—';
      const org = geo && geo.status === 'success' ? geo.org || geo.isp || '—' : '—';
      return `<tr>
        <td>${h.hop}</td>
        <td class="mono">${escapeHtml(h.ip)}</td>
        <td>${h.avgRtt != null ? `${h.avgRtt} ms` : '—'}</td>
        <td>${escapeHtml(location)}</td>
        <td>${escapeHtml(org)}</td>
      </tr>`;
    })
    .join('');

  let banner = '';
  if (icmpBlocked) {
    if (fallback) {
      const originLine = `${fallback.origin.city ? `${fallback.origin.city}, ` : ''}${fallback.origin.country || 'unknown'} (${fallback.origin.query || 'unknown IP'})`;
      const destLine = `${fallback.destination.city ? `${fallback.destination.city}, ` : ''}${fallback.destination.country || 'unknown'} (${fallback.destination.ip})`;
      banner = `<div class="card">
        <p class="muted">Every wire between here and there's been cut &mdash; this network is blocking ICMP (ping/traceroute) traffic, likely a corporate firewall or VPN. Here's the as-the-crow-flies read, built from IP geolocation instead of live hops:</p>
        <div class="pill-row" style="margin-top:10px;">
          <span class="pill mono">You: ${escapeHtml(originLine)}</span>
          <span class="pill mono">&rarr;</span>
          <span class="pill mono">The mark: ${escapeHtml(destLine)}</span>
        </div>
        <p class="muted" style="margin-top:10px;">Note: "you" is the public IP this machine exits through &mdash; on a corporate VPN that's usually a data-center exit point, not your actual location.</p>
      </div>`;
    } else {
      banner = `<div class="card"><p class="muted">Every hop went quiet &mdash; this network is blocking ICMP (ping/traceroute) traffic outright, and we couldn't even place you or the mark on the map. Try this off the corporate network if you want the real trail.</p></div>`;
    }
  }

  el('traceroute-table-wrap').innerHTML = `
    ${banner}
    <table>
      <thead><tr><th>Hop</th><th>IP</th><th>RTT</th><th>Location</th><th>Network</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;
}

function renderTracerouteGlobe(data) {
  const { hops, fallback } = data;

  const validHops = hops.filter((h) => h.geo && h.geo.status === 'success' && h.geo.lat != null && h.geo.lon != null);

  let points = [];
  let arcs = [];

  if (validHops.length) {
    points = validHops.map((h) => ({
      lat: h.geo.lat,
      lng: h.geo.lon,
      title: `Hop ${h.hop} · ${h.ip}`,
      subtitle: [h.geo.city, h.geo.country].filter(Boolean).join(', '),
    }));
    for (let i = 0; i < validHops.length - 1; i += 1) {
      arcs.push({
        startLat: validHops[i].geo.lat,
        startLng: validHops[i].geo.lon,
        endLat: validHops[i + 1].geo.lat,
        endLng: validHops[i + 1].geo.lon,
      });
    }
  } else if (fallback) {
    points = [
      {
        lat: fallback.origin.lat,
        lng: fallback.origin.lon,
        title: `You · ${fallback.origin.query || 'unknown IP'}`,
        subtitle: [fallback.origin.city, fallback.origin.country].filter(Boolean).join(', '),
      },
      {
        lat: fallback.destination.lat,
        lng: fallback.destination.lon,
        title: `The mark · ${fallback.destination.ip}`,
        subtitle: [fallback.destination.city, fallback.destination.country].filter(Boolean).join(', '),
      },
    ];
    arcs = [
      {
        startLat: fallback.origin.lat,
        startLng: fallback.origin.lon,
        endLat: fallback.destination.lat,
        endLng: fallback.destination.lon,
      },
    ];
  }

  try {
    const globe = ensureGlobe();
    globe
      .pointsData(points)
      .arcsData(arcs)
      .ringsData(points.length ? [points[points.length - 1]] : []);

    const controls = globe.controls();
    controls.autoRotate = false;

    if (points.length) {
      const lat = points.reduce((s, p) => s + p.lat, 0) / points.length;
      const lng = points.reduce((s, p) => s + p.lng, 0) / points.length;
      globe.pointOfView({ lat, lng, altitude: points.length > 1 ? 1.8 : 1.4 }, 1200);
    }
  } catch (err) {
    console.error('Bogie: failed to render the globe', err);
    const wrap = el('globe-wrap');
    const note = document.createElement('div');
    note.className = 'error-banner';
    note.style.margin = '12px 0';
    note.textContent = `The globe wouldn't cooperate (${err.message}). The data's still good — see the table below.`;
    wrap.after(note);
  }

  return points;
}

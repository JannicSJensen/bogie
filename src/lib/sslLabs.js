'use strict';

/**
 * Full TLS configuration grading via Qualys SSL Labs' free public API
 * (no key required). A from-scratch scan takes 1-3 minutes, and SSL Labs
 * rate-limits how often a fresh scan can be started for the same host —
 * so we always ask for a cached result first (fromCache=on, maxAge=24h),
 * only kicking off a brand-new assessment if nothing's cached yet. We poll
 * for a bounded budget and return whatever we have when the budget runs
 * out, with a flag telling the frontend it can be re-checked shortly
 * (SSL Labs itself caches the completed result for 24h, so a follow-up
 * request resolves instantly once the scan finishes server-side).
 */
const API = 'https://api.ssllabs.com/api/v3/analyze';
const POLL_BUDGET_MS = 45000;
const POLL_INTERVAL_MS = 5000;

async function callApi(host, extraParams = '') {
  const res = await fetch(`${API}?host=${encodeURIComponent(host)}&all=done${extraParams}`, {
    signal: AbortSignal.timeout(15000),
  });
  if (!res.ok) throw new Error(`SSL Labs HTTP ${res.status}`);
  return res.json();
}

function summarize(data) {
  const endpoints = (data.endpoints || []).map((e) => ({
    ipAddress: e.ipAddress,
    grade: e.grade || null,
    gradeTrustIgnored: e.gradeTrustIgnored || null,
    hasWarnings: Boolean(e.hasWarnings),
    isExceptional: Boolean(e.isExceptional),
    statusMessage: e.statusMessage,
    progress: e.progress,
  }));

  return {
    host: data.host,
    status: data.status,
    endpoints,
    startTime: data.startTime ? new Date(data.startTime).toISOString() : null,
    testTime: data.testTime ? new Date(data.testTime).toISOString() : null,
  };
}

async function getSslLabsGrade(host) {
  try {
    let data = await callApi(host, '&fromCache=on&maxAge=24');

    // Nothing cached yet — kick off a fresh assessment.
    if (data.status === 'ERROR' || !data.status) {
      data = await callApi(host, '&startNew=on');
    }

    const start = Date.now();
    while (data.status !== 'READY' && data.status !== 'ERROR' && Date.now() - start < POLL_BUDGET_MS) {
      await new Promise((r) => setTimeout(r, POLL_INTERVAL_MS));
      data = await callApi(host);
    }

    if (data.status === 'ERROR') {
      return { error: data.statusMessage || 'SSL Labs could not assess this host' };
    }

    const summary = summarize(data);
    return {
      ...summary,
      complete: data.status === 'READY',
      note:
        data.status === 'READY'
          ? null
          : 'SSL Labs is still working through its full test battery (this can take a couple of minutes on a first-ever scan). Check back shortly — the result is cached for 24h once done.',
    };
  } catch (err) {
    return { error: err.message };
  }
}

module.exports = { getSslLabsGrade };

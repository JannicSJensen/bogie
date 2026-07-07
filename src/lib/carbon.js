'use strict';

// Simplified constants loosely based on the publicly documented Sustainable
// Web Design Model (the same methodology sites like websitecarbon.com use).
// We only have the HTML document's byte size (not the full page weight with
// images/scripts/styles), so this is explicitly a rough, lower-bound estimate.
const KWH_PER_GB = 0.81; // whole-system energy per GB transferred (network + datacenter + device)
const GRID_INTENSITY_GREY_G_PER_KWH = 442; // global average grid carbon intensity
const GRID_INTENSITY_GREEN_G_PER_KWH = 50; // renewable-energy hosting estimate

async function checkGreenHosting(domain) {
  try {
    const res = await fetch(`https://api.thegreenwebfoundation.org/greencheck/${encodeURIComponent(domain)}`, {
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    return { checked: true, green: Boolean(data.green) };
  } catch (err) {
    return { checked: false, error: err.message };
  }
}

/**
 * Estimates the carbon footprint of loading the page, using the HTML
 * document byte size we already downloaded during the headers/content
 * fetch, combined with a Green Web Foundation renewable-hosting check.
 * Explicitly labeled as an estimate — see the constants above for method.
 */
async function getCarbonEstimate(domain, bodyBytes) {
  const hosting = await checkGreenHosting(domain);
  const green = hosting.checked ? hosting.green : false;

  if (!bodyBytes) {
    return { hosting, error: 'No page size available to estimate from.' };
  }

  const gb = bodyBytes / 1e9;
  const energyKwh = gb * KWH_PER_GB;
  const intensity = green ? GRID_INTENSITY_GREEN_G_PER_KWH : GRID_INTENSITY_GREY_G_PER_KWH;
  const co2Grams = energyKwh * intensity;

  return {
    hosting,
    bodyBytes,
    estimatedCo2Grams: Math.round(co2Grams * 1000) / 1000,
    methodology: 'Estimated from HTML document size only (excludes images/scripts/styles) using a simplified Sustainable Web Design-style model: 0.81 kWh/GB, 442 gCO2/kWh (grey grid) or 50 gCO2/kWh (green hosting). Treat as a rough lower bound, not a precise measurement.',
  };
}

module.exports = { getCarbonEstimate };

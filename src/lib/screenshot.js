'use strict';

const { chromium } = require('playwright-core');

// Reuses the system's installed Microsoft Edge (via Playwright's "msedge"
// channel) instead of downloading and bundling a separate Chromium build
// — keeps the install lightweight since playwright-core itself ships no
// browser binaries.
const LAUNCH_OPTIONS = { channel: 'msedge', headless: true };
const VIEWPORT = { width: 1440, height: 900 };
const NAV_TIMEOUT_MS = 20000;

/**
 * Captures a full-page screenshot of a domain and returns it as a base64
 * data URL, ready to drop straight into an <img src="...">. Fails soft —
 * a missing/broken browser channel or a hung page shouldn't take down the
 * rest of an investigation.
 */
async function captureScreenshot(domain) {
  let browser;
  try {
    browser = await chromium.launch(LAUNCH_OPTIONS);
    const context = await browser.newContext({
      viewport: VIEWPORT,
      userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Bogie/1.0 (+https://github.com/)',
    });
    const page = await context.newPage();

    let finalUrl = `https://${domain}`;
    try {
      const response = await page.goto(`https://${domain}`, { waitUntil: 'load', timeout: NAV_TIMEOUT_MS });
      finalUrl = response?.url() || finalUrl;
    } catch (err) {
      // Retry once over plain HTTP if HTTPS itself failed outright (self-signed cert, no TLS, etc).
      const response = await page.goto(`http://${domain}`, { waitUntil: 'load', timeout: NAV_TIMEOUT_MS });
      finalUrl = response?.url() || `http://${domain}`;
    }

    // Give lazy-loaded above-the-fold content a brief moment to settle.
    await page.waitForTimeout(1200);

    const buffer = await page.screenshot({ type: 'jpeg', quality: 80, fullPage: false });

    return {
      captured: true,
      finalUrl,
      capturedAt: new Date().toISOString(),
      dataUrl: `data:image/jpeg;base64,${buffer.toString('base64')}`,
    };
  } catch (err) {
    return { captured: false, error: err.message };
  } finally {
    if (browser) await browser.close().catch(() => {});
  }
}

module.exports = { captureScreenshot };

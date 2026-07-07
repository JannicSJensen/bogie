'use strict';

const { execFile } = require('node:child_process');
const os = require('node:os');
const dns = require('node:dns').promises;
const { lookupBatch, lookupSingle, lookupSelf } = require('./geo');

const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const IPV6_RE = /\b[0-9a-fA-F:]{2,}:[0-9a-fA-F:]{2,}\b/;
const MS_RE = /(\d+)\s*ms/gi;

function runCommand(cmd, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: timeoutMs, windowsHide: true, maxBuffer: 4 * 1024 * 1024 }, (error, stdout, stderr) => {
      // traceroute/tracert exit with non-zero codes in some "success" cases
      // (e.g. destination unreachable at the last hop), so we still parse
      // stdout even when `error` is set, as long as we got output.
      resolve({ stdout: stdout || '', stderr: stderr || '', error });
    });
  });
}

function parseWindows(output) {
  const hops = [];
  const lines = output.split(/\r?\n/);
  for (const line of lines) {
    const m = line.match(/^\s*(\d+)\s+(.*)$/);
    if (!m) continue;
    const hopNum = Number(m[1]);
    const rest = m[2];
    if (!/ms|\*/.test(rest)) continue;

    const rtts = [...rest.matchAll(MS_RE)].map((x) => Number(x[1]));
    const timeout = /Request timed out/i.test(rest) || (rtts.length === 0 && /\*/.test(rest));
    const ipMatch = rest.match(IPV4_RE) || rest.match(IPV6_RE);

    hops.push({
      hop: hopNum,
      ip: timeout ? null : ipMatch ? ipMatch[0] : null,
      rtts,
      timeout,
    });
  }
  return hops;
}

function parseUnix(output) {
  const hops = [];
  const lines = output.split(/\r?\n/);
  for (const line of lines) {
    const m = line.match(/^\s*(\d+)\s+(.*)$/);
    if (!m) continue;
    const hopNum = Number(m[1]);
    const rest = m[2];

    const timeout = /^\*(\s+\*)*\s*$/.test(rest.trim());
    const rtts = [...rest.matchAll(MS_RE)].map((x) => Number(x[1]));
    const ipMatch = rest.match(IPV4_RE) || rest.match(IPV6_RE);

    hops.push({
      hop: hopNum,
      ip: timeout ? null : ipMatch ? ipMatch[0] : null,
      rtts,
      timeout,
    });
  }
  return hops;
}

/**
 * Some networks (corporate firewalls, VPNs, restrictive cloud sandboxes)
 * block outbound ICMP entirely, so every hop times out and we learn nothing.
 * As a graceful fallback we resolve the destination IP and geolocate both
 * ends of the connection (this machine's public IP, and the target), so the
 * UI can still draw a "direct" as-the-crow-flies path instead of a blank
 * result.
 */
async function getDirectFallback(host) {
  let destIp;
  try {
    destIp = (await dns.resolve4(host))[0];
  } catch {
    try {
      destIp = (await dns.resolve6(host))[0];
    } catch {
      return null;
    }
  }

  const [selfGeo, destGeo] = await Promise.all([lookupSelf(), lookupSingle(destIp)]);
  if (selfGeo.status !== 'success' || destGeo.status !== 'success') return null;

  return {
    origin: selfGeo,
    destination: { ...destGeo, ip: destIp },
  };
}

/**
 * Runs the OS-native traceroute utility (tracert on Windows, traceroute on
 * POSIX) against a host, parses the hop list, and enriches every resolved
 * hop IP with geolocation / ISP data via a single batched lookup.
 */
async function traceroute(host, { maxHops = 16 } = {}) {
  const isWindows = os.platform() === 'win32';
  const cmd = isWindows ? 'tracert' : 'traceroute';
  const args = isWindows
    ? ['-d', '-h', String(maxHops), '-w', '600', host]
    : ['-n', '-w', '1', '-q', '1', '-m', String(maxHops), host];

  const { stdout, stderr, error } = await runCommand(cmd, args, 45000);

  if (!stdout && error) {
    return { error: `Failed to run ${cmd}: ${error.message}${stderr ? ` (${stderr})` : ''}` };
  }

  const hops = isWindows ? parseWindows(stdout) : parseUnix(stdout);
  const ips = hops.map((h) => h.ip).filter(Boolean);
  const geo = await lookupBatch(ips);

  const enriched = hops.map((h) => ({
    ...h,
    avgRtt: h.rtts.length ? Math.round(h.rtts.reduce((a, b) => a + b, 0) / h.rtts.length) : null,
    geo: h.ip ? geo[h.ip] : null,
  }));

  const resolvedHops = enriched.filter((h) => h.ip);
  const icmpBlocked = hops.length > 0 && resolvedHops.length === 0;
  const fallback = icmpBlocked ? await getDirectFallback(host) : null;

  return {
    command: `${cmd} ${args.join(' ')}`,
    hops: enriched,
    raw: stdout,
    icmpBlocked,
    fallback,
  };
}

module.exports = { traceroute };

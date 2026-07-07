'use strict';

const net = require('node:net');

// A curated list of commonly-checked ports — enough to give a useful read
// without turning this into a full port scanner (which would be slow and
// arguably rude to run against arbitrary hosts).
const COMMON_PORTS = [
  { port: 21, name: 'FTP' },
  { port: 22, name: 'SSH' },
  { port: 23, name: 'Telnet' },
  { port: 25, name: 'SMTP' },
  { port: 53, name: 'DNS' },
  { port: 80, name: 'HTTP' },
  { port: 110, name: 'POP3' },
  { port: 143, name: 'IMAP' },
  { port: 443, name: 'HTTPS' },
  { port: 465, name: 'SMTPS' },
  { port: 587, name: 'SMTP (submission)' },
  { port: 993, name: 'IMAPS' },
  { port: 995, name: 'POP3S' },
  { port: 3306, name: 'MySQL' },
  { port: 3389, name: 'RDP' },
  { port: 5432, name: 'PostgreSQL' },
  { port: 6379, name: 'Redis' },
  { port: 8080, name: 'HTTP (alt)' },
  { port: 8443, name: 'HTTPS (alt)' },
];

function checkPort(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;

    const finish = (state) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(state);
    };

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish('open'));
    socket.once('timeout', () => finish('filtered'));
    socket.once('error', (err) => finish(err.code === 'ECONNREFUSED' ? 'closed' : 'filtered'));

    socket.connect(port, host);
  });
}

/**
 * Best-effort TCP connect scan across a curated list of common ports.
 * "open" = connection succeeded, "closed" = actively refused, "filtered" =
 * timed out (likely dropped by a firewall). Runs all ports in parallel with
 * a short per-port timeout, so the whole scan takes roughly one timeout
 * window, not N timeouts.
 */
async function scanPorts(host, { timeoutMs = 1200 } = {}) {
  const results = await Promise.all(
    COMMON_PORTS.map(async ({ port, name }) => ({ port, name, state: await checkPort(host, port, timeoutMs) }))
  );

  return {
    host,
    open: results.filter((r) => r.state === 'open'),
    closed: results.filter((r) => r.state === 'closed'),
    filtered: results.filter((r) => r.state === 'filtered'),
    all: results,
  };
}

module.exports = { scanPorts };

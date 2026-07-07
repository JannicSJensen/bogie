'use strict';

const tls = require('node:tls');

/**
 * Opens a TLS connection to the given host:port and returns the peer
 * certificate + negotiated protocol/cipher details. Resolves with
 * { supported: false, error } when TLS isn't available (e.g. plain HTTP only).
 */
function getCertificate(host, port = 443, timeoutMs = 6000) {
  return new Promise((resolve) => {
    let settled = false;
    const socket = tls.connect(
      {
        host,
        port,
        servername: host,
        rejectUnauthorized: false,
        timeout: timeoutMs,
      },
      () => {
        if (settled) return;
        settled = true;
        const cert = socket.getPeerCertificate();
        const protocol = socket.getProtocol();
        const cipher = socket.getCipher();
        const authorized = socket.authorized;
        const authError = socket.authorizationError;
        socket.end();

        if (!cert || Object.keys(cert).length === 0) {
          resolve({ supported: false, error: 'No certificate presented' });
          return;
        }

        const now = Date.now();
        const validTo = new Date(cert.valid_to).getTime();
        const validFrom = new Date(cert.valid_from).getTime();

        resolve({
          supported: true,
          protocol,
          cipher: cipher ? cipher.name : null,
          subject: cert.subject || {},
          issuer: cert.issuer || {},
          validFrom: cert.valid_from,
          validTo: cert.valid_to,
          daysRemaining: Math.round((validTo - now) / 86400000),
          isExpired: now > validTo,
          isNotYetValid: now < validFrom,
          selfSigned: cert.issuer && cert.subject && cert.issuer.CN === cert.subject.CN,
          trustedChain: authorized,
          authorizationError: authError ? authError.toString() : null,
          altNames: (cert.subjectaltname || '')
            .split(',')
            .map((s) => s.trim().replace(/^DNS:/, ''))
            .filter(Boolean),
          serialNumber: cert.serialNumber,
          fingerprint: cert.fingerprint,
        });
      }
    );

    socket.on('error', (err) => {
      if (settled) return;
      settled = true;
      resolve({ supported: false, error: err.message });
    });

    socket.on('timeout', () => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ supported: false, error: 'TLS connection timed out' });
    });
  });
}

module.exports = { getCertificate };

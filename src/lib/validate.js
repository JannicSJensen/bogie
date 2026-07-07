'use strict';

const HOSTNAME_RE = /^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$/;

/**
 * Normalizes free-form user input (a bare domain, a full URL, a URL with a
 * path/query/port) down to a plain hostname, and validates the shape so we
 * never pass unexpected input into a shell-adjacent command like traceroute.
 */
function normalizeDomain(input) {
  if (!input || typeof input !== 'string') {
    throw new Error('Please provide a domain or URL');
  }

  let value = input.trim();
  if (!/^[a-zA-Z]+:\/\//.test(value)) {
    value = `http://${value}`;
  }

  let hostname;
  try {
    hostname = new URL(value).hostname.toLowerCase();
  } catch {
    throw new Error(`"${input}" doesn't look like a valid domain or URL`);
  }

  // Allow "localhost"-style single-label hosts for local testing, but
  // require a real dotted hostname for everything else.
  if (hostname !== 'localhost' && !HOSTNAME_RE.test(hostname)) {
    throw new Error(`"${input}" doesn't look like a valid domain`);
  }

  return hostname;
}

module.exports = { normalizeDomain };

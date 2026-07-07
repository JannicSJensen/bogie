'use strict';

/**
 * Parses raw Set-Cookie header strings into structured records, flagging
 * the security-relevant attributes (Secure, HttpOnly, SameSite) that matter
 * for an OSINT/security read of a site's cookie practices.
 */
function parseCookies(rawCookies) {
  return (rawCookies || []).map((raw) => {
    const parts = raw.split(';').map((p) => p.trim());
    const [nameValue, ...attrParts] = parts;
    const eqIdx = nameValue.indexOf('=');
    const name = eqIdx === -1 ? nameValue : nameValue.slice(0, eqIdx);
    const value = eqIdx === -1 ? '' : nameValue.slice(eqIdx + 1);

    const attrs = { secure: false, httpOnly: false, sameSite: null, domain: null, path: null, expires: null, maxAge: null };

    for (const attr of attrParts) {
      const [key, val] = attr.split('=').map((s) => s.trim());
      const lower = key.toLowerCase();
      if (lower === 'secure') attrs.secure = true;
      else if (lower === 'httponly') attrs.httpOnly = true;
      else if (lower === 'samesite') attrs.sameSite = val || null;
      else if (lower === 'domain') attrs.domain = val;
      else if (lower === 'path') attrs.path = val;
      else if (lower === 'expires') attrs.expires = val;
      else if (lower === 'max-age') attrs.maxAge = val;
    }

    return {
      name,
      value: value.length > 60 ? `${value.slice(0, 60)}…` : value,
      ...attrs,
      session: !attrs.expires && !attrs.maxAge,
    };
  });
}

module.exports = { parseCookies };

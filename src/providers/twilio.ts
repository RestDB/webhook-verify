import { createHash } from 'crypto';
import { computeHmacBase64, secureCompare, decodeUtf8Strict, toBuffer } from '../utils/crypto.js';
import { requireUrlOption } from '../utils/options.js';
import type { ProviderVerifier, TwilioOptions } from '../types.js';

/** The bodySHA256 query parameter of the URL, if any */
function bodySha256Param(url: string): string | null {
  const queryStart = url.indexOf('?');
  if (queryStart === -1) {
    return null;
  }
  const hashStart = url.indexOf('#', queryStart);
  const query = url.slice(queryStart + 1, hashStart === -1 ? undefined : hashStart);
  return new URLSearchParams(query).get('bodySHA256');
}

/**
 * The URL with its default port toggled: removed if present (":443" for https,
 * ":80" for http), added if absent. null for another port or an unparseable URL.
 * twilio-node checks both forms, since Twilio may sign either.
 */
function toggleDefaultPort(url: string): string | null {
  const match = /^([a-z][a-z0-9+.-]*:\/\/)([^/?#]*)(.*)$/is.exec(url);
  if (!match) {
    return null;
  }
  const [, scheme, authority, rest] = match;
  const defaultPort = scheme.toLowerCase() === 'https://' ? '443' : scheme.toLowerCase() === 'http://' ? '80' : null;
  if (!defaultPort) {
    return null;
  }
  const userInfoEnd = authority.lastIndexOf('@');
  const userInfo = authority.slice(0, userInfoEnd + 1);
  const hostAndPort = authority.slice(userInfoEnd + 1);
  // A colon starts the port only after the closing bracket of an IPv6 literal
  const portStart = hostAndPort.indexOf(':', hostAndPort.lastIndexOf(']') + 1);
  if (portStart === -1) {
    return `${scheme}${userInfo}${hostAndPort}:${defaultPort}${rest}`;
  }
  if (hostAndPort.slice(portStart + 1) === defaultPort) {
    return `${scheme}${userInfo}${hostAndPort.slice(0, portStart)}${rest}`;
  }
  return null;
}

/**
 * Twilio webhook verification
 *
 * Twilio sends webhooks with an X-Twilio-Signature header containing a
 * base64-encoded HMAC-SHA1 signature, keyed with the account's auth token.
 *
 * - Form-encoded POST: the signed string is the full URL (with query string)
 *   followed by each POST parameter name and value, sorted by name in code-unit
 *   order (as twilio-node's validateRequest does with Array#sort; a repeated name
 *   contributes each distinct value, sorted).
 * - JSON body: Twilio appends a bodySHA256 query parameter to the URL. The
 *   signature covers the URL alone, and bodySHA256 must equal the hex SHA-256
 *   of the raw body.
 * - Empty body (GET, or a POST without parameters): the URL alone is signed.
 *
 * Pass the full URL, exactly as configured in Twilio, as options.url and the
 * raw body as payload. As twilio-node does, the URL is also tried with the
 * default port (443 for https, 80 for http) removed if present, or added if absent.
 *
 * @see https://www.twilio.com/docs/usage/webhooks/webhooks-security
 * @see validateRequest / validateRequestWithBody in twilio-node (src/webhooks/webhooks.ts)
 */
export const twilio: ProviderVerifier = {
  validateOptions(options) {
    requireUrlOption(options, 'twilio');
  },

  verify(payload, signature, secret, options?) {
    const url = (options as TwilioOptions | undefined)?.url;
    if (!signature || !secret || !url) {
      return false;
    }

    // Try the URL as given, then with the default port toggled
    const candidates = [url];
    const toggled = toggleDefaultPort(url);
    if (toggled !== null) {
      candidates.push(toggled);
    }
    const signatureMatches = (suffix: string) => {
      let matched = false;
      for (const candidate of candidates) {
        if (secureCompare(computeHmacBase64('sha1', secret, candidate + suffix), signature)) {
          matched = true;
        }
      }
      return matched;
    };

    // JSON body: the URL (with bodySHA256) is signed, and the body must match the hash
    const bodyHash = bodySha256Param(url);
    if (bodyHash !== null) {
      const computedHash = createHash('sha256').update(toBuffer(payload)).digest('hex');
      const bodyMatches = secureCompare(computedHash, bodyHash.toLowerCase());
      const urlMatches = signatureMatches('');
      return bodyMatches && urlMatches;
    }

    const body = decodeUtf8Strict(payload);
    if (body === null) {
      return false;
    }

    // Group the form parameters by name (a name can repeat)
    const params = new Map<string, string[]>();
    for (const [key, value] of new URLSearchParams(body)) {
      const values = params.get(key);
      if (values) {
        values.push(value);
      } else {
        params.set(key, [value]);
      }
    }

    // URL + sorted name/value pairs, no separators. Default sort is code-unit order
    // (localeCompare would put "a" before "B", which Twilio does not).
    let paramString = '';
    for (const key of [...params.keys()].sort()) {
      for (const value of [...new Set(params.get(key))].sort()) {
        paramString += key + value;
      }
    }

    return signatureMatches(paramString);
  },
};

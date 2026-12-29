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
 * The URL with any port removed, and the URL with the default port added (":443"
 * for https, ":80" otherwise) when it has no port. These are the two forms
 * twilio-node's validateRequest checks (removePort / addPort). Empty for a URL
 * without a "scheme://" prefix.
 */
function portVariants(url: string): string[] {
  const match = /^([a-z][a-z0-9+.-]*:\/\/)([^/?#]*)(.*)$/is.exec(url);
  if (!match) {
    return [];
  }
  const [, scheme, authority, rest] = match;
  const userInfoEnd = authority.lastIndexOf('@');
  const userInfo = authority.slice(0, userInfoEnd + 1);
  const hostAndPort = authority.slice(userInfoEnd + 1);
  // A colon starts the port only after the closing bracket of an IPv6 literal
  const portStart = hostAndPort.indexOf(':', hostAndPort.lastIndexOf(']') + 1);
  if (portStart === -1) {
    const defaultPort = scheme.toLowerCase() === 'https://' ? ':443' : ':80';
    return [`${scheme}${userInfo}${hostAndPort}${defaultPort}${rest}`];
  }
  return [`${scheme}${userInfo}${hostAndPort.slice(0, portStart)}${rest}`];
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
 * raw body as payload. As twilio-node's validateRequest does, the URL is also
 * tried with any port removed, and with the default port (443 for https, 80
 * otherwise) added when it has none. (twilio-node's further fallbacks, a
 * normalised URL and a legacy-querystring form, are not tried.)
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

    // Try the URL as given, then without its port, or with the default port added
    const candidates = [url, ...portVariants(url)];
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

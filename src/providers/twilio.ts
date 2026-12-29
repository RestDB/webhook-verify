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
 * raw body as payload.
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

    const urlSignatureMatches = (data: string) => secureCompare(computeHmacBase64('sha1', secret, data), signature);

    // JSON body: the URL (with bodySHA256) is signed, and the body must match the hash
    const bodyHash = bodySha256Param(url);
    if (bodyHash !== null) {
      const computedHash = createHash('sha256').update(toBuffer(payload)).digest('hex');
      const bodyMatches = secureCompare(computedHash, bodyHash.toLowerCase());
      const signatureMatches = urlSignatureMatches(url);
      return bodyMatches && signatureMatches;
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
    let signatureBase = url;
    for (const key of [...params.keys()].sort()) {
      for (const value of [...new Set(params.get(key))].sort()) {
        signatureBase += key + value;
      }
    }

    return urlSignatureMatches(signatureBase);
  },
};

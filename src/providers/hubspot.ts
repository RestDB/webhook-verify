import { createHmac } from 'crypto';
import { secureCompare, concatBytes, resolveTolerance } from '../utils/crypto.js';
import type { ProviderVerifier } from '../types.js';
import { requireUrlOption, checkMethodOption } from '../utils/options.js';

/**
 * HubSpot webhook verification (v3)
 *
 * HubSpot v3 signatures use HMAC-SHA256 base64 encoded.
 * The signature is computed over: requestMethod + requestUri + requestBody + timestamp
 *
 * Headers:
 * - X-HubSpot-Signature-V3: base64-encoded HMAC-SHA256 signature
 * - X-HubSpot-Request-Timestamp: Unix timestamp in milliseconds
 *
 * Requires options: { url, method }. The URL is the full request URI
 * (https://host/path?query); the percent-encoded characters HubSpot lists are
 * decoded before signing (%3A : %2F / %3F ? %40 @ %21 ! %24 $ %27 ' %28 ( %29 )
 * %2A * %2C , %3B ;), and nothing else.
 *
 * @see https://developers.hubspot.com/docs/api/webhooks/validating-requests
 */
// The URL-encoded characters HubSpot's v3 docs say to decode in the request URI
const HUBSPOT_DECODE: Record<string, string> = {
  '3A': ':', '2F': '/', '3F': '?', '40': '@', '21': '!', '24': '$',
  '27': "'", '28': '(', '29': ')', '2A': '*', '2C': ',', '3B': ';',
};

/** Decode only the characters HubSpot lists (case-insensitive hex); keep all other escapes */
function decodeHubSpotUri(uri: string): string {
  return uri.replace(/%(3A|2F|3F|40|21|24|27|28|29|2A|2C|3B)/gi, (_m, hex: string) => HUBSPOT_DECODE[hex.toUpperCase()]);
}

export const hubspot: ProviderVerifier = {
  validateOptions(options) {
    requireUrlOption(options, 'hubspot');
    checkMethodOption(options, 'hubspot');
  },

  verify(payload, signature, secret, options) {
    // An empty body is valid (e.g. GET): HubSpot signs method + uri + '' + timestamp
    if (!signature || !secret) {
      return false;
    }

    // Parse signature format: "signature,t=timestamp,m=method,u=url" or just "signature,t=timestamp"
    // When using headers extraction, we format as: signature,t=timestamp
    // The method and url come from options
    const parts = signature.split(',');
    let sig = parts[0];
    let timestamp: string | undefined;

    for (const part of parts.slice(1)) {
      if (part.startsWith('t=')) {
        timestamp = part.slice(2);
      }
    }

    if (!sig || !timestamp) {
      return false;
    }

    const opts = options as { url?: string; method?: string; tolerance?: number };
    const url = opts?.url;
    const method = opts?.method ?? 'POST';

    if (!url) {
      return false;
    }

    // Validate timestamp (HubSpot uses milliseconds)
    const tolerance = resolveTolerance(options, 300);
    // All digits only: parseInt('B123') is NaN, and NaN passes the check below. The
    // signed string has no delimiter, so part of the body could be moved into the header.
    if (!/^\d+$/.test(timestamp)) {
      return false;
    }
    const timestampNum = parseInt(timestamp, 10);
    const now = Date.now();

    // HubSpot timestamp is in milliseconds
    if (Math.abs(now - timestampNum) > tolerance * 1000) {
      return false;
    }

    // Compute expected signature: base64(HMACSHA256(method + uri + body + timestamp))
    const signedPayload = concatBytes(method + decodeHubSpotUri(url), payload, timestamp);
    const computed = createHmac('sha256', secret).update(signedPayload).digest('base64');

    return secureCompare(computed, sig);
  },
};

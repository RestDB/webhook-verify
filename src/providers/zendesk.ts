import { createHmac } from 'crypto';
import { secureCompare } from '../utils/crypto.js';
import type { ProviderVerifier } from '../types.js';

/**
 * Zendesk webhook verification
 *
 * Zendesk sends webhooks with:
 * - X-Zendesk-Webhook-Signature: base64-encoded HMAC-SHA256 signature
 * - X-Zendesk-Webhook-Signature-Timestamp: Unix timestamp
 *
 * The signature is computed as: base64(HMACSHA256(timestamp + body))
 *
 * @see https://developer.zendesk.com/documentation/webhooks/verifying/
 */
export const zendesk: ProviderVerifier = {
  verify(payload, signature, secret, options) {
    if (!payload || !signature || !secret) {
      return false;
    }

    // Parse signature format: "signature,t=timestamp"
    const parts = signature.split(',t=');
    if (parts.length !== 2) {
      return false;
    }

    const [sig, timestamp] = parts;

    if (!sig || !timestamp) {
      return false;
    }

    // Validate timestamp if tolerance is set
    // Zendesk sends ISO-8601 in UTC (2021-07-13T19:22:09Z, or +00:00); plain Unix seconds are
    // accepted too. Anything else is refused, strictly: the signed string is timestamp +
    // body with no delimiter, so a lenient parse (no Z = local time) would let the Z move
    // into the body and replay an old capture on a server west of UTC.
    const tolerance = (options as { tolerance?: number })?.tolerance ?? 300;
    let ms = NaN;
    if (/^\d+$/.test(timestamp)) {
      ms = parseInt(timestamp, 10) * 1000;
    } else if (/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|\+00:00)$/.test(timestamp)) {
      ms = Date.parse(timestamp);
    }
    if (!Number.isFinite(ms)) {
      return false;
    }

    if (Math.abs(Date.now() - ms) > tolerance * 1000) {
      return false;
    }

    // Compute expected signature: base64(HMACSHA256(timestamp + body))
    const payloadString = typeof payload === 'string' ? payload : payload.toString('utf8');
    const signedPayload = timestamp + payloadString;
    const computed = createHmac('sha256', secret).update(signedPayload).digest('base64');

    return secureCompare(computed, sig);
  },
};

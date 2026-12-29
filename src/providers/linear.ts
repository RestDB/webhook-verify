import { computeHmacHex, secureCompare, decodeUtf8Strict, resolveTolerance } from '../utils/crypto.js';
import type { ProviderVerifier } from '../types.js';

/**
 * Linear webhook verification
 *
 * Linear sends webhooks with a Linear-Signature header containing a hex-encoded
 * HMAC-SHA256 signature of the raw body, keyed with the webhook's signing secret.
 *
 * The JSON body carries webhookTimestamp (Unix time in milliseconds). Linear
 * recommends rejecting a webhook more than a minute away from the current time,
 * so the default tolerance here is 60 seconds; set the `tolerance` option (in
 * seconds) to change it. A body without a numeric webhookTimestamp is refused.
 *
 * @see https://linear.app/developers/webhooks (Securing webhooks)
 */
export const linear: ProviderVerifier = {
  verify(payload, signature, secret, options?) {
    if (!payload || !signature || !secret) {
      return false;
    }

    const tolerance = resolveTolerance(options, 60);

    const computedSig = computeHmacHex('sha256', secret, payload);
    if (!secureCompare(computedSig, signature.toLowerCase())) {
      return false;
    }

    // Replay protection: webhookTimestamp (ms) must be within the tolerance
    const body = decodeUtf8Strict(payload);
    if (body === null) {
      return false;
    }
    let webhookTimestamp: unknown;
    try {
      webhookTimestamp = (JSON.parse(body) as { webhookTimestamp?: unknown } | null)?.webhookTimestamp;
    } catch {
      return false;
    }
    if (typeof webhookTimestamp !== 'number' || !Number.isFinite(webhookTimestamp)) {
      return false;
    }
    return Math.abs(Date.now() - webhookTimestamp) <= tolerance * 1000;
  },
};

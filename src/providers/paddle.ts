import { computeHmacHex, secureCompare, isTimestampValid, concatBytes, resolveTolerance } from '../utils/crypto.js';
import type { ProviderVerifier } from '../types.js';

/**
 * Paddle webhook verification (Paddle Billing)
 *
 * Paddle sends a Paddle-Signature header: ts=<unix timestamp>;h1=<signature>
 * During a secret rotation the header can carry more than one h1; a match on
 * any of them is accepted.
 *
 * The signature is HMAC-SHA256, hex-encoded, over "<ts>:<raw body>", keyed with
 * the secret key of the notification destination (the endpoint secret key
 * shown in Paddle, which starts with pdl_ntfset_).
 *
 * The timestamp is checked against the `tolerance` option (default 300 seconds).
 * Paddle's SDKs default to 5 seconds; pass a smaller tolerance for a tighter window.
 *
 * @see https://developer.paddle.com/webhooks/signature-verification
 */
export const paddle: ProviderVerifier = {
  verify(payload, signature, secret, options?) {
    if (!payload || !signature || !secret) {
      return false;
    }

    const tolerance = resolveTolerance(options, 300);

    // Parse "ts=<timestamp>;h1=<sig>[;h1=<sig>...]"
    let timestamp: string | undefined;
    const signatures: string[] = [];

    for (const raw of signature.split(';')) {
      const part = raw.trim();
      if (part.startsWith('ts=')) {
        if (timestamp !== undefined) {
          return false; // more than one ts is ambiguous
        }
        timestamp = part.slice(3);
      } else if (part.startsWith('h1=')) {
        signatures.push(part.slice(3));
      }
    }

    if (!timestamp || signatures.length === 0) {
      return false;
    }

    if (!isTimestampValid(timestamp, tolerance)) {
      return false;
    }

    const expected = computeHmacHex('sha256', secret, concatBytes(`${timestamp}:`, payload));

    // Check every h1 (no early exit, so the time taken doesn't reveal which matched)
    let matched = false;
    for (const sig of signatures) {
      if (secureCompare(expected, sig.toLowerCase())) {
        matched = true;
      }
    }
    return matched;
  },
};

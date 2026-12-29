import { verifyEd25519, concatBytes } from '../utils/crypto.js';
import type { ProviderVerifier } from '../types.js';

/**
 * Discord webhook/interaction verification
 *
 * Discord sends interactions with:
 * - X-Signature-Ed25519: hex-encoded Ed25519 signature
 * - X-Signature-Timestamp: timestamp
 *
 * The signature is Ed25519 over the timestamp followed by the raw body.
 * The secret is the application's public key from the Developer Portal: 32 bytes,
 * hex-encoded.
 *
 * For this library, pass signature in format: "<signature>,t=<timestamp>"
 * (passing the headers object to verify() does this for you).
 *
 * @see https://docs.discord.com/developers/interactions/overview (Setting Up an Endpoint: Validating Security Request Headers)
 */
export const discord: ProviderVerifier = {
  verify(payload, signature, publicKey) {
    if (!payload || !signature || !publicKey) {
      return false;
    }

    // Parse "<signature>,t=<timestamp>"
    let sig: string | undefined;
    let timestamp: string | undefined;

    for (const part of signature.split(',')) {
      if (part.startsWith('t=')) {
        timestamp = part.slice(2);
      } else {
        sig = part;
      }
    }

    if (!sig || !timestamp) {
      return false;
    }

    // The signed message is timestamp + body, as bytes
    return verifyEd25519(publicKey, sig, concatBytes(timestamp, payload));
  },
};

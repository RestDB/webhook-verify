import { createVerify, createPublicKey } from 'crypto';
import type { KeyObject } from 'crypto';
import { isTimestampValid, isBase64, concatBytes, resolveTolerance } from '../utils/crypto.js';
import type { ProviderVerifier } from '../types.js';

/**
 * Load the SendGrid verification key: PEM, or the bare base64 DER (SPKI) key the
 * SendGrid dashboard and API show, which is wrapped in a PEM header here. Only an
 * EC P-256 key is accepted.
 */
function loadVerificationKey(publicKey: string): KeyObject | null {
  const trimmed = publicKey.trim();
  let pem = trimmed;
  if (!trimmed.startsWith('-----BEGIN')) {
    const base64 = trimmed.replace(/\s+/g, '');
    if (!isBase64(base64)) {
      return null;
    }
    const lines = base64.match(/.{1,64}/g) ?? [];
    pem = `-----BEGIN PUBLIC KEY-----\n${lines.join('\n')}\n-----END PUBLIC KEY-----\n`;
  }
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    return null;
  }
  return key;
}

/**
 * SendGrid webhook verification (Event Webhook)
 *
 * SendGrid sends:
 * - X-Twilio-Email-Event-Webhook-Signature: base64-encoded ECDSA signature (ASN.1 DER)
 * - X-Twilio-Email-Event-Webhook-Timestamp: timestamp
 *
 * The signature is ECDSA P-256 with SHA-256 over the timestamp followed by the
 * raw payload bytes.
 *
 * The secret is the verification key from SendGrid: either the bare base64 key
 * the dashboard shows, or the same key as PEM.
 *
 * For this library, pass signature in format: "<signature>,t=<timestamp>"
 * (passing the headers object to verify() does this for you).
 *
 * @see https://www.twilio.com/docs/sendgrid/for-developers/tracking-events/getting-started-event-webhook-security-features
 */
export const sendgrid: ProviderVerifier = {
  verify(payload, signature, publicKey, options?) {
    if (!payload || !signature || !publicKey) {
      return false;
    }

    const tolerance = resolveTolerance(options, 300);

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

    if (!sig || !isBase64(sig)) {
      return false;
    }

    // The timestamp is required: without it the signed data is the body alone, and an
    // old capture can be replayed with the timestamp moved into the body.
    if (!timestamp || !isTimestampValid(timestamp, tolerance)) {
      return false;
    }

    try {
      const key = loadVerificationKey(publicKey);
      if (!key) {
        return false;
      }
      const verify = createVerify('SHA256');
      verify.update(concatBytes(timestamp, payload));
      return verify.verify(key, Buffer.from(sig, 'base64'));
    } catch {
      return false;
    }
  },
};

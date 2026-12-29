import { createHmac, timingSafeEqual, createVerify, createPublicKey, verify as cryptoVerify } from 'crypto';
import { TextDecoder } from 'util';
import { WebhookConfigError } from '../errors.js';

/**
 * True for a value verification can work on: a string or a Buffer. Anything else
 * (a parsed req.body object, undefined, a number) is refused rather than turned
 * into "[object Object]".
 */
export function isPayload(payload: unknown): payload is string | Buffer {
  return typeof payload === 'string' || Buffer.isBuffer(payload);
}

/**
 * The payload as bytes. A Buffer is used as-is, so a body with invalid UTF-8 is
 * never decoded lossily and re-encoded (which would change the signed bytes).
 */
export function toBuffer(payload: string | Buffer): Buffer {
  return typeof payload === 'string' ? Buffer.from(payload, 'utf8') : payload;
}

/**
 * Concatenate strings (as UTF-8) and Buffers into one Buffer, for signed strings
 * such as "<timestamp>.<body>" where the body must keep its exact bytes.
 */
export function concatBytes(...parts: Array<string | Buffer>): Buffer {
  return Buffer.concat(parts.map((p) => toBuffer(p)));
}

const strictUtf8 = new TextDecoder('utf-8', { fatal: true });

/**
 * Decode the payload as UTF-8, or return null if it is not valid UTF-8.
 * Used only where the body must be parsed (JSON, form data).
 */
export function decodeUtf8Strict(payload: string | Buffer): string | null {
  if (typeof payload === 'string') {
    return payload;
  }
  try {
    return strictUtf8.decode(payload);
  } catch {
    return null;
  }
}

/** True for a non-empty, even-length string of hex digits */
export function isHex(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(value);
}

/** True for a non-empty, correctly padded standard base64 string */
export function isBase64(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length % 4 === 0 &&
    /^[A-Za-z0-9+/]+={0,2}$/.test(value)
  );
}

/**
 * Throw a WebhookConfigError unless the tolerance is a finite, non-negative number.
 * Infinity (or NaN) would switch the timestamp check off.
 */
export function assertTolerance(tolerance: unknown): asserts tolerance is number {
  if (typeof tolerance !== 'number' || !Number.isFinite(tolerance) || tolerance < 0) {
    throw new WebhookConfigError(
      `tolerance must be a finite, non-negative number of seconds (got ${String(tolerance)})`
    );
  }
}

/**
 * The `tolerance` option, validated, or the default when it is not set
 */
export function resolveTolerance(options: unknown, defaultSeconds: number): number {
  const tolerance =
    options && typeof options === 'object' ? (options as { tolerance?: unknown }).tolerance : undefined;
  if (tolerance === undefined) {
    return defaultSeconds;
  }
  assertTolerance(tolerance);
  return tolerance;
}

/**
 * Compute HMAC signature of a payload
 */
export function computeHmac(
  algorithm: 'sha1' | 'sha256' | 'sha512',
  secret: string | Buffer,
  payload: string | Buffer
): Buffer {
  return createHmac(algorithm, secret).update(payload).digest();
}

/**
 * Compute HMAC signature and return as hex string
 */
export function computeHmacHex(
  algorithm: 'sha1' | 'sha256' | 'sha512',
  secret: string | Buffer,
  payload: string | Buffer
): string {
  return computeHmac(algorithm, secret, payload).toString('hex');
}

/**
 * Compute HMAC signature and return as base64 string
 */
export function computeHmacBase64(
  algorithm: 'sha1' | 'sha256' | 'sha512',
  secret: string | Buffer,
  payload: string | Buffer
): string {
  return computeHmac(algorithm, secret, payload).toString('base64');
}

/**
 * Timing-safe string comparison to prevent timing attacks
 */
export function secureCompare(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }

  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);

  if (bufA.length !== bufB.length) {
    // Still do a comparison to prevent timing attacks based on length
    timingSafeEqual(bufA, bufA);
    return false;
  }

  return timingSafeEqual(bufA, bufB);
}

/**
 * Timing-safe buffer comparison
 */
export function secureCompareBuffer(a: Buffer, b: Buffer): boolean {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b)) {
    return false;
  }

  if (a.length !== b.length) {
    timingSafeEqual(a, a);
    return false;
  }

  return timingSafeEqual(a, b);
}

// SPKI DER prefix for an Ed25519 public key (OID 1.3.101.112), followed by the 32 raw key bytes
const ED25519_SPKI_PREFIX = Buffer.from([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

/**
 * Verify an Ed25519 signature (used by Discord).
 *
 * Ed25519 takes no separate digest, so this uses crypto.verify(null, ...):
 * createVerify('Ed25519') throws ERR_CRYPTO_INVALID_DIGEST on every Node version.
 *
 * @param publicKey - hex: the 32-byte raw key (as Discord shows it) or an SPKI DER key
 * @param signature - hex-encoded 64-byte signature
 * @param message - the signed bytes
 */
export function verifyEd25519(
  publicKey: string,
  signature: string,
  message: string | Buffer
): boolean {
  if (!isHex(publicKey) || !isHex(signature) || signature.length !== 128) {
    return false;
  }
  try {
    const keyBytes = Buffer.from(publicKey, 'hex');
    const der = keyBytes.length === 32 ? Buffer.concat([ED25519_SPKI_PREFIX, keyBytes]) : keyBytes;
    const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
    if (key.asymmetricKeyType !== 'ed25519') {
      return false;
    }
    return cryptoVerify(null, toBuffer(message), key, Buffer.from(signature, 'hex'));
  } catch {
    return false;
  }
}

/**
 * Verify an RSA PKCS#1 v1.5 signature
 */
export function verifyRsa(
  publicKey: string,
  signature: string,
  message: string | Buffer,
  algorithm: 'RSA-SHA256' | 'RSA-SHA1' = 'RSA-SHA256',
  encoding: 'base64' | 'hex' = 'base64'
): boolean {
  if (encoding === 'hex' ? !isHex(signature) : !isBase64(signature)) {
    return false;
  }
  try {
    const key = createPublicKey(publicKey);
    if (key.asymmetricKeyType !== 'rsa') {
      return false;
    }
    const verify = createVerify(algorithm);
    verify.update(toBuffer(message));
    return verify.verify(key, Buffer.from(signature, encoding));
  } catch {
    return false;
  }
}

/**
 * Parse a timestamp from various formats and validate it's within tolerance
 */
export function isTimestampValid(
  timestamp: number | string,
  toleranceSeconds: number = 300
): boolean {
  assertTolerance(toleranceSeconds);
  // A string must be all digits: parseInt would read "1700000000abc" as a timestamp.
  if (typeof timestamp === 'string' && !/^\d+$/.test(timestamp)) {
    return false;
  }
  const ts = typeof timestamp === 'string' ? parseInt(timestamp, 10) : timestamp;

  if (!Number.isFinite(ts) || ts <= 0) {
    return false;
  }

  const now = Math.floor(Date.now() / 1000);
  const diff = Math.abs(now - ts);

  return diff <= toleranceSeconds;
}

import {
  computeHmacHex,
  computeHmacBase64,
  secureCompare,
  verifyEd25519,
  verifyRsa,
  isTimestampValid,
  isPayload,
  concatBytes,
  resolveTolerance,
} from './utils/crypto.js';
import { WebhookConfigError } from './errors.js';

export type HmacAlgorithm = 'sha1' | 'sha256' | 'sha512';
export type SignatureEncoding = 'hex' | 'base64';

export interface HmacOptions {
  /** The HMAC algorithm to use */
  algorithm?: HmacAlgorithm;
  /** The encoding of the signature (hex or base64) */
  encoding?: SignatureEncoding;
  /**
   * Prefix the signature must start with (e.g., 'sha256='). When set, a
   * signature without it is rejected; the prefix is stripped before comparing.
   */
  prefix?: string;
}

export interface TimestampHmacOptions extends HmacOptions {
  /** Maximum age of the webhook in seconds (default: 300) */
  tolerance?: number;
  /**
   * Format of the signed payload. Must contain both {timestamp} and {payload}
   * (default: '{timestamp}.{payload}'). Each is replaced once, literally.
   */
  format?: string;
}

const HMAC_ALGORITHMS: readonly HmacAlgorithm[] = ['sha1', 'sha256', 'sha512'];
const SIGNATURE_ENCODINGS: readonly SignatureEncoding[] = ['hex', 'base64'];

/**
 * Validate HMAC options. Unknown algorithms (md5, ...) and encodings (base64url,
 * ...) are programmer errors: they used to fall back silently to the defaults.
 */
function resolveHmacOptions(options: unknown): Required<Omit<HmacOptions, 'prefix'>> & { prefix: string } {
  if (options === undefined || options === null) {
    return { algorithm: 'sha256', encoding: 'hex', prefix: '' };
  }
  if (typeof options !== 'object' || Array.isArray(options)) {
    throw new WebhookConfigError('hmac options must be an object');
  }
  const { algorithm = 'sha256', encoding = 'hex', prefix = '' } = options as Record<string, unknown>;
  if (!HMAC_ALGORITHMS.includes(algorithm as HmacAlgorithm)) {
    throw new WebhookConfigError(
      `Unsupported HMAC algorithm: ${String(algorithm)} (use ${HMAC_ALGORITHMS.join(', ')})`
    );
  }
  if (!SIGNATURE_ENCODINGS.includes(encoding as SignatureEncoding)) {
    throw new WebhookConfigError(
      `Unsupported signature encoding: ${String(encoding)} (use ${SIGNATURE_ENCODINGS.join(', ')})`
    );
  }
  if (typeof prefix !== 'string') {
    throw new WebhookConfigError('hmac prefix must be a string');
  }
  return { algorithm: algorithm as HmacAlgorithm, encoding: encoding as SignatureEncoding, prefix };
}

/**
 * Generic HMAC verification
 *
 * @param payload - The raw request body
 * @param signature - The signature to verify against
 * @param secret - The HMAC secret
 * @param options - Verification options
 * @returns true if the signature is valid
 *
 * @example
 * ```typescript
 * import { hmac } from 'webhook-verify';
 *
 * // Verify a SHA256 HMAC with hex encoding (most common)
 * hmac.verify(payload, signature, secret);
 *
 * // Verify with base64 encoding
 * hmac.verify(payload, signature, secret, { encoding: 'base64' });
 *
 * // Verify SHA1 with 'sha1=' prefix
 * hmac.verify(payload, signature, secret, {
 *   algorithm: 'sha1',
 *   prefix: 'sha1='
 * });
 * ```
 */
function verifyHmac(
  payload: string | Buffer,
  signature: string,
  secret: string | Buffer,
  options: HmacOptions = {}
): boolean {
  const { algorithm, encoding, prefix } = resolveHmacOptions(options);

  if (!isPayload(payload) || payload.length === 0 || typeof signature !== 'string' || !signature) {
    return false;
  }
  if (!(typeof secret === 'string' || Buffer.isBuffer(secret)) || secret.length === 0) {
    return false;
  }

  // The prefix is required when given
  let sig = signature;
  if (prefix) {
    if (!sig.startsWith(prefix)) {
      return false;
    }
    sig = sig.slice(prefix.length);
  }

  // Compute expected signature
  const computed =
    encoding === 'base64'
      ? computeHmacBase64(algorithm, secret, payload)
      : computeHmacHex(algorithm, secret, payload);

  return secureCompare(computed, encoding === 'hex' ? sig.toLowerCase() : sig);
}

/**
 * Generate an HMAC signature
 *
 * @param payload - The data to sign
 * @param secret - The HMAC secret
 * @param options - Signing options
 * @returns The signature string
 */
function signHmac(
  payload: string | Buffer,
  secret: string | Buffer,
  options: HmacOptions = {}
): string {
  const { algorithm, encoding, prefix } = resolveHmacOptions(options);

  const sig =
    encoding === 'base64'
      ? computeHmacBase64(algorithm, secret, payload)
      : computeHmacHex(algorithm, secret, payload);

  return prefix + sig;
}

/**
 * Generic HMAC verification with timestamp validation
 *
 * @param payload - The raw request body
 * @param signature - The signature to verify against
 * @param secret - The HMAC secret
 * @param timestamp - The timestamp (Unix seconds)
 * @param options - Verification options
 * @returns true if the signature is valid and timestamp is fresh
 *
 * @example
 * ```typescript
 * import { hmac } from 'webhook-verify';
 *
 * // Stripe-style: signature over "timestamp.payload"
 * hmac.verifyWithTimestamp(payload, signature, secret, timestamp, {
 *   format: '{timestamp}.{payload}'
 * });
 *
 * // Slack-style: signature over "v0:timestamp:payload"
 * hmac.verifyWithTimestamp(payload, signature, secret, timestamp, {
 *   format: 'v0:{timestamp}:{payload}'
 * });
 * ```
 */
function verifyHmacWithTimestamp(
  payload: string | Buffer,
  signature: string,
  secret: string | Buffer,
  timestamp: number | string,
  options: TimestampHmacOptions = {}
): boolean {
  const { tolerance: _tolerance, format = '{timestamp}.{payload}', ...hmacOptions } = options ?? {};
  const tolerance = resolveTolerance(options, 300);
  resolveHmacOptions(hmacOptions);
  if (typeof format !== 'string' || !format.includes('{payload}') || !format.includes('{timestamp}')) {
    throw new WebhookConfigError('format must be a string containing {timestamp} and {payload}');
  }

  if (!isPayload(payload) || payload.length === 0) {
    return false;
  }
  if (typeof timestamp !== 'string' && typeof timestamp !== 'number') {
    return false;
  }

  // Validate timestamp freshness
  if (!isTimestampValid(timestamp, tolerance)) {
    return false;
  }

  // Build the signed payload from the format string. The body is spliced in as
  // bytes (no lossy UTF-8 round trip) and nothing in it is interpreted: with
  // String.replace and a string replacement, "$$" or "$&" in the body would be
  // treated as replacement patterns.
  const at = format.indexOf('{payload}');
  let before = format.slice(0, at);
  let after = format.slice(at + '{payload}'.length);
  const ts = String(timestamp);
  if (before.includes('{timestamp}')) {
    before = before.replace('{timestamp}', () => ts);
  } else {
    after = after.replace('{timestamp}', () => ts);
  }
  const signedPayload = concatBytes(before, payload, after);

  return verifyHmac(signedPayload, signature, secret, hmacOptions);
}

/**
 * HMAC verification utilities
 */
export const hmac = {
  verify: verifyHmac,
  verifyWithTimestamp: verifyHmacWithTimestamp,
  sign: signHmac,
};

/**
 * Verify an Ed25519 signature
 *
 * @param payload - The message that was signed
 * @param signature - The hex-encoded signature
 * @param publicKey - The hex-encoded public key: 32 raw bytes, or SPKI DER
 * @returns true if the signature is valid, false otherwise (never throws)
 *
 * @example
 * ```typescript
 * import { ed25519 } from 'webhook-verify';
 *
 * // Discord-style verification
 * const message = timestamp + body;
 * ed25519.verify(message, signature, publicKey);
 * ```
 */
function verifyEd25519Signature(
  payload: string | Buffer,
  signature: string,
  publicKey: string
): boolean {
  if (!isPayload(payload) || typeof signature !== 'string' || typeof publicKey !== 'string') {
    return false;
  }
  return verifyEd25519(publicKey, signature, payload);
}

/**
 * Ed25519 signature verification
 */
export const ed25519 = {
  verify: verifyEd25519Signature,
};

export interface RsaOptions {
  /** The RSA algorithm to use */
  algorithm?: 'RSA-SHA256' | 'RSA-SHA1';
  /** The encoding of the signature */
  encoding?: 'base64' | 'hex';
}

/**
 * Verify an RSA signature
 *
 * @param payload - The message that was signed
 * @param signature - The signature (base64 or hex encoded)
 * @param publicKey - The PEM-encoded public key
 * @param options - Verification options
 * @returns true if the signature is valid
 *
 * @example
 * ```typescript
 * import { rsa } from 'webhook-verify';
 *
 * rsa.verify(payload, signature, publicKey);
 * rsa.verify(payload, signature, publicKey, { algorithm: 'RSA-SHA1' });
 * ```
 */
function verifyRsaSignature(
  payload: string | Buffer,
  signature: string,
  publicKey: string,
  options: RsaOptions = {}
): boolean {
  const { algorithm = 'RSA-SHA256', encoding = 'base64' } = options ?? {};
  if (algorithm !== 'RSA-SHA256' && algorithm !== 'RSA-SHA1') {
    throw new WebhookConfigError(`Unsupported RSA algorithm: ${String(algorithm)} (use RSA-SHA256, RSA-SHA1)`);
  }
  if (encoding !== 'base64' && encoding !== 'hex') {
    throw new WebhookConfigError(`Unsupported signature encoding: ${String(encoding)} (use base64, hex)`);
  }
  if (!isPayload(payload) || typeof signature !== 'string' || !signature || typeof publicKey !== 'string' || !publicKey) {
    return false;
  }
  return verifyRsa(publicKey, signature, payload, algorithm, encoding);
}

/**
 * RSA signature verification
 */
export const rsa = {
  verify: verifyRsaSignature,
};

/**
 * Timing-safe string comparison
 *
 * @param a - First string
 * @param b - Second string
 * @returns true if strings are equal
 */
export function timingSafeEqual(a: string, b: string): boolean {
  return secureCompare(a, b);
}

/**
 * Validate that a timestamp is within the allowed tolerance
 *
 * @param timestamp - Unix timestamp in seconds
 * @param tolerance - Maximum age in seconds (default: 300)
 * @returns true if timestamp is fresh
 * @throws WebhookConfigError if tolerance is not a finite, non-negative number
 */
export function validateTimestamp(
  timestamp: number | string,
  tolerance: number = 300
): boolean {
  return isTimestampValid(timestamp, tolerance);
}

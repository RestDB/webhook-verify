import { createHash, createHmac } from 'crypto';
import { secureCompare, decodeUtf8Strict } from '../utils/crypto.js';
import { requireUrlOption, checkMethodOption } from '../utils/options.js';
import { WebhookConfigError } from '../errors.js';
import type { ProviderVerifier, CrystallizeOptions } from '../types.js';

/**
 * Decode one base64url JWT segment into a JSON object, or null
 */
function decodeSegment(segment: string): Record<string, unknown> | null {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
    return null;
  }
  const json = decodeUtf8Strict(Buffer.from(segment, 'base64url'));
  if (json === null) {
    return null;
  }
  try {
    const value: unknown = JSON.parse(json);
    return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/**
 * Verify an HS256 JWT and return its claims, or null. The header must say HS256
 * (so "none" or another algorithm is refused) and the signature is compared in
 * constant time.
 */
function verifyJwt(token: string, secret: string): Record<string, unknown> | null {
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    return null;
  }
  const [headerB64, payloadB64, signatureB64] = parts;

  const header = decodeSegment(headerB64);
  if (!header || header.alg !== 'HS256') {
    return null;
  }

  const expectedSignature = createHmac('sha256', secret).update(`${headerB64}.${payloadB64}`).digest('base64url');
  if (!secureCompare(expectedSignature, signatureB64)) {
    return null;
  }

  return decodeSegment(payloadB64);
}

/** sha256 hex of JSON.stringify(challenge), as Crystallize computes the hmac claim */
function challengeHash(challenge: { url: string; method: string; body: unknown }): string {
  return createHash('sha256').update(JSON.stringify(challenge), 'utf8').digest('hex');
}

/**
 * Query parameters in the received URL that are not in the configured webhook URL
 * (Crystallize adds the GET payload as new query parameters)
 */
function newQueryParams(webhookUrl: string, receivedUrl: string): Record<string, string> | null {
  try {
    const original = new URL(webhookUrl).searchParams;
    const result: Record<string, string> = {};
    for (const [key, value] of new URL(receivedUrl).searchParams) {
      if (!original.has(key)) {
        result[key] = value;
      }
    }
    return result;
  } catch {
    return null;
  }
}

/**
 * Crystallize webhook signature verification
 *
 * The X-Crystallize-Signature header is a JWT signed with HS256 using the tenant's
 * signature secret. Its `hmac` claim is a plain (unkeyed) SHA-256 hex digest of
 *
 *   JSON.stringify({ url, method, body: JSON.parse(rawBody) })
 *
 * where url is the full URL of the request and body is null for an empty body.
 * The token expires about a second after it is issued; a token without a numeric
 * exp is refused, and an expired one is rejected (no leeway, as in Crystallize's
 * own verifier).
 *
 * For GET webhooks Crystallize appends the payload to the configured URL as query
 * parameters. Pass the configured URL as `webhookUrl` (and the received URL as
 * `url`, method 'GET') to check that form as well, as Crystallize's JS API client does.
 *
 * Requires the `url` option.
 *
 * @see https://crystallize.com/docs/developer/apis/signature-verification
 * @see createSignatureVerifier in @crystallize/js-api-client
 */
export const crystallize: ProviderVerifier = {
  validateOptions(options) {
    requireUrlOption(options, 'crystallize');
    checkMethodOption(options, 'crystallize');
    const webhookUrl = (options as CrystallizeOptions).webhookUrl;
    if (webhookUrl !== undefined && (typeof webhookUrl !== 'string' || webhookUrl.length === 0)) {
      throw new WebhookConfigError('crystallize: the webhookUrl option must be a non-empty string');
    }
  },

  verify(payload, signature, secret, options) {
    const opts = options as CrystallizeOptions | undefined;

    if (!opts?.url || !signature || !secret) {
      return false;
    }

    const method = opts.method || 'POST';

    // Verify the JWT
    const claims = verifyJwt(signature, secret);
    if (!claims) {
      return false;
    }

    // Check JWT expiration: a token without a numeric exp never expires, so refuse it
    if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp)) {
      return false;
    }
    if (Math.floor(Date.now() / 1000) > claims.exp) {
      return false;
    }

    const expectedHmac = claims.hmac;
    if (typeof expectedHmac !== 'string') {
      return false;
    }

    // The body is parsed: the hash covers JSON.stringify of the parsed value
    const rawBody = decodeUtf8Strict(payload);
    if (rawBody === null) {
      return false;
    }
    let body: unknown = null;
    if (rawBody.length > 0) {
      try {
        body = JSON.parse(rawBody);
      } catch {
        return false;
      }
    }

    if (secureCompare(challengeHash({ url: opts.url, method, body }), expectedHmac)) {
      return true;
    }

    // GET webhooks: the payload is in the query parameters added to the configured URL
    if (opts.webhookUrl && method.toLowerCase() === 'get') {
      const params = newQueryParams(opts.webhookUrl, opts.url);
      if (params && Object.keys(params).length > 0) {
        return secureCompare(challengeHash({ url: opts.webhookUrl, method, body: params }), expectedHmac);
      }
    }

    return false;
  },
};

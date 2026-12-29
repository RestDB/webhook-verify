import { providers } from './providers/index.js';
import { getSignature, getHeaderNames } from './headers.js';
import type { Headers } from './headers.js';
import type { Provider, VerifyOptions } from './types.js';
import { WebhookConfigError } from './errors.js';
import { assertOptions } from './utils/options.js';

/** True if `name` is an own property of the provider registry */
function hasProvider(name: unknown): name is Provider {
  return typeof name === 'string' && Object.prototype.hasOwnProperty.call(providers, name);
}

/**
 * Verify a webhook signature from a supported provider
 *
 * @param provider - The webhook provider name
 * @param payload - The raw request body (string or Buffer)
 * @param signatureOrHeaders - The signature string OR request headers object
 * @param secret - The webhook secret, API key, or public key
 * @param options - Provider-specific options (e.g., timestamp tolerance, additionalSecrets)
 * @returns true if the signature is valid. false for anything that depends on the
 *   request: missing or empty signature headers, headers that are not an object, a
 *   malformed or wrong signature, a stale timestamp, a payload that is not a string
 *   or Buffer, and a missing or empty secret.
 * @throws WebhookConfigError only for programmer errors: an unknown provider name,
 *   a missing required option (such as `url`), or an invalid option value (such
 *   as a non-finite `tolerance`). A request can never make verify() throw.
 *
 * @example
 * ```typescript
 * import { verify } from 'webhook-verify';
 *
 * // Pass headers directly (recommended)
 * const isValid = verify('stripe', req.rawBody, req.headers, webhookSecret);
 *
 * // Or pass signature string manually
 * const isValid = verify('stripe', body, signatureString, webhookSecret);
 *
 * // With custom timestamp tolerance
 * const isValid = verify('stripe', body, req.headers, secret, { tolerance: 600 });
 *
 * // With additional secrets for key rotation
 * const isValid = verify('stripe', body, req.headers, newSecret, {
 *   additionalSecrets: [oldSecret]
 * });
 * ```
 */
export function verify(
  provider: Provider,
  payload: string | Buffer,
  signatureOrHeaders: string | Headers,
  secret: string,
  options?: VerifyOptions
): boolean {
  if (!hasProvider(provider)) {
    throw new WebhookConfigError(`Unknown webhook provider: ${String(provider)}`);
  }
  const verifier = providers[provider];

  // Configuration mistakes are reported even when the request has no signature
  assertOptions(verifier, options);

  let signature: string;

  if (typeof signatureOrHeaders === 'string') {
    // Direct signature string
    signature = signatureOrHeaders;
  } else if (signatureOrHeaders && typeof signatureOrHeaders === 'object' && !Array.isArray(signatureOrHeaders)) {
    // Headers object - extract signature. Missing headers are a bad request: false.
    const sigData = getSignature(provider, signatureOrHeaders);
    if (!sigData) {
      return false;
    }
    signature = sigData.signature;
  } else {
    return false;
  }

  // The primary secret first, then additionalSecrets. An empty or missing secret is
  // skipped: an HMAC keyed with '' is something anyone can compute. (A Buffer secret
  // from an untyped caller still works.) additionalSecrets must be an
  // array: a string would be spread into one-character secrets.
  const extra = Array.isArray(options?.additionalSecrets) ? options.additionalSecrets : [];
  const secrets = [secret, ...extra].filter(
    (s) => (typeof s === 'string' || Buffer.isBuffer(s)) && s.length > 0
  );
  return secrets.some((s) => verifier.verify(payload, signature, s, options));
}

/**
 * Get a list of all supported providers
 */
export function getSupportedProviders(): Provider[] {
  return Object.keys(providers) as Provider[];
}

/**
 * Check if a provider is supported
 */
export function isProviderSupported(provider: string): provider is Provider {
  return hasProvider(provider);
}

// Re-export types
export type { Provider, VerifyOptions, BaseOptions, TimestampOptions, TwilioOptions, MailchimpOptions, CrystallizeOptions, SquareOptions, HubSpotOptions, VippsOptions } from './types.js';

export { WebhookConfigError } from './errors.js';

// Re-export individual providers for direct access
export * from './providers/index.js';

// Re-export generic algorithm handlers
export {
  hmac,
  ed25519,
  rsa,
  timingSafeEqual,
  validateTimestamp,
} from './algorithms.js';

export type { HmacAlgorithm, SignatureEncoding, HmacOptions, TimestampHmacOptions, RsaOptions } from './algorithms.js';

// Re-export header extraction helpers
export { getSignature, getHeaderNames } from './headers.js';

export type { SignatureData, Headers } from './headers.js';

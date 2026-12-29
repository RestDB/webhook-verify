import { WebhookConfigError } from '../errors.js';
import { isPayload, resolveTolerance } from './crypto.js';
import type { ProviderVerifier, VerifyOptions } from '../types.js';

/**
 * Throw a WebhookConfigError if the options are not an object, if `tolerance` is
 * set to something other than a finite, non-negative number, or if the
 * provider's own option check fails (for example a missing `url`).
 */
export function assertOptions(verifier: ProviderVerifier, options: unknown): void {
  if (options !== undefined && options !== null && (typeof options !== 'object' || Array.isArray(options))) {
    throw new WebhookConfigError('options must be an object');
  }
  resolveTolerance(options, 0);
  verifier.validateOptions?.(options as VerifyOptions | undefined);
}

/**
 * Throw a WebhookConfigError unless options.url is a non-empty string
 */
export function requireUrlOption(options: unknown, provider: string): void {
  const url = options && typeof options === 'object' ? (options as { url?: unknown }).url : undefined;
  if (typeof url !== 'string' || url.length === 0) {
    throw new WebhookConfigError(`${provider} verification requires the url option`);
  }
}

/**
 * Throw a WebhookConfigError if options.method is set to something other than a
 * non-empty string
 */
export function checkMethodOption(options: unknown, provider: string): void {
  const method = options && typeof options === 'object' ? (options as { method?: unknown }).method : undefined;
  if (method !== undefined && (typeof method !== 'string' || method.length === 0)) {
    throw new WebhookConfigError(`${provider}: the method option must be a non-empty string`);
  }
}

/** A secret verification can use: a non-empty string, or a non-empty Buffer from untyped callers */
function isUsableSecret(secret: unknown): boolean {
  return (typeof secret === 'string' || Buffer.isBuffer(secret)) && secret.length > 0;
}

/**
 * Wrap a provider so that everything that depends on the request returns false:
 * a payload that is not a string or Buffer, a signature that is not a non-empty
 * string (an array from a repeated header, a number, undefined), and any error
 * thrown while parsing or verifying. Only WebhookConfigError (a programmer error)
 * is thrown. A missing or empty secret returns false (fail closed).
 */
export function guard(verifier: ProviderVerifier): ProviderVerifier {
  return {
    validateOptions: verifier.validateOptions,
    verify(payload, signature, secret, options) {
      assertOptions(verifier, options);
      if (!isPayload(payload) || typeof signature !== 'string' || signature.length === 0 || !isUsableSecret(secret)) {
        return false;
      }
      try {
        return verifier.verify(payload, signature, secret, options) === true;
      } catch (err) {
        if (err instanceof WebhookConfigError) {
          throw err;
        }
        return false;
      }
    },
  };
}

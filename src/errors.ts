/**
 * Thrown for programmer errors only: an unknown provider name, a missing required
 * option (such as `url`), or an invalid option value (such as an unknown HMAC
 * algorithm or a non-finite `tolerance`).
 *
 * Anything that depends on the incoming request (a missing header, a malformed
 * signature, a bad body) never throws: verification returns false instead.
 */
export class WebhookConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WebhookConfigError';
  }
}

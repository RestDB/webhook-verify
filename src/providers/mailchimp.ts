import { computeHmacBase64, secureCompare, decodeUtf8Strict } from '../utils/crypto.js';
import { requireUrlOption } from '../utils/options.js';
import type { ProviderVerifier, MailchimpOptions } from '../types.js';

/**
 * Mailchimp Transactional (Mandrill) webhook verification
 *
 * Mailchimp Transactional sends an X-Mandrill-Signature header. The signature is
 * HMAC-SHA1, base64-encoded, keyed with the webhook's authentication key, over:
 *
 *   the webhook URL, exactly as entered in Mailchimp Transactional,
 *   followed by each POST key and its value, sorted by key, with no delimiter
 *
 * The payload is the raw form-encoded body (mandrill_events=...). Requires the
 * `url` option.
 *
 * (Mailchimp Marketing webhooks are not signed; this provider is for Transactional.)
 *
 * @see https://mailchimp.com/developer/transactional/guides/track-respond-activity-webhooks/#authenticating-webhook-requests
 */
export const mailchimp: ProviderVerifier = {
  validateOptions(options) {
    requireUrlOption(options, 'mailchimp');
  },

  verify(payload, signature, secret, options) {
    const url = (options as MailchimpOptions | undefined)?.url;
    if (!payload || !signature || !secret || !url) {
      return false;
    }

    const body = decodeUtf8Strict(payload);
    if (body === null) {
      return false;
    }

    // Parse the form body. A repeated key is refused: Mandrill never sends one,
    // and frameworks disagree on which value wins.
    const params = new Map<string, string>();
    for (const [key, value] of new URLSearchParams(body)) {
      if (params.has(key)) {
        return false;
      }
      params.set(key, value);
    }

    // Sort by key (code-unit order, as Mailchimp's Node sample does with sort())
    let signedData = url;
    for (const key of [...params.keys()].sort()) {
      signedData += key + params.get(key);
    }

    const computed = computeHmacBase64('sha1', secret, signedData);
    return secureCompare(computed, signature);
  },
};

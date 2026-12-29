import type { Provider } from './types.js';
import { WebhookConfigError } from './errors.js';

/**
 * Extracted signature data from request headers
 */
export interface SignatureData {
  /** The signature string (formatted for verify()) */
  signature: string;
  /** Raw signature value from header */
  rawSignature?: string;
  /** Timestamp (if applicable) */
  timestamp?: string;
  /** Message ID (for Svix-based providers) */
  messageId?: string;
  /** Event type (if available in headers) */
  eventType?: string;
}

/**
 * Headers object type (case-insensitive access)
 */
export type Headers = Record<string, string | string[] | undefined>;

/**
 * Get header value (handles case-insensitivity and arrays)
 */
function getHeader(headers: Headers, name: string): string | undefined {
  const nameLower = name.toLowerCase();

  // Search through all headers case-insensitively
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === nameLower) {
      // Handle array values (a repeated header): the first one is used
      const first = Array.isArray(value) ? value[0] : value;
      // Anything but a non-empty string counts as missing
      return typeof first === 'string' && first.length > 0 ? first : undefined;
    }
  }

  return undefined;
}

function isKnownProvider(provider: unknown): provider is Provider {
  return typeof provider === 'string' && Object.prototype.hasOwnProperty.call(providerHeaders, provider);
}

/**
 * Header configurations for each provider
 */
const providerHeaders: Record<Provider, (headers: Headers) => SignatureData | null> = {
  stripe: (headers) => {
    const signature = getHeader(headers, 'stripe-signature');
    if (!signature) return null;
    return { signature, rawSignature: signature };
  },

  github: (headers) => {
    const signature = getHeader(headers, 'x-hub-signature-256');
    const event = getHeader(headers, 'x-github-event');
    if (!signature) return null;
    return { signature, rawSignature: signature, eventType: event };
  },

  shopify: (headers) => {
    const signature = getHeader(headers, 'x-shopify-hmac-sha256');
    const topic = getHeader(headers, 'x-shopify-topic');
    if (!signature) return null;
    return { signature, rawSignature: signature, eventType: topic };
  },

  slack: (headers) => {
    const signature = getHeader(headers, 'x-slack-signature');
    const timestamp = getHeader(headers, 'x-slack-request-timestamp');
    if (!signature || !timestamp) return null;
    // Format for verify(): "v0=<sig>,t=<timestamp>"
    return {
      signature: `${signature},t=${timestamp}`,
      rawSignature: signature,
      timestamp,
    };
  },

  twilio: (headers) => {
    const signature = getHeader(headers, 'x-twilio-signature');
    if (!signature) return null;
    return { signature, rawSignature: signature };
  },

  discord: (headers) => {
    const signature = getHeader(headers, 'x-signature-ed25519');
    const timestamp = getHeader(headers, 'x-signature-timestamp');
    if (!signature || !timestamp) return null;
    // Format for verify(): "<sig>,t=<timestamp>"
    return {
      signature: `${signature},t=${timestamp}`,
      rawSignature: signature,
      timestamp,
    };
  },

  linear: (headers) => {
    const signature = getHeader(headers, 'linear-signature');
    if (!signature) return null;
    return { signature, rawSignature: signature };
  },

  vercel: (headers) => {
    const signature = getHeader(headers, 'x-vercel-signature');
    if (!signature) return null;
    return { signature, rawSignature: signature };
  },

  svix: (headers) => {
    const signature = getHeader(headers, 'svix-signature');
    const timestamp = getHeader(headers, 'svix-timestamp');
    const messageId = getHeader(headers, 'svix-id');
    if (!signature || !timestamp || !messageId) return null;
    // Format for verify(): "<sig>,t=<timestamp>,id=<messageId>"
    return {
      signature: `${signature},t=${timestamp},id=${messageId}`,
      rawSignature: signature,
      timestamp,
      messageId,
    };
  },

  clerk: (headers) => {
    // Clerk uses Svix headers
    return providerHeaders.svix(headers);
  },

  sendgrid: (headers) => {
    const signature = getHeader(headers, 'x-twilio-email-event-webhook-signature');
    const timestamp = getHeader(headers, 'x-twilio-email-event-webhook-timestamp');
    if (!signature) return null;
    // Format for verify(): "<sig>,t=<timestamp>" if timestamp exists
    const sig = timestamp ? `${signature},t=${timestamp}` : signature;
    return {
      signature: sig,
      rawSignature: signature,
      timestamp,
    };
  },

  paddle: (headers) => {
    const signature = getHeader(headers, 'paddle-signature');
    if (!signature) return null;
    return { signature, rawSignature: signature };
  },

  intercom: (headers) => {
    const signature = getHeader(headers, 'x-hub-signature');
    if (!signature) return null;
    return { signature, rawSignature: signature };
  },

  mailchimp: (headers) => {
    const signature = getHeader(headers, 'x-mailchimp-signature');
    if (!signature) return null;
    return { signature, rawSignature: signature };
  },

  gitlab: (headers) => {
    const token = getHeader(headers, 'x-gitlab-token');
    const event = getHeader(headers, 'x-gitlab-event');
    if (!token) return null;
    return { signature: token, rawSignature: token, eventType: event };
  },

  homeassistant: (headers) => {
    const token = getHeader(headers, 'x-ha-secret');
    if (!token) return null;
    return { signature: token, rawSignature: token };
  },

  typeform: (headers) => {
    const signature = getHeader(headers, 'typeform-signature');
    if (!signature) return null;
    return { signature, rawSignature: signature };
  },

  crystallize: (headers) => {
    const signature = getHeader(headers, 'x-crystallize-signature');
    if (!signature) return null;
    return { signature, rawSignature: signature };
  },

  zendesk: (headers) => {
    const signature = getHeader(headers, 'x-zendesk-webhook-signature');
    const timestamp = getHeader(headers, 'x-zendesk-webhook-signature-timestamp');
    if (!signature || !timestamp) return null;
    // Format for verify(): "signature,t=timestamp"
    return {
      signature: `${signature},t=${timestamp}`,
      rawSignature: signature,
      timestamp,
    };
  },

  square: (headers) => {
    const signature = getHeader(headers, 'x-square-hmacsha256-signature');
    if (!signature) return null;
    return { signature, rawSignature: signature };
  },

  hubspot: (headers) => {
    const signature = getHeader(headers, 'x-hubspot-signature-v3');
    const timestamp = getHeader(headers, 'x-hubspot-request-timestamp');
    if (!signature || !timestamp) return null;
    // Format for verify(): "signature,t=timestamp"
    return {
      signature: `${signature},t=${timestamp}`,
      rawSignature: signature,
      timestamp,
    };
  },

  vipps: (headers) => {
    const authorization = getHeader(headers, 'authorization');
    const date = getHeader(headers, 'x-ms-date');
    const contentHash = getHeader(headers, 'x-ms-content-sha256');
    if (!authorization || !date || !contentHash) return null;
    // Authorization: HMAC-SHA256 SignedHeaders=...&Signature=<base64>
    const signature = /Signature=([^&\s]+)/.exec(authorization)?.[1];
    if (!signature) return null;
    // Pipe-delimited: the RFC1123 date contains a comma
    return {
      signature: `${signature}|t=${date}|c=${contentHash}`,
      rawSignature: authorization,
      timestamp: date,
    };
  },

  segment: (headers) => {
    const signature = getHeader(headers, 'x-signature');
    if (!signature) return null;
    return { signature, rawSignature: signature };
  },
};

/**
 * Extract signature data from request headers for a specific provider
 *
 * @param provider - The webhook provider name
 * @param headers - Request headers object
 * @returns Signature data object, or null if required headers are missing or
 *   `headers` is not an object
 * @throws WebhookConfigError for an unknown provider name
 *
 * @example
 * ```typescript
 * import { verify, getSignature } from 'webhook-verify';
 *
 * // Express
 * app.post('/webhook/stripe', express.raw({ type: 'application/json' }), (req, res) => {
 *   const sig = getSignature('stripe', req.headers);
 *   if (!sig) {
 *     return res.status(400).send('Missing signature');
 *   }
 *   const isValid = verify('stripe', req.body, sig.signature, secret);
 * });
 *
 * // Codehooks.io
 * app.post('/webhook/slack', async (req, res) => {
 *   const sig = getSignature('slack', req.headers);
 *   if (!sig) {
 *     return res.status(400).json({ error: 'Missing signature' });
 *   }
 *   // sig.signature is pre-formatted with timestamp for verify()
 *   const isValid = verify('slack', req.rawBody, sig.signature, secret);
 * });
 * ```
 */
export function getSignature(provider: Provider, headers: Headers): SignatureData | null {
  if (!isKnownProvider(provider)) {
    throw new WebhookConfigError(`Unknown webhook provider: ${String(provider)}`);
  }
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) {
    return null;
  }

  return providerHeaders[provider](headers);
}

/**
 * Get the expected header name(s) for a provider
 *
 * @param provider - The webhook provider name
 * @returns Object with header names for this provider
 *
 * @example
 * ```typescript
 * const headers = getHeaderNames('stripe');
 * // { signature: 'stripe-signature' }
 *
 * const headers = getHeaderNames('slack');
 * // { signature: 'x-slack-signature', timestamp: 'x-slack-request-timestamp' }
 * ```
 */
export function getHeaderNames(provider: Provider): Record<string, string> {
  const headerMap: Record<Provider, Record<string, string>> = {
    stripe: { signature: 'stripe-signature' },
    github: { signature: 'x-hub-signature-256', event: 'x-github-event' },
    shopify: { signature: 'x-shopify-hmac-sha256', topic: 'x-shopify-topic' },
    slack: { signature: 'x-slack-signature', timestamp: 'x-slack-request-timestamp' },
    twilio: { signature: 'x-twilio-signature' },
    discord: { signature: 'x-signature-ed25519', timestamp: 'x-signature-timestamp' },
    linear: { signature: 'linear-signature' },
    vercel: { signature: 'x-vercel-signature' },
    svix: { signature: 'svix-signature', timestamp: 'svix-timestamp', id: 'svix-id' },
    clerk: { signature: 'svix-signature', timestamp: 'svix-timestamp', id: 'svix-id' },
    sendgrid: { signature: 'x-twilio-email-event-webhook-signature', timestamp: 'x-twilio-email-event-webhook-timestamp' },
    paddle: { signature: 'paddle-signature' },
    intercom: { signature: 'x-hub-signature' },
    mailchimp: { signature: 'x-mailchimp-signature' },
    gitlab: { token: 'x-gitlab-token', event: 'x-gitlab-event' },
    homeassistant: { token: 'x-ha-secret' },
    typeform: { signature: 'typeform-signature' },
    crystallize: { signature: 'x-crystallize-signature' },
    zendesk: { signature: 'x-zendesk-webhook-signature', timestamp: 'x-zendesk-webhook-signature-timestamp' },
    square: { signature: 'x-square-hmacsha256-signature' },
    hubspot: { signature: 'x-hubspot-signature-v3', timestamp: 'x-hubspot-request-timestamp' },
    segment: { signature: 'x-signature' },
    vipps: { signature: 'authorization', timestamp: 'x-ms-date', contentHash: 'x-ms-content-sha256' },
  };

  if (!Object.prototype.hasOwnProperty.call(headerMap, provider)) {
    throw new WebhookConfigError(`Unknown webhook provider: ${String(provider)}`);
  }
  return headerMap[provider];
}

/**
 * Supported webhook providers
 */
export type Provider =
  | 'stripe'
  | 'github'
  | 'shopify'
  | 'slack'
  | 'twilio'
  | 'discord'
  | 'linear'
  | 'vercel'
  | 'svix'
  | 'clerk'
  | 'sendgrid'
  | 'paddle'
  | 'intercom'
  | 'mailchimp'
  | 'gitlab'
  | 'typeform'
  | 'crystallize'
  | 'zendesk'
  | 'square'
  | 'hubspot'
  | 'segment'
  | 'homeassistant'
  | 'vipps';

/**
 * Base options available to all providers
 */
export interface BaseOptions {
  /**
   * Additional secrets to try if the primary secret fails.
   * Useful for secret rotation - allows accepting both old and new secrets
   * during a transition period.
   */
  additionalSecrets?: string[];
}

/**
 * Options for providers that support timestamp tolerance
 */
export interface TimestampOptions extends BaseOptions {
  /**
   * Maximum age of the webhook in seconds (default: 300 = 5 minutes)
   */
  tolerance?: number;
}

/**
 * Twilio-specific options requiring the request URL
 */
export interface TwilioOptions extends BaseOptions {
  /**
   * The full URL of the webhook endpoint (required for Twilio validation)
   */
  url: string;
}

/**
 * Mailchimp Transactional (Mandrill) options requiring the webhook URL
 */
export interface MailchimpOptions extends BaseOptions {
  /**
   * The webhook URL exactly as entered in Mailchimp Transactional
   * (required: it is part of the signed data)
   */
  url: string;
}

/**
 * Crystallize-specific options requiring URL and method
 */
export interface CrystallizeOptions extends BaseOptions {
  /**
   * The full URL of the request, including https:// and any query string
   * (required for Crystallize validation)
   */
  url: string;
  /**
   * The HTTP method (default: 'POST')
   */
  method?: string;
  /**
   * For GET webhooks: the webhook URL as configured in Crystallize. Query
   * parameters in `url` that are not in `webhookUrl` are then checked as the
   * payload, as Crystallize's JS API client does.
   */
  webhookUrl?: string;
}

/**
 * Square-specific options requiring the request URL
 */
export interface SquareOptions extends BaseOptions {
  /**
   * The full URL of the webhook endpoint (required for Square validation)
   */
  url: string;
}

/**
 * HubSpot-specific options requiring URL and method
 */
export interface HubSpotOptions extends BaseOptions {
  /**
   * The full URL of the webhook endpoint (required for HubSpot v3 validation)
   */
  url: string;
  /**
   * The HTTP method (default: 'POST')
   */
  method?: string;
  /**
   * Maximum age of the webhook in seconds (default: 300 = 5 minutes)
   */
  tolerance?: number;
}

/**
 * Vipps MobilePay-specific options requiring the registered webhook URL
 */
export interface VippsOptions extends BaseOptions {
  /**
   * The full URL of the webhook endpoint as registered with Vipps
   * (required: host and path-and-query are taken from it)
   */
  url: string;
  /**
   * The HTTP method (default: 'POST')
   */
  method?: string;
  /**
   * Maximum age of the webhook in seconds (default: 300 = 5 minutes)
   */
  tolerance?: number;
}

/**
 * Provider-specific verification options
 */
export type VerifyOptions = BaseOptions | TimestampOptions | TwilioOptions | MailchimpOptions | CrystallizeOptions | SquareOptions | HubSpotOptions | VippsOptions;

/**
 * Internal interface for provider verification functions
 */
export interface ProviderVerifier {
  /**
   * Verify a webhook payload
   * @param payload - The raw request body (string or Buffer)
   * @param signature - The signature from the webhook header
   * @param secret - The webhook secret or public key
   * @param options - Provider-specific options
   * @returns true if the signature is valid, false otherwise (including for any
   *   malformed request input)
   * @throws WebhookConfigError for programmer errors only, such as a missing
   *   required option
   */
  verify(
    payload: string | Buffer,
    signature: string,
    secret: string,
    options?: VerifyOptions
  ): boolean;

  /**
   * Check the options for programmer errors (a missing required option, an
   * invalid value) and throw a WebhookConfigError. Called before the request
   * is looked at, so a configuration mistake surfaces even when a request
   * arrives without signature headers.
   */
  validateOptions?(options?: VerifyOptions): void;
}

/**
 * Registry of all provider verifiers
 */
export type ProviderRegistry = Record<Provider, ProviderVerifier>;

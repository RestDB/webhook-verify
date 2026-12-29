# webhook-verify

[![npm version](https://img.shields.io/npm/v/webhook-verify.svg)](https://www.npmjs.com/package/webhook-verify)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Works with Codehooks.io](https://img.shields.io/badge/works%20with-codehooks.io-blue)](https://codehooks.io)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](https://www.npmjs.com/package/webhook-verify)

**One API for all your webhooks.** Verify signatures from Stripe, GitHub, Shopify, Slack, and 18 other providers with a single, consistent interface.

```typescript
// Same pattern for every provider
verify('stripe', payload, headers, secret);
verify('github', payload, headers, secret);
verify('shopify', payload, headers, secret);
```

**Why use this?**

- **Multi-provider apps** - Building a SaaS that receives webhooks from Stripe, GitHub, and Slack? Use one library instead of three.
- **Zero dependencies** - Just Node.js crypto. No dependency tree to audit.
- **Unified API** - Stop reading different docs for each provider's signature scheme. HMAC, Ed25519, RSA - it's all just `verify()`.
- **Key rotation built-in** - Rotate secrets without downtime using `additionalSecrets`.

Built and maintained by [Codehooks.io](https://codehooks.io) - the serverless backend platform for webhook integrations.

## Installation

```bash
npm install webhook-verify
```

## Quick Start

```typescript
import { verify } from 'webhook-verify';

// Pass headers directly - signature is extracted automatically
const isValid = verify('stripe', req.rawBody, req.headers, webhookSecret);

if (!isValid) {
  return res.status(401).send('Invalid signature');
}
```

> **Important:** You must use the **raw request body** (exact bytes) for verification. Parsed JSON won't work because signatures are computed over the original bytes. See [Raw Body Handling](#raw-body-handling) for setup instructions.

## Supported Providers

| Provider  | Header                                   | Method                  |
| --------- | ---------------------------------------- | ----------------------- |
| Stripe    | `Stripe-Signature`                       | HMAC-SHA256 + timestamp |
| GitHub    | `X-Hub-Signature-256`                    | HMAC-SHA256             |
| Shopify   | `X-Shopify-Hmac-Sha256`                  | HMAC-SHA256 (base64)    |
| Slack     | `X-Slack-Signature`                      | HMAC-SHA256 + timestamp |
| Twilio    | `X-Twilio-Signature`                     | HMAC-SHA1 (URL + params, or `bodySHA256` for JSON) |
| Discord   | `X-Signature-Ed25519`                    | Ed25519                 |
| Linear    | `Linear-Signature`                       | HMAC-SHA256 + `webhookTimestamp` |
| Vercel    | `x-vercel-signature`                     | HMAC-SHA1               |
| Svix      | `svix-signature`                         | HMAC-SHA256 + timestamp |
| Clerk     | `svix-signature`                         | HMAC-SHA256 (Svix)      |
| SendGrid  | `X-Twilio-Email-Event-Webhook-Signature` | ECDSA P-256 + timestamp |
| Paddle    | `Paddle-Signature`                       | HMAC-SHA256 + timestamp |
| Intercom  | `X-Hub-Signature`                        | HMAC-SHA1               |
| Mailchimp (Transactional) | `X-Mandrill-Signature`   | HMAC-SHA1 (base64, URL + POST params) |
| GitLab    | `X-Gitlab-Token`                         | Token comparison        |
| Home Assistant | `X-HA-Secret`                       | Token comparison        |
| Typeform  | `Typeform-Signature`                     | HMAC-SHA256 (base64)    |
| Crystallize | `X-Crystallize-Signature`              | JWT (HS256) + SHA-256 of the request |
| Zendesk   | `X-Zendesk-Webhook-Signature`            | HMAC-SHA256 + timestamp |
| Square    | `x-square-hmacsha256-signature`          | HMAC-SHA256             |
| HubSpot   | `X-HubSpot-Signature-V3`                 | HMAC-SHA256 + timestamp |
| Segment   | `X-Signature`                            | HMAC-SHA1               |
| Vipps     | `Authorization` (Azure APIM)             | HMAC-SHA256 + timestamp |

What to pass as `secret` where it isn't simply "the webhook secret":

- **Discord** - the application's public key from the Developer Portal (hex)
- **SendGrid** - the verification key, as the dashboard shows it (bare base64) or as PEM
- **Paddle** - the notification destination's secret key (`pdl_ntfset_...`), not a public key
- **Mailchimp** - the Mailchimp Transactional (Mandrill) webhook key; also pass `{ url }`
- **Crystallize** - the tenant's signature secret; also pass `{ url }`
- **Twilio** - the account auth token; also pass `{ url }`

## API

### `verify(provider, payload, signatureOrHeaders, secret, options?)`

Verify a webhook signature.

```typescript
function verify(
  provider: Provider,
  payload: string | Buffer,
  signatureOrHeaders: string | Headers,
  secret: string,
  options?: VerifyOptions
): boolean;
```

**Parameters:**

- `provider` - The webhook provider name
- `payload` - The raw request body (string or Buffer)
- `signatureOrHeaders` - Either the request headers object OR a signature string
- `secret` - The webhook secret, API key, or public key
- `options` - Provider-specific options

**Returns:** `true` if the signature is valid, `false` otherwise. See [Errors: false vs. throw](#errors-false-vs-throw).

**Throws:** `WebhookConfigError` for programmer errors only (unknown provider, missing required option such as `url`, invalid option value). Never for anything in the request.

```typescript
import { verify } from 'webhook-verify';

// Recommended: Pass headers directly
const isValid = verify('stripe', req.rawBody, req.headers, secret);

// Also works: Pass signature string manually
const isValid = verify('stripe', req.rawBody, signatureString, secret);
```

### Errors: false vs. throw

`verify()` (and the provider and algorithm helpers) **return `false`** for anything
that depends on the incoming request, so a request can never make them throw:

- a missing or empty signature header, or `headers` that is undefined or not an object
- a signature that is malformed, not a string (e.g. an array from a repeated header), bad base64/hex, an invalid JWT
- a body that is invalid JSON or form data where the provider parses it
- a stale timestamp
- a payload that is not a string or Buffer (e.g. a parsed `req.body` object)
- a missing or empty secret (fails closed)

They **throw a `WebhookConfigError`** only for programmer errors, which you fix in
your code:

- an unknown provider name
- a missing required option (`url` for Twilio, Square, HubSpot, Vipps, Crystallize and Mailchimp)
- an invalid option value: `tolerance` that isn't a finite, non-negative number;
  an unknown `algorithm` or `encoding` in `hmac` options; a `format` without
  `{timestamp}` and `{payload}`

So there is no need to wrap `verify()` in try/catch to handle bad requests: check
the boolean and respond 401. Don't catch `WebhookConfigError` and carry on.

```typescript
import { verify } from 'webhook-verify';

if (!verify('stripe', req.rawBody, req.headers, secret)) {
  return res.status(401).send('Invalid signature');
}
```

### `getSupportedProviders()`

Returns an array of all supported provider names.

### `isProviderSupported(provider)`

Check if a provider is supported.

## Raw Body Handling

Webhook signatures are computed over the **exact bytes** sent by the provider. You must use the raw, unparsed request body - not `JSON.parse(body)` or similar.

### Codehooks.io

Codehooks.io provides `req.rawBody` automatically:

```typescript
import { app } from 'codehooks-js';
import { verify } from 'webhook-verify';

app.post('/webhook', async (req, res) => {
  // ✅ Use req.rawBody (the raw bytes)
  const isValid = verify('github', req.rawBody, req.headers, secret);

  // ❌ Don't use req.body (parsed JSON)
  // const isValid = verify('github', JSON.stringify(req.body), req.headers, secret);
});

export default app.init();
```

### Express.js / Node.js

Use `express.raw()` middleware to capture the raw body:

```typescript
import express from 'express';
import { verify } from 'webhook-verify';

const app = express();

// Apply raw body parser to webhook routes
app.post(
  '/webhook/stripe',
  express.raw({ type: 'application/json' }),
  (req, res) => {
    // req.body is a Buffer containing the raw bytes
    const isValid = verify('stripe', req.body, req.headers, secret);
  }
);

// For other routes, you can still use JSON parsing
app.use(express.json());
```

### Why Raw Body Matters

```typescript
// Original webhook payload from provider
'{"id":123,"name":"test"}';

// After JSON.parse() + JSON.stringify()
'{"id":123,"name":"test"}'; // Might look the same...

// But sometimes:
'{"name":"test","id":123}'; // Key order changed!
'{ "id": 123, "name": "test" }'; // Whitespace changed!

// The signature won't match because the bytes are different
```

## Provider Examples

### Stripe

```typescript
import { verify } from 'webhook-verify';

app.post(
  '/webhook/stripe',
  express.raw({ type: 'application/json' }),
  (req, res) => {
    const isValid = verify(
      'stripe',
      req.body,
      req.headers,
      process.env.STRIPE_WEBHOOK_SECRET
    );

    if (!isValid) {
      return res.status(401).send('Invalid signature');
    }

    const event = JSON.parse(req.body);
    // Process webhook...
  }
);
```

### GitHub

```typescript
import { verify } from 'webhook-verify';

app.post(
  '/webhook/github',
  express.raw({ type: 'application/json' }),
  (req, res) => {
    const isValid = verify(
      'github',
      req.body,
      req.headers,
      process.env.GITHUB_WEBHOOK_SECRET
    );

    if (!isValid) {
      return res.status(401).send('Invalid signature');
    }

    const event = req.headers['x-github-event']; // e.g., "push", "pull_request"
    // Process webhook...
  }
);
```

### Shopify

```typescript
import { verify } from 'webhook-verify';

app.post(
  '/webhook/shopify',
  express.raw({ type: 'application/json' }),
  (req, res) => {
    const isValid = verify(
      'shopify',
      req.body,
      req.headers,
      process.env.SHOPIFY_WEBHOOK_SECRET
    );

    if (!isValid) {
      return res.status(401).send('Invalid signature');
    }

    const topic = req.headers['x-shopify-topic']; // e.g., "orders/create"
    // Process webhook...
  }
);
```

### Slack

```typescript
import { verify } from 'webhook-verify';

app.post(
  '/webhook/slack',
  express.raw({ type: 'application/x-www-form-urlencoded' }),
  (req, res) => {
    // Slack requires both signature and timestamp - handled automatically
    const isValid = verify(
      'slack',
      req.body,
      req.headers,
      process.env.SLACK_SIGNING_SECRET
    );

    if (!isValid) {
      return res.status(401).send('Invalid signature');
    }

    // Process webhook...
  }
);
```

### Twilio

```typescript
import { verify } from 'webhook-verify';

app.post(
  '/webhook/twilio',
  // The raw body: a parsed req.body object returns false
  express.raw({ type: ['application/x-www-form-urlencoded', 'application/json'] }),
  (req, res) => {
    // Twilio requires the full URL (with query string, including bodySHA256 for
    // JSON webhooks) exactly as configured in Twilio
    const url = `https://${req.headers.host}${req.originalUrl}`;
    // With express.raw(), an empty body is not a Buffer ({} or undefined)
    const body = Buffer.isBuffer(req.body) ? req.body : '';
    const isValid = verify(
      'twilio',
      body,
      req.headers,
      process.env.TWILIO_AUTH_TOKEN,
      { url }
    );

    if (!isValid) {
      return res.status(401).send('Invalid signature');
    }

    // Process webhook...
  }
);
```

### Discord

```typescript
import { verify } from 'webhook-verify';

app.post(
  '/webhook/discord',
  express.raw({ type: 'application/json' }),
  (req, res) => {
    // Discord uses Ed25519 - signature and timestamp handled automatically
    const isValid = verify(
      'discord',
      req.body,
      req.headers,
      process.env.DISCORD_PUBLIC_KEY
    );

    if (!isValid) {
      return res.status(401).send('Invalid signature');
    }

    // Process interaction...
  }
);
```

### Paddle

```typescript
import { verify } from 'webhook-verify';

app.post(
  '/webhook/paddle',
  express.raw({ type: 'application/json' }),
  (req, res) => {
    // Paddle Billing: HMAC-SHA256 keyed with the notification destination's
    // secret key. Any h1 in Paddle-Signature may match (secret rotation).
    const isValid = verify(
      'paddle',
      req.body,
      req.headers,
      process.env.PADDLE_WEBHOOK_SECRET, // pdl_ntfset_...
      { tolerance: 300 } // optional, seconds (Paddle's SDKs use 5)
    );

    if (!isValid) {
      return res.status(401).send('Invalid signature');
    }

    // Process webhook...
  }
);
```

### SendGrid

```typescript
import { verify } from 'webhook-verify';

app.post(
  '/webhook/sendgrid',
  express.raw({ type: 'application/json' }),
  (req, res) => {
    // The verification key exactly as the SendGrid dashboard shows it
    // (bare base64), or the same key as PEM
    const isValid = verify(
      'sendgrid',
      req.body,
      req.headers,
      process.env.SENDGRID_VERIFICATION_KEY
    );

    if (!isValid) {
      return res.status(401).send('Invalid signature');
    }

    // Process events...
  }
);
```

### Mailchimp Transactional (Mandrill)

```typescript
import { verify } from 'webhook-verify';

app.post(
  '/webhook/mandrill',
  express.raw({ type: 'application/x-www-form-urlencoded' }),
  (req, res) => {
    const body = Buffer.isBuffer(req.body) ? req.body : '';
    const isValid = verify(
      'mailchimp',
      body, // raw form body: mandrill_events=...
      req.headers, // X-Mandrill-Signature
      process.env.MANDRILL_WEBHOOK_KEY,
      // The webhook URL exactly as entered in Mailchimp Transactional
      { url: 'https://example.com/webhook/mandrill' }
    );

    const rawEvents = new URLSearchParams(body.toString()).get('mandrill_events');

    if (!isValid) {
      // The check request Mailchimp sends when the webhook is added is signed
      // with a generic key, not yours: acknowledge it, but process nothing
      if (rawEvents === '[]') {
        return res.status(200).send('OK');
      }
      return res.status(401).send('Invalid signature');
    }

    const events = JSON.parse(rawEvents ?? '[]');
    // Process events...
  }
);
```

When you add a webhook URL, Mailchimp Transactional sends a check request with
`mandrill_events=[]`, signed with the generic key `test-webhook` rather than your
webhook's key, so it fails verification. If verification fails and the body's
`mandrill_events` is exactly `[]`, answer 200 without processing anything, as in
the example above. **Never add `test-webhook` as a secret** (for example in
`additionalSecrets`): the key is public, so anyone could sign forged events with it.

Mailchimp Marketing (audience) webhooks are not signed; this provider is for Mailchimp Transactional.

### Svix / Clerk

```typescript
import { verify } from 'webhook-verify';

app.post(
  '/webhook/clerk',
  express.raw({ type: 'application/json' }),
  (req, res) => {
    // Svix requires signature, timestamp, and message ID - handled automatically
    const isValid = verify(
      'clerk',
      req.body,
      req.headers,
      process.env.CLERK_WEBHOOK_SECRET
    );

    if (!isValid) {
      return res.status(401).send('Invalid signature');
    }

    const messageId = req.headers['svix-id'];
    // Process webhook...
  }
);
```

### GitLab

```typescript
import { verify } from 'webhook-verify';

app.post('/webhook/gitlab', express.json(), (req, res) => {
  // GitLab uses token comparison (not signature)
  const isValid = verify(
    'gitlab',
    '',
    req.headers,
    process.env.GITLAB_WEBHOOK_SECRET
  );

  if (!isValid) {
    return res.status(401).send('Invalid token');
  }

  const event = req.headers['x-gitlab-event']; // e.g., "Push Hook"
  // Process webhook...
});
```

### Home Assistant

```typescript
import { verify } from 'webhook-verify';

app.post('/webhook/homeassistant', express.json(), (req, res) => {
  // Home Assistant uses token comparison via X-HA-Secret header
  const isValid = verify(
    'homeassistant',
    '',
    req.headers,
    process.env.HA_SHARED_SECRET
  );

  if (!isValid) {
    return res.status(401).send('Invalid token');
  }

  const { entity_id, state } = req.body;
  // Process Home Assistant event...
});
```

Home Assistant configuration example:

```yaml
rest_command:
  send_event:
    url: "https://your-webhook-url.com/ha/event"
    method: POST
    headers:
      X-HA-Secret: !secret webhook_secret
    content_type: "application/json"
    payload: '{"entity_id": "{{ entity_id }}", "state": "{{ state }}"}'
```

### Vipps MobilePay

Vipps uses the Azure API Management scheme: the `Authorization` header carries
the signature, and the signed string covers the HTTP method, path, date, host
and a SHA-256 hash of the body. Pass the URL you registered with Vipps — host
and path are taken from it, so a proxy rewriting `Host` cannot break
verification.

```typescript
app.post('/api/vipps/webhooks', async (req, res) => {
  const isValid = verify('vipps', req.rawBody, req.headers, process.env.VIPPS_WEBHOOK_SECRET, {
    url: 'https://api.example.com/api/vipps/webhooks',
  });

  if (!isValid) {
    return res.status(401).json({ error: 'Invalid signature' });
  }

  const event = JSON.parse(req.rawBody);
  // event.name e.g. 'recurring.agreement-stopped.v1'
  res.status(200).end();
});
```

The body hash in `x-ms-content-sha256` is checked against the bytes you received
before the signature is verified. The signature covers a hash of the body rather
than the body itself, so without that check a swapped payload carrying a valid
signature would pass.

### Crystallize

```typescript
import { verify } from 'webhook-verify';

app.post(
  '/webhook/crystallize',
  express.raw({ type: 'application/json' }),
  (req, res) => {
    // Crystallize requires the full URL of the request (https://...)
    const url = `https://${req.headers.host}${req.originalUrl}`;
    const isValid = verify(
      'crystallize',
      req.body,
      req.headers,
      process.env.CRYSTALLIZE_SIGNATURE_SECRET,
      { url }
    );

    if (!isValid) {
      return res.status(401).send('Invalid signature');
    }

    // Process webhook...
  }
);
```

## Codehooks.io Example

```typescript
import { app } from 'codehooks-js';
import { verify } from 'webhook-verify';

app.post('/webhook/stripe', async (req, res) => {
  // Pass headers directly - uses req.rawBody for verification
  const isValid = verify(
    'stripe',
    req.rawBody,
    req.headers,
    process.env.STRIPE_WEBHOOK_SECRET
  );

  if (!isValid) {
    return res.status(401).json({ error: 'Invalid signature' });
  }

  const event = JSON.parse(req.rawBody);
  // Process event...

  res.json({ received: true });
});

export default app.init();
```

## Options

### Key Rotation (additionalSecrets)

When rotating webhook secrets, you need to accept both old and new secrets during a transition period. Use `additionalSecrets` to verify against multiple secrets:

```typescript
// During secret rotation, accept both new and old secrets
verify('github', payload, headers, newSecret, {
  additionalSecrets: [oldSecret],
});

// Support multiple old secrets if needed
verify('stripe', payload, headers, currentSecret, {
  additionalSecrets: [previousSecret, olderSecret],
});
```

The primary secret is tried first. If verification fails, each additional secret is tried in order until one succeeds or all fail. This works with all providers.

### Timestamp Tolerance

For providers that include timestamps (Stripe, Slack, Svix/Clerk, Paddle, SendGrid,
Zendesk, HubSpot, Vipps, Linear), you can customize the tolerance window, in seconds:

```typescript
// Allow signatures up to 10 minutes old (default is 5 minutes)
verify('stripe', payload, signature, secret, { tolerance: 600 });
```

The default is 300 seconds, except Linear, where it is 60 seconds as Linear
recommends (checked against `webhookTimestamp` in the body). A `tolerance` that
isn't a finite, non-negative number (`Infinity`, `NaN`, a string) throws a
`WebhookConfigError` rather than switching the check off.

### Twilio URL

Twilio requires the full webhook URL for verification, with its query string.
For JSON webhooks, Twilio adds a `bodySHA256` parameter to the URL: keep it, and
the body is checked against it.

```typescript
verify('twilio', payload, signature, secret, {
  url: 'https://example.com/webhook',
});
```

### Mailchimp URL

Mailchimp Transactional signs the webhook URL exactly as you entered it:

```typescript
verify('mailchimp', payload, signature, webhookKey, {
  url: 'https://example.com/webhook/mandrill',
});
```

### Crystallize URL

Crystallize requires the full URL of the request for verification:

```typescript
verify('crystallize', payload, signature, secret, {
  url: 'https://example.com/webhook',
  method: 'POST', // optional, defaults to 'POST'
});
```

Crystallize's signature tokens expire about one second after they are issued, and
expiry is checked with no leeway (as Crystallize's own client does). Keep the
receiving server's clock in sync (NTP), or genuine webhooks can be rejected.

For GET webhooks, Crystallize adds the payload to the configured URL as query
parameters. Pass the received URL as `url` and the configured one as `webhookUrl`:

```typescript
verify('crystallize', '', signature, secret, {
  url: 'https://example.com/webhook?key=1&id=abc', // as received
  webhookUrl: 'https://example.com/webhook?key=1', // as configured
  method: 'GET',
});
```

### Square URL

Square requires the full webhook URL for verification:

```typescript
verify('square', payload, signature, secret, {
  url: 'https://example.com/webhook',
});
```

### HubSpot URL

HubSpot (v3) requires the full webhook URL and optionally the HTTP method. The
characters HubSpot lists (`%3A`, `%2F`, `%3F`, `%40`, `%21`, `%24`, `%27`, `%28`,
`%29`, `%2A`, `%2C`, `%3B`) are decoded before signing, as HubSpot does:

```typescript
// With express.raw(), an empty body (e.g. a GET) is not a Buffer ({} or undefined)
const body = Buffer.isBuffer(req.body) ? req.body : '';
verify('hubspot', body, req.headers, process.env.HUBSPOT_CLIENT_SECRET, {
  url: 'https://example.com/webhook', // fixed, as configured in HubSpot
  method: req.method, // optional, defaults to 'POST'
});
```

Pass the webhook URL as configured in HubSpot as `url`, not one built from the
incoming request. HubSpot's signed string has no separators between the URI, the
body and the timestamp, so the boundary between the end of the URL and the body
is not covered by the signature: someone who captured a genuine request could
move characters from its body into the query string (or back) within the
timestamp window, and it would still verify. With a fixed URL that can't happen.
If your endpoint must take the query string from the request, don't rely on how
the query and the body are split, and reject query parameters you don't expect.

### Vipps URL

Vipps requires the registered webhook URL, and optionally the method and a
timestamp tolerance:

```typescript
verify('vipps', payload, signature, secret, {
  url: 'https://api.example.com/api/vipps/webhooks',
  method: 'POST',  // optional, defaults to 'POST'
  tolerance: 300,  // optional, seconds, defaults to 300
});
```

## Generic Algorithm Handlers

For providers not explicitly supported, or for custom verification logic, use the generic handlers:

### HMAC Verification

```typescript
import { hmac } from 'webhook-verify';

// Basic HMAC-SHA256 verification (hex encoded)
hmac.verify(payload, signature, secret);

// With options
hmac.verify(payload, signature, secret, {
  algorithm: 'sha256', // 'sha1' | 'sha256' | 'sha512'
  encoding: 'hex', // 'hex' | 'base64'
  prefix: 'sha256=', // Required on the signature when given; stripped before comparing
});

// Any other algorithm (e.g. 'md5') or encoding (e.g. 'base64url') throws a WebhookConfigError

// Generate a signature
const sig = hmac.sign(payload, secret, { encoding: 'base64' });
```

### HMAC with Timestamp

```typescript
import { hmac } from 'webhook-verify';

// Stripe-style: signature over "timestamp.payload"
hmac.verifyWithTimestamp(payload, signature, secret, timestamp, {
  format: '{timestamp}.{payload}',
});

// Slack-style: signature over "v0:timestamp:payload"
hmac.verifyWithTimestamp(payload, signature, secret, timestamp, {
  format: 'v0:{timestamp}:{payload}',
  tolerance: 300, // Max age in seconds
});
```

The format must contain `{timestamp}` and `{payload}`; each is replaced once,
literally (a `$` in the body has no special meaning), and a Buffer payload keeps
its exact bytes.

### Ed25519 Verification

```typescript
import { ed25519 } from 'webhook-verify';

// Verify Ed25519 signature (e.g., Discord)
// publicKey: hex, either the 32 raw bytes or an SPKI DER key; signature: hex
const message = timestamp + payload;
ed25519.verify(message, signature, publicKey);
```

### RSA Verification

```typescript
import { rsa } from 'webhook-verify';

// Verify RSA-SHA256 signature
rsa.verify(payload, signature, publicKey);

// With SHA1
rsa.verify(payload, signature, publicKey, { algorithm: 'RSA-SHA1' });

// Hex-encoded signature (default is base64)
rsa.verify(payload, signature, publicKey, { encoding: 'hex' });
```

### Utility Functions

```typescript
import { timingSafeEqual, validateTimestamp } from 'webhook-verify';

// Timing-safe string comparison
timingSafeEqual(a, b);

// Validate timestamp freshness
validateTimestamp(timestamp, toleranceSeconds);
```

### Custom Provider Example (Express)

```typescript
import { hmac } from 'webhook-verify';

// Use express.raw() to get the raw body as a Buffer
app.post(
  '/webhook/custom',
  express.raw({ type: 'application/json' }),
  (req, res) => {
    const signature = req.headers['x-signature'];
    const timestamp = req.headers['x-timestamp'];

    // req.body is a Buffer when using express.raw()
    const isValid = hmac.verifyWithTimestamp(
      req.body,
      signature,
      process.env.WEBHOOK_SECRET,
      timestamp,
      {
        format: '{timestamp}:{payload}',
        algorithm: 'sha256',
        encoding: 'hex',
        tolerance: 300,
      }
    );

    if (!isValid) {
      return res.status(401).send('Invalid signature');
    }

    // Parse verified payload
    const data = JSON.parse(req.body.toString());
    // Process webhook...
  }
);
```

### Custom Provider Example (Codehooks.io)

```typescript
import { app } from 'codehooks-js';
import { hmac } from 'webhook-verify';

app.post('/webhook/custom', async (req, res) => {
  const signature = req.headers['x-signature'];
  const timestamp = req.headers['x-timestamp'];

  // Use req.rawBody for verification
  const isValid = hmac.verifyWithTimestamp(
    req.rawBody,
    signature,
    process.env.WEBHOOK_SECRET,
    timestamp,
    {
      format: '{timestamp}:{payload}',
      algorithm: 'sha256',
      encoding: 'hex',
      tolerance: 300,
    }
  );

  if (!isValid) {
    return res.status(401).json({ error: 'Invalid signature' });
  }

  const data = JSON.parse(req.rawBody);
  // Process webhook...
});

export default app.init();
```

## Unsupported Providers

Some providers use verification patterns that don't fit this library's synchronous model:

| Provider | Reason                                                | Alternative                                                                              |
| -------- | ----------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| PayPal   | Requires async certificate fetch and chain validation | Use [@paypal/paypal-server-sdk](https://www.npmjs.com/package/@paypal/paypal-server-sdk) |
| AWS SNS  | Requires async certificate fetch                      | Use [aws-sdk](https://www.npmjs.com/package/aws-sdk)                                     |

For these providers, we recommend using their official SDKs.

## Security Notes

- Always use the **raw request body** for verification (not parsed JSON)
- Use **timing-safe comparison** (this library handles this automatically)
- Keep webhook secrets secure and rotate them periodically
- Validate **timestamp freshness** to prevent replay attacks

## Requirements

- Node.js >= 18.0.0 (required for native Ed25519 support)

## About Codehooks.io

[Codehooks.io](https://codehooks.io) is a serverless backend platform purpose-built for webhook integrations and event-driven automations. Deploy complete webhook handlers in minutes with built-in infrastructure—no need to assemble separate services.

**Complete Webhook Infrastructure:**

- **Built-in database** - NoSQL document store for webhook events
- **Key-value store** - Redis-like caching and state management
- **Job queues** - Durable queues for async processing with automatic retries
- **Background workers** - Cron jobs and scheduled tasks
- **Signature verification** - Native `req.rawBody` support for HMAC validation

**Developer Experience:**

- Instant deployment via CLI (`coho deploy`)
- JavaScript/TypeScript with the `codehooks-js` library
- Web-based Studio for code and data management
- Flat-rate pricing with unlimited compute—no surprise bills

[Get started for free](https://codehooks.io) | [Documentation](https://codehooks.io/docs) | [Examples](https://github.com/RestDB/webhook-verify/tree/main/examples)

## Contributing

We welcome contributions, especially new provider implementations. Here's how to add support for a new webhook provider:

### Adding a New Provider

1. **Create the provider file** at `src/providers/{provider}.ts`:

```typescript
import { createHmac } from 'crypto';
import { secureCompare } from '../utils/crypto.js';
import type { ProviderVerifier } from '../types.js';

export const myprovider: ProviderVerifier = {
  verify(payload, signature, secret, options) {
    // Implement verification logic
    // Return true if valid, false otherwise
  },
};
```

2. **Register the provider** in `src/providers/index.ts`

3. **Add the provider type** to the `Provider` union in `src/types.ts`

4. **Add header extraction** in `src/headers.ts` (both `providerHeaders` and `getHeaderNames`)

5. **Add tests** in `test/verify.test.ts`

6. **Document it** in README.md (Supported Providers table + example if needed)

### Provider Checklist

- [ ] Uses timing-safe comparison for signatures
- [ ] Handles both string and Buffer payloads
- [ ] Returns `false` for anything in the request (don't throw); throws `WebhookConfigError` only for programmer errors (e.g. a missing required option, checked in `validateOptions`)
- [ ] Includes timestamp validation if the provider uses it
- [ ] Has test coverage with valid and invalid signatures

### Running Tests

```bash
npm install
npm test
npm run build
```

### Providers We'd Like to Add

- Braintree
- Customer.io
- Postmark
- Adyen
- Coinbase
- DocuSign
- ...and many more!

Check the [issues](https://github.com/RestDB/webhook-verify/issues) for provider requests or open one for a provider you'd like to see supported.

## License

MIT

---

Made with care by [Codehooks.io](https://codehooks.io)

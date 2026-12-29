import { describe, it } from 'node:test';
import assert from 'node:assert';
import { createHmac } from 'node:crypto';
import {
  verify,
  isProviderSupported,
  getSignature,
  getHeaderNames,
  validateTimestamp,
  WebhookConfigError,
  stripe,
  github,
} from '../src/index.js';

// Issue #5: request input never makes verify() throw; only programmer errors do.

const now = () => Math.floor(Date.now() / 1000);
const secret = 'test-secret';
const body = '{"id":1}';
const githubSig = `sha256=${createHmac('sha256', secret).update(body).digest('hex')}`;
const stripeSig = (payload: string | Buffer, ts = now()) =>
  `t=${ts},v1=${createHmac('sha256', secret)
    .update(Buffer.concat([Buffer.from(`${ts}.`), Buffer.from(payload)]))
    .digest('hex')}`;

describe('#5: request input returns false', () => {
  it('a missing signature header returns false', () => {
    assert.strictEqual(verify('github', body, { 'content-type': 'application/json' }, secret), false);
  });

  it('an empty signature header returns false', () => {
    assert.strictEqual(verify('github', body, { 'x-hub-signature-256': '' }, secret), false);
    assert.strictEqual(verify('github', body, '', secret), false);
  });

  it('headers that are undefined, null, a number or an array return false', () => {
    for (const headers of [undefined, null, 42, ['x'], true]) {
      assert.strictEqual(verify('github', body, headers as any, secret), false);
    }
  });

  it('a repeated header (array value) uses the first value', () => {
    assert.strictEqual(verify('github', body, { 'x-hub-signature-256': [githubSig, 'junk'] }, secret), true);
    assert.strictEqual(verify('github', body, { 'x-hub-signature-256': ['junk', githubSig] }, secret), false);
  });

  it('a header value that is not a string counts as missing', () => {
    assert.strictEqual(verify('github', body, { 'x-hub-signature-256': 123 as any }, secret), false);
    assert.strictEqual(verify('github', body, { 'x-hub-signature-256': [] }, secret), false);
  });

  it('a signature that is an array or a number returns false (direct provider call too)', () => {
    assert.strictEqual(github.verify(body, [githubSig] as any, secret), false);
    assert.strictEqual(github.verify(body, 123 as any, secret), false);
    assert.strictEqual(stripe.verify(body, { t: 1 } as any, secret), false);
  });

  it('a missing or empty secret returns false (fail closed)', () => {
    assert.strictEqual(verify('github', body, githubSig, undefined as any), false);
    assert.strictEqual(verify('github', body, githubSig, ''), false);
    assert.strictEqual(github.verify(body, githubSig, undefined as any), false);
  });

  it('crystallize with an undefined secret returns false', () => {
    assert.strictEqual(verify('crystallize', body, 'a.b.c', undefined as any, { url: 'https://example.com/hook' }), false);
  });

  it('a malformed signature returns false for every provider', () => {
    const opts = { url: 'https://example.com/hook' };
    for (const provider of [
      'stripe', 'github', 'shopify', 'slack', 'twilio', 'discord', 'linear', 'vercel', 'svix', 'clerk',
      'sendgrid', 'paddle', 'intercom', 'mailchimp', 'gitlab', 'typeform', 'crystallize', 'zendesk',
      'square', 'hubspot', 'segment', 'homeassistant', 'vipps',
    ] as const) {
      for (const sig of ['%%%', ',,,', 't=,v1=', 'a.b.c', '|||', 'x'.repeat(5000)]) {
        assert.strictEqual(verify(provider, body, sig, secret, opts), false, `${provider} with ${sig.slice(0, 10)}`);
      }
    }
  });

  it('getSignature returns null for headers that are not an object', () => {
    assert.strictEqual(getSignature('stripe', undefined as any), null);
    assert.strictEqual(getSignature('stripe', null as any), null);
    assert.strictEqual(getSignature('stripe', 'x' as any), null);
  });
});

describe('#5: programmer errors throw WebhookConfigError', () => {
  it('an unknown provider throws', () => {
    assert.throws(() => verify('nope' as any, body, githubSig, secret), WebhookConfigError);
    assert.throws(() => getSignature('nope' as any, {}), WebhookConfigError);
    assert.throws(() => getHeaderNames('nope' as any), WebhookConfigError);
  });

  it('a missing required url option throws, even when the request has no headers', () => {
    assert.throws(() => verify('crystallize', body, {}, secret), /requires the url option/);
    assert.throws(() => verify('twilio', body, {}, secret), WebhookConfigError);
  });

  it('options that are not an object throw', () => {
    assert.throws(() => verify('github', body, githubSig, secret, 'x' as any), WebhookConfigError);
  });
});

describe('#6: hardening', () => {
  it("isProviderSupported('constructor') and friends are false", () => {
    for (const name of ['constructor', '__proto__', 'toString', 'hasOwnProperty']) {
      assert.strictEqual(isProviderSupported(name), false, name);
    }
    assert.strictEqual(isProviderSupported('stripe'), true);
  });

  it("verify('__proto__', ...) throws WebhookConfigError, not a TypeError", () => {
    for (const name of ['constructor', '__proto__', 'toString']) {
      assert.throws(() => verify(name as any, body, githubSig, secret), WebhookConfigError);
      assert.throws(() => getSignature(name as any, {}), WebhookConfigError);
    }
  });

  it('a payload that is not a string or Buffer returns false', () => {
    const parsed = JSON.parse(body);
    for (const payload of [parsed, undefined, null, 42, [body]]) {
      assert.strictEqual(verify('github', payload as any, githubSig, secret), false);
      assert.strictEqual(verify('stripe', payload as any, stripeSig(body), secret), false);
    }
    // "[object Object]" signed by an attacker must not verify a parsed body either
    const objSig = `sha256=${createHmac('sha256', secret).update('[object Object]').digest('hex')}`;
    assert.strictEqual(verify('github', parsed, objSig, secret), false);
  });

  it('a non-finite or negative tolerance throws', () => {
    for (const tolerance of [Infinity, -Infinity, NaN, -1, '300']) {
      assert.throws(
        () => verify('stripe', body, stripeSig(body), secret, { tolerance: tolerance as any }),
        WebhookConfigError,
        String(tolerance)
      );
      assert.throws(() => validateTimestamp(now(), tolerance as any), WebhookConfigError);
    }
    assert.strictEqual(verify('stripe', body, stripeSig(body), secret, { tolerance: 10 }), true);
  });
});

import { describe, it } from 'node:test';
import assert from 'node:assert';
import { createHash, createHmac, createSign, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { verify, getSignature } from '../src/index.js';

// Tests for the providers fixed in #4. Every expected signature is computed here
// from the provider's documented scheme with node:crypto, not with the code under test.

const now = () => Math.floor(Date.now() / 1000);

describe('Discord (Ed25519)', () => {
  // https://docs.discord.com/developers/interactions/overview
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  // The Developer Portal shows the 32-byte raw public key as hex
  const portalKey = Buffer.from(publicKey.export({ format: 'jwk' }).x as string, 'base64url').toString('hex');
  const body = '{"type":1}';
  const sign = (ts: string, b: string | Buffer) =>
    cryptoSign(null, Buffer.concat([Buffer.from(ts), Buffer.from(b)]), privateKey).toString('hex');

  it('verifies a genuine interaction from the headers object', () => {
    const ts = String(now());
    const headers = { 'x-signature-ed25519': sign(ts, body), 'x-signature-timestamp': ts };
    assert.strictEqual(verify('discord', body, headers, portalKey), true);
  });

  it('verifies with a Buffer body and the signature string format', () => {
    const ts = String(now());
    assert.strictEqual(verify('discord', Buffer.from(body), `${sign(ts, body)},t=${ts}`, portalKey), true);
  });

  it('rejects a tampered body, a different timestamp and another key', () => {
    const ts = String(now());
    const sig = sign(ts, body);
    const otherKey = Buffer.from(
      generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x as string,
      'base64url'
    ).toString('hex');
    assert.strictEqual(verify('discord', '{"type":2}', `${sig},t=${ts}`, portalKey), false);
    assert.strictEqual(verify('discord', body, `${sig},t=${Number(ts) + 1}`, portalKey), false);
    assert.strictEqual(verify('discord', body, `${sig},t=${ts}`, otherKey), false);
  });

  it('returns false for a missing timestamp, malformed hex or a malformed key', () => {
    const ts = String(now());
    const sig = sign(ts, body);
    assert.strictEqual(verify('discord', body, sig, portalKey), false);
    assert.strictEqual(verify('discord', body, { 'x-signature-ed25519': sig }, portalKey), false);
    assert.strictEqual(verify('discord', body, `zz${sig.slice(2)},t=${ts}`, portalKey), false);
    assert.strictEqual(verify('discord', body, `${sig},t=${ts}`, 'not-a-key'), false);
    assert.strictEqual(verify('discord', body, `${sig},t=${ts}`, portalKey.slice(2)), false);
  });

  it('getSignature formats the Discord headers', () => {
    const data = getSignature('discord', { 'X-Signature-Ed25519': 'ab', 'X-Signature-Timestamp': '1' });
    assert.strictEqual(data?.signature, 'ab,t=1');
  });
});

describe('Paddle Billing (HMAC-SHA256)', () => {
  // https://developer.paddle.com/webhooks/signature-verification
  // An endpoint secret key in Paddle's format, built at runtime
  const secret = ['pdl', 'ntfset', '01abcdefghijklmnopqrstuvwx', 'Zm9vYmFyYmF6cXV4'].join('_');
  const body = '{"event_id":"evt_01","event_type":"transaction.completed","data":{"note":"$& ok"}}';
  const h1 = (ts: number | string, b: string | Buffer, key = secret) =>
    createHmac('sha256', key).update(Buffer.concat([Buffer.from(`${ts}:`), Buffer.from(b)])).digest('hex');

  it('verifies a genuine webhook from the headers object', () => {
    const ts = now();
    const headers = { 'paddle-signature': `ts=${ts};h1=${h1(ts, body)}` };
    assert.strictEqual(verify('paddle', body, headers, secret), true);
  });

  it('accepts a match on any h1 during secret rotation', () => {
    const ts = now();
    const oldSig = h1(ts, body, 'old-secret');
    const newSig = h1(ts, body);
    assert.strictEqual(verify('paddle', body, `ts=${ts};h1=${newSig};h1=${oldSig}`, secret), true);
    assert.strictEqual(verify('paddle', body, `ts=${ts};h1=${oldSig};h1=${newSig}`, secret), true);
    assert.strictEqual(verify('paddle', body, `ts=${ts};h1=${oldSig}`, secret), false);
  });

  it('verifies a Buffer body', () => {
    const ts = now();
    assert.strictEqual(verify('paddle', Buffer.from(body), `ts=${ts};h1=${h1(ts, body)}`, secret), true);
  });

  it('rejects a tampered body or a wrong secret', () => {
    const ts = now();
    const header = `ts=${ts};h1=${h1(ts, body)}`;
    assert.strictEqual(verify('paddle', body.replace('01', '02'), header, secret), false);
    assert.strictEqual(verify('paddle', body, header, 'another-secret'), false);
  });

  it('enforces the timestamp with the tolerance option (default 300s)', () => {
    const old = now() - 400;
    const header = `ts=${old};h1=${h1(old, body)}`;
    assert.strictEqual(verify('paddle', body, header, secret), false);
    assert.strictEqual(verify('paddle', body, header, secret, { tolerance: 600 }), true);
    const recent = now() - 30;
    assert.strictEqual(verify('paddle', body, `ts=${recent};h1=${h1(recent, body)}`, secret, { tolerance: 5 }), false);
  });

  it('returns false for a malformed header', () => {
    const ts = now();
    for (const header of [`h1=${h1(ts, body)}`, `ts=${ts}`, `ts=abc;h1=${h1('abc', body)}`, `ts=${ts};ts=${ts};h1=${h1(ts, body)}`]) {
      assert.strictEqual(verify('paddle', body, header, secret), false, header);
    }
  });
});

describe('Mailchimp Transactional / Mandrill (HMAC-SHA1)', () => {
  // https://mailchimp.com/developer/transactional/guides/track-respond-activity-webhooks/
  const key = 'mandrill-webhook-key';
  const url = 'https://example.com/webhooks/mandrill?src=test';
  const events = JSON.stringify([{ event: 'send', msg: { email: 'a+b@example.com', subject: 'Hi & bye' } }]);
  const formBody = new URLSearchParams({ mandrill_events: events }).toString();

  // Mailchimp's documented algorithm: URL + each key and value, keys sorted
  const mandrillSig = (params: Record<string, string>, webhookUrl = url, k = key) => {
    let data = webhookUrl;
    for (const name of Object.keys(params).sort()) data += name + params[name];
    return createHmac('sha1', k).update(data).digest('base64');
  };

  it('verifies a genuine webhook from the headers object', () => {
    const headers = { 'X-Mandrill-Signature': mandrillSig({ mandrill_events: events }) };
    assert.strictEqual(verify('mailchimp', formBody, headers, key, { url }), true);
  });

  it('verifies a Buffer body and several POST keys in sorted order', () => {
    const params = { zeta: '1', mandrill_events: events, Alpha: 'x y' };
    const body = new URLSearchParams(params).toString();
    assert.strictEqual(verify('mailchimp', Buffer.from(body), mandrillSig(params), key, { url }), true);
  });

  it('verifies the connection test (an empty events array)', () => {
    const body = 'mandrill_events=%5B%5D';
    assert.strictEqual(verify('mailchimp', body, mandrillSig({ mandrill_events: '[]' }), key, { url }), true);
  });

  it('rejects a different URL, a tampered body or a wrong key', () => {
    const sig = mandrillSig({ mandrill_events: events });
    assert.strictEqual(verify('mailchimp', formBody, sig, key, { url: 'https://example.com/other' }), false);
    assert.strictEqual(verify('mailchimp', formBody.replace('send', 'open'), sig, key, { url }), false);
    assert.strictEqual(verify('mailchimp', formBody, sig, 'other-key', { url }), false);
  });

  it('rejects the old scheme (HMAC-SHA256 over the body)', () => {
    const old = createHmac('sha256', key).update(formBody).digest('base64');
    assert.strictEqual(verify('mailchimp', formBody, old, key, { url }), false);
  });

  it('returns false for a repeated POST key or invalid UTF-8', () => {
    const sig = mandrillSig({ mandrill_events: events });
    assert.strictEqual(verify('mailchimp', `${formBody}&mandrill_events=x`, sig, key, { url }), false);
    assert.strictEqual(verify('mailchimp', Buffer.from([0x61, 0x3d, 0xff]), sig, key, { url }), false);
  });

  it('throws without the url option', () => {
    assert.throws(() => verify('mailchimp', formBody, 'x', key), /requires the url option/);
  });

  it('reads X-Mandrill-Signature', () => {
    assert.strictEqual(getSignature('mailchimp', { 'x-mandrill-signature': 'abc' })?.signature, 'abc');
    assert.strictEqual(getSignature('mailchimp', { 'x-mailchimp-signature': 'abc' }), null);
  });
});

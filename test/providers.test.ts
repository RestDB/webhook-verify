import { describe, it } from 'node:test';
import assert from 'node:assert';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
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

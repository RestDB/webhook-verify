import { describe, it } from 'node:test';
import assert from 'node:assert';
import { createHmac, createSign, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { hmac, ed25519, rsa, WebhookConfigError } from '../src/index.js';

const now = () => Math.floor(Date.now() / 1000);
const secret = 'test-secret';
const payload = '{"data":"test"}';
const hex = (data: string | Buffer, alg = 'sha256') => createHmac(alg, secret).update(data).digest('hex');

describe('hmac.verify option validation (#5, #6)', () => {
  it('an unknown algorithm throws (md5 included)', () => {
    for (const algorithm of ['md5', 'sha384', 'SHA256', 'nope']) {
      assert.throws(() => hmac.verify(payload, hex(payload), secret, { algorithm: algorithm as any }), WebhookConfigError);
    }
  });

  it('an unknown encoding throws (base64url is not silently treated as hex)', () => {
    for (const encoding of ['base64url', 'binary', 'HEX']) {
      assert.throws(() => hmac.verify(payload, hex(payload), secret, { encoding: encoding as any }), WebhookConfigError);
      assert.throws(() => hmac.sign(payload, secret, { encoding: encoding as any }), WebhookConfigError);
    }
  });

  it('a prefix that is not a string throws', () => {
    assert.throws(() => hmac.verify(payload, hex(payload), secret, { prefix: 1 as any }), WebhookConfigError);
  });

  it('the prefix is required when given', () => {
    assert.strictEqual(hmac.verify(payload, `sha256=${hex(payload)}`, secret, { prefix: 'sha256=' }), true);
    assert.strictEqual(hmac.verify(payload, hex(payload), secret, { prefix: 'sha256=' }), false);
  });

  it('a signature that is an array or a number returns false', () => {
    assert.strictEqual(hmac.verify(payload, [hex(payload)] as any, secret), false);
    assert.strictEqual(hmac.verify(payload, 12345 as any, secret), false);
    assert.strictEqual(hmac.verify(payload, undefined as any, secret), false);
  });

  it('a payload that is not a string or Buffer returns false', () => {
    const objSig = hex('[object Object]');
    assert.strictEqual(hmac.verify({ a: 1 } as any, objSig, secret), false);
  });
});

describe('hmac.verifyWithTimestamp (#6)', () => {
  it('a body with $$ does not verify against the signature of the body with $', () => {
    const ts = now();
    const genuine = 'price: $';
    const sig = hex(`${ts}.${genuine}`);
    assert.strictEqual(hmac.verifyWithTimestamp('price: $$', sig, secret, ts), false);
    assert.strictEqual(hmac.verifyWithTimestamp(genuine, sig, secret, ts), true);
  });

  it("a genuine body containing $& or $' verifies", () => {
    const ts = now();
    for (const body of ['{"a":"$&"}', "{\"a\":\"$'\"}", '{"a":"$`"}', '{"a":"{timestamp}"}']) {
      assert.strictEqual(hmac.verifyWithTimestamp(body, hex(`${ts}.${body}`), secret, ts), true, body);
    }
  });

  it('a timestamp placed after the payload in the format works', () => {
    const ts = now();
    const sig = hex(`${payload}|${ts}`);
    assert.strictEqual(hmac.verifyWithTimestamp(payload, sig, secret, ts, { format: '{payload}|{timestamp}' }), true);
  });

  it('a Buffer payload with invalid UTF-8 is signed over its exact bytes', () => {
    const ts = now();
    const raw = Buffer.from([0x7b, 0xff, 0x7d]);
    const sig = hex(Buffer.concat([Buffer.from(`${ts}.`), raw]));
    assert.strictEqual(hmac.verifyWithTimestamp(raw, sig, secret, ts), true);
  });

  it('a format without {payload} or {timestamp} throws', () => {
    assert.throws(() => hmac.verifyWithTimestamp(payload, 'x', secret, now(), { format: '{timestamp}' }), WebhookConfigError);
    assert.throws(() => hmac.verifyWithTimestamp(payload, 'x', secret, now(), { format: '{payload}' }), WebhookConfigError);
  });

  it('a non-finite tolerance throws', () => {
    assert.throws(() => hmac.verifyWithTimestamp(payload, 'x', secret, now(), { tolerance: Infinity }), WebhookConfigError);
  });

  it('a timestamp that is not a string or number returns false', () => {
    assert.strictEqual(hmac.verifyWithTimestamp(payload, hex(payload), secret, {} as any), false);
  });
});

describe('ed25519.verify (#4)', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spkiHex = publicKey.export({ format: 'der', type: 'spki' }).toString('hex');
  const rawHex = Buffer.from(publicKey.export({ format: 'jwk' }).x as string, 'base64url').toString('hex');
  const message = 'hello';
  const sig = cryptoSign(null, Buffer.from(message), privateKey).toString('hex');

  it('verifies with the 32-byte raw hex key', () => {
    assert.strictEqual(rawHex.length, 64);
    assert.strictEqual(ed25519.verify(message, sig, rawHex), true);
    assert.strictEqual(ed25519.verify(message, sig.toUpperCase(), rawHex.toUpperCase()), true);
  });

  it('verifies with an SPKI DER hex key', () => {
    assert.strictEqual(ed25519.verify(message, sig, spkiHex), true);
  });

  it('rejects a wrong message, signature or key', () => {
    const other = generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' }).toString('hex');
    assert.strictEqual(ed25519.verify('hellO', sig, rawHex), false);
    assert.strictEqual(ed25519.verify(message, sig.replace(/^../, sig.startsWith('00') ? '01' : '00'), rawHex), false);
    assert.strictEqual(ed25519.verify(message, sig, other), false);
  });

  it('returns false for malformed hex or a non-Ed25519 key', () => {
    const ecKey = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'der', type: 'spki' }).toString('hex');
    assert.strictEqual(ed25519.verify(message, 'zz' + sig.slice(2), rawHex), false);
    assert.strictEqual(ed25519.verify(message, sig.slice(2), rawHex), false);
    assert.strictEqual(ed25519.verify(message, sig, 'not-hex'), false);
    assert.strictEqual(ed25519.verify(message, sig, ecKey), false);
    assert.strictEqual(ed25519.verify(message, [sig] as any, rawHex), false);
  });
});

describe('rsa.verify', () => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const message = 'hello';

  it('verifies base64 and hex signatures', () => {
    const b64 = createSign('RSA-SHA256').update(message).sign(privateKey, 'base64');
    const h = createSign('RSA-SHA256').update(message).sign(privateKey, 'hex');
    assert.strictEqual(rsa.verify(message, b64, pem), true);
    assert.strictEqual(rsa.verify(message, h, pem, { encoding: 'hex' }), true);
    assert.strictEqual(rsa.verify(message, h, pem), false);
  });

  it('throws for an unknown algorithm or encoding', () => {
    assert.throws(() => rsa.verify(message, 'x', pem, { algorithm: 'RSA-MD5' as any }), WebhookConfigError);
    assert.throws(() => rsa.verify(message, 'x', pem, { encoding: 'base64url' as any }), WebhookConfigError);
  });

  it('returns false for a bad key or malformed signature', () => {
    const b64 = createSign('RSA-SHA256').update(message).sign(privateKey, 'base64');
    assert.strictEqual(rsa.verify(message, b64, 'not a key'), false);
    assert.strictEqual(rsa.verify(message, '!!!', pem), false);
  });
});

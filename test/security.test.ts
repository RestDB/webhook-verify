import { describe, it } from 'node:test';
import assert from 'node:assert';
import { createHash, createHmac, createSign, generateKeyPairSync } from 'node:crypto';
import { verify, validateTimestamp, hmac } from '../src/index.js';

// Signatures made with an empty key, or with no timestamp check, must never verify.

const now = () => Math.floor(Date.now() / 1000);

function svixSig(body: string, key: Buffer, id: string, ts: number): string {
  const sig = createHmac('sha256', key).update(`${id}.${ts}.${body}`).digest('base64');
  return `v1,${sig},t=${ts},id=${id}`;
}

describe('security: empty and malformed secrets', () => {
  const body = '{"type":"test"}';
  const empty = Buffer.alloc(0);

  for (const provider of ['svix', 'clerk'] as const) {
    for (const secret of ['whsec_', 'whsec_!!!', 'whsec_...', '!!!', '']) {
      it(`${provider}: a signature made with an empty key is refused for secret ${JSON.stringify(secret)}`, () => {
        const sig = svixSig(body, empty, 'msg_1', now());
        assert.strictEqual(verify(provider, body, sig, secret), false);
      });
    }

    it(`${provider}: a secret that decodes to under 16 bytes is refused`, () => {
      const short = Buffer.from('short-key');
      const sig = svixSig(body, short, 'msg_1', now());
      assert.strictEqual(verify(provider, body, sig, `whsec_${short.toString('base64')}`), false);
    });

    it(`${provider}: a real secret with a trailing newline (from an env file) still verifies`, () => {
      const key = Buffer.from('a-real-svix-secret-32-bytes-long');
      const sig = svixSig(body, key, 'msg_1', now());
      assert.strictEqual(verify(provider, body, sig, `whsec_${key.toString('base64')}\n`), true);
    });

    it(`${provider}: a real secret still verifies`, () => {
      const key = Buffer.from('a-real-svix-secret-32-bytes-long');
      const sig = svixSig(body, key, 'msg_1', now());
      assert.strictEqual(verify(provider, body, sig, `whsec_${key.toString('base64')}`), true);
    });
  }

  it('an empty primary secret is refused for every HMAC provider (github)', () => {
    const sig = `sha256=${createHmac('sha256', '').update(body).digest('hex')}`;
    assert.strictEqual(verify('github', body, sig, ''), false);
  });

  it('an empty entry in additionalSecrets is skipped', () => {
    const sig = `sha256=${createHmac('sha256', '').update(body).digest('hex')}`;
    assert.strictEqual(
      verify('github', body, sig, 'real-secret', { additionalSecrets: [''] }),
      false
    );
  });

  it('a real secret in additionalSecrets still verifies', () => {
    const sig = `sha256=${createHmac('sha256', 'old').update(body).digest('hex')}`;
    assert.strictEqual(
      verify('github', body, sig, 'new', { additionalSecrets: ['', 'old'] }),
      true
    );
  });
});

describe('security: crystallize', () => {
  const b64url = (s: string) => Buffer.from(s).toString('base64url');
  const jwt = (claims: object, key: string) => {
    const head = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
    const pay = b64url(JSON.stringify(claims));
    const sig = createHmac('sha256', key).update(`${head}.${pay}`).digest('base64url');
    return `${head}.${pay}.${sig}`;
  };
  const url = 'https://example.com/hook';
  const body = '{"a":1}';
  // The documented hmac claim: an unkeyed SHA-256 of the request (the key argument is unused)
  const hmacFor = (_key: string) =>
    createHash('sha256').update(JSON.stringify({ url, method: 'POST', body: JSON.parse(body) })).digest('hex');

  it('a token signed with an empty key is refused with an empty secret', () => {
    const token = jwt({ hmac: hmacFor(''), exp: now() + 60 }, '');
    assert.strictEqual(verify('crystallize', body, token, '', { url }), false);
  });

  it('a token signed with an empty key is refused through additionalSecrets', () => {
    const token = jwt({ hmac: hmacFor(''), exp: now() + 60 }, '');
    assert.strictEqual(
      verify('crystallize', body, token, 'real-secret', { url, additionalSecrets: [''] }),
      false
    );
  });

  it('a token without a numeric exp is refused', () => {
    assert.strictEqual(verify('crystallize', body, jwt({ hmac: hmacFor('k') }, 'k'), 'k', { url }), false);
    assert.strictEqual(
      verify('crystallize', body, jwt({ hmac: hmacFor('k'), exp: 'later' }, 'k'), 'k', { url }),
      false
    );
  });
});

describe('security: replay protection', () => {
  it('sendgrid: a signature without a timestamp is refused', () => {
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const body = '[{"event":"open"}]';
    const sign = (data: string) => createSign('SHA256').update(data).sign(privateKey, 'base64');

    const ts = String(now());
    assert.strictEqual(verify('sendgrid', body, `${sign(ts + body)},t=${ts}`, pem), true);
    // The body alone, with the timestamp header dropped: replay of an old capture
    assert.strictEqual(verify('sendgrid', body, sign(body), pem), false);
  });

  describe('hubspot', () => {
    const secret = 'client-secret';
    const url = 'https://example.com/hook';
    const sign = (body: string, ts: string) =>
      createHmac('sha256', secret).update('POST' + url + body + ts).digest('base64');

    it('a non-numeric timestamp is refused even with a valid signature', () => {
      // Old capture: body "AB" signed at an old timestamp. Move "B" into the timestamp.
      const oldTs = String(Date.now() - 3600_000);
      const sig = sign('AB', oldTs);
      assert.strictEqual(verify('hubspot', 'A', `${sig},t=B${oldTs}`, secret, { url }), false);
    });

    it('a fresh numeric timestamp still verifies', () => {
      const ts = String(Date.now());
      assert.strictEqual(verify('hubspot', '{}', `${sign('{}', ts)},t=${ts}`, secret, { url }), true);
    });
  });

  describe('zendesk', () => {
    const secret = 'zendesk-secret';
    const body = '{"type":"ticket.created"}';
    const sign = (ts: string) => createHmac('sha256', secret).update(ts + body).digest('base64');

    it('a non-numeric, non-date timestamp is refused even with a valid signature', () => {
      assert.strictEqual(verify('zendesk', body, `${sign('abc')},t=abc`, secret), false);
    });

    it('a fresh ISO-8601 timestamp verifies (as Zendesk sends it)', () => {
      const ts = new Date().toISOString();
      assert.strictEqual(verify('zendesk', body, `${sign(ts)},t=${ts}`, secret), true);
    });

    it('an old ISO-8601 timestamp is refused', () => {
      const ts = new Date(Date.now() - 3600_000).toISOString();
      assert.strictEqual(verify('zendesk', body, `${sign(ts)},t=${ts}`, secret), false);
    });
  });

  it('a timestamp with trailing junk is not valid', () => {
    assert.strictEqual(validateTimestamp(`${now()}abc`), false);
    assert.strictEqual(validateTimestamp(String(now())), true);
  });
});

describe('security: review follow-ups', () => {
  it('zendesk: an ISO timestamp without Z (local time) is refused, so the Z cannot move into the body', () => {
    const secret = 'zendesk-secret';
    const body = 'Z{"a":1}';
    const ts = new Date().toISOString().replace(/\.\d+Z$/, ''); // 2026-12-28T11:22:09
    const sig = createHmac('sha256', secret).update(ts + body).digest('base64');
    assert.strictEqual(verify('zendesk', body, `${sig},t=${ts}`, secret), false);
  });

  it('zendesk: a Date#toString timestamp is refused', () => {
    const secret = 'zendesk-secret';
    const body = '{}';
    const ts = new Date().toString();
    const sig = createHmac('sha256', secret).update(ts + body).digest('base64');
    assert.strictEqual(verify('zendesk', body, `${sig},t=${ts}`, secret), false);
  });

  it('a Buffer secret still works (untyped JS callers)', () => {
    const body = '{}';
    const sig = `sha256=${createHmac('sha256', 'k1234').update(body).digest('hex')}`;
    assert.strictEqual(verify('github', body, sig, Buffer.from('k1234') as any), true);
  });

  it('crystallize: a GET webhook with an empty body still verifies', () => {
    const b64url = (s: string) => Buffer.from(s).toString('base64url');
    const url = 'https://example.com/hook';
    const key = 'k';
    // An empty body is hashed as body: null (Crystallize's own verifier does this)
    const hmacHex = createHash('sha256')
      .update(JSON.stringify({ url, method: 'GET', body: null }))
      .digest('hex');
    const head = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
    const pay = b64url(JSON.stringify({ hmac: hmacHex, exp: now() + 60 }));
    const s = createHmac('sha256', key).update(`${head}.${pay}`).digest('base64url');
    assert.strictEqual(verify('crystallize', '', `${head}.${pay}.${s}`, key, { url, method: 'GET' }), true);
  });

  it('svix: a URL-safe base64 secret still verifies', () => {
    const key = Buffer.from([0xfb, 0xff, 0xbf, ...Buffer.from('a-real-svix-secret-29-bytes!!')]);
    const sig = svixSig('{}', key, 'msg_1', now());
    assert.strictEqual(verify('svix', '{}', sig, `whsec_${key.toString('base64url')}`), true);
  });

  it('svix: an all-zero key (a placeholder of As) is refused', () => {
    const sig = svixSig('{}', Buffer.alloc(0), 'msg_1', now());
    assert.strictEqual(verify('svix', '{}', sig, 'whsec_AAAAAAAAAAAAAAAAAAAAAAAA'), false);
  });

  it('hmac.verify refuses an empty Buffer secret', () => {
    const sig = createHmac('sha256', '').update('{}').digest('hex');
    assert.strictEqual(hmac.verify('{}', sig, Buffer.alloc(0)), false);
  });

  it('additionalSecrets given as a string is not split into characters', () => {
    const sig = `sha256=${createHmac('sha256', 'o').update('{}').digest('hex')}`;
    assert.strictEqual(verify('github', '{}', sig, 'new', { additionalSecrets: 'old' as any }), false);
  });
});

it('zendesk: a UTC timestamp written as +00:00 verifies', () => {
  const secret = 'zendesk-secret';
  const body = '{}';
  const ts = new Date().toISOString().replace('Z', '+00:00');
  const sig = createHmac('sha256', secret).update(ts + body).digest('base64');
  assert.strictEqual(verify('zendesk', body, `${sig},t=${ts}`, secret), true);
});

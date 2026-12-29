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

describe('Crystallize (HS256 JWT + SHA-256 hmac claim)', () => {
  // https://crystallize.com/docs/developer/apis/signature-verification
  const signatureSecret = 'crystallize-signature-secret';
  const url = 'https://example.com/webhooks/crystallize';
  const body = '{"item":{"id":"abc","name":"Price $& more"}}';
  const b64url = (v: string | Buffer) => Buffer.from(v).toString('base64url');
  const hmacClaim = (reqUrl: string, method: string, parsedBody: unknown) =>
    createHash('sha256').update(JSON.stringify({ url: reqUrl, method, body: parsedBody })).digest('hex');
  const jwt = (claims: object, key = signatureSecret, header: object = { alg: 'HS256', typ: 'JWT' }) => {
    const h = b64url(JSON.stringify(header));
    const p = b64url(JSON.stringify(claims));
    return `${h}.${p}.${createHmac('sha256', key).update(`${h}.${p}`).digest('base64url')}`;
  };
  const token = (overrides: object = {}) =>
    jwt({ iat: now(), exp: now() + 1, tenantIdentifier: 't', hmac: hmacClaim(url, 'POST', JSON.parse(body)), ...overrides });

  it('verifies a token built the documented way, from the headers object', () => {
    assert.strictEqual(verify('crystallize', body, { 'x-crystallize-signature': token() }, signatureSecret, { url }), true);
  });

  it('hashes the parsed body, so whitespace in the raw body does not matter', () => {
    const spaced = '{ "item": { "id": "abc", "name": "Price $& more" } }';
    assert.strictEqual(verify('crystallize', Buffer.from(spaced), token(), signatureSecret, { url }), true);
  });

  it('rejects the old scheme (an HMAC keyed with the secret over the raw body string)', () => {
    const old = createHmac('sha256', signatureSecret).update(JSON.stringify({ url, method: 'POST', body })).digest('hex');
    assert.strictEqual(verify('crystallize', body, token({ hmac: old }), signatureSecret, { url }), false);
  });

  it('rejects a different body, URL or method', () => {
    assert.strictEqual(verify('crystallize', '{"item":{"id":"xyz"}}', token(), signatureSecret, { url }), false);
    assert.strictEqual(verify('crystallize', body, token(), signatureSecret, { url: `${url}/x` }), false);
    assert.strictEqual(verify('crystallize', body, token(), signatureSecret, { url, method: 'PUT' }), false);
  });

  it('rejects a wrong secret, a tampered JWT signature and alg none / HS512', () => {
    const t = token();
    assert.strictEqual(verify('crystallize', body, t, 'other-secret', { url }), false);
    const flipped = t.slice(0, -2) + (t.endsWith('AA') ? 'AB' : 'AA');
    assert.strictEqual(verify('crystallize', body, flipped, signatureSecret, { url }), false);
    const claims = { exp: now() + 1, hmac: hmacClaim(url, 'POST', JSON.parse(body)) };
    const none = `${b64url(JSON.stringify({ alg: 'none' }))}.${b64url(JSON.stringify(claims))}.x`;
    assert.strictEqual(verify('crystallize', body, none, signatureSecret, { url }), false);
    assert.strictEqual(verify('crystallize', body, jwt(claims, signatureSecret, { alg: 'HS512' }), signatureSecret, { url }), false);
  });

  it('rejects an expired token or one without exp', () => {
    assert.strictEqual(verify('crystallize', body, token({ exp: now() - 5 }), signatureSecret, { url }), false);
    assert.strictEqual(verify('crystallize', body, token({ exp: undefined }), signatureSecret, { url }), false);
  });

  it('returns false for invalid JSON in the body or the JWT', () => {
    assert.strictEqual(verify('crystallize', '{not json', token(), signatureSecret, { url }), false);
    assert.strictEqual(verify('crystallize', body, 'a.b.c', signatureSecret, { url }), false);
    assert.strictEqual(verify('crystallize', body, 'only-one-part', signatureSecret, { url }), false);
  });

  it('verifies a GET webhook whose payload is in new query parameters (webhookUrl option)', () => {
    const webhookUrl = 'https://example.com/hook?key=1';
    const received = 'https://example.com/hook?key=1&id=abc&type=product';
    const t = token({ hmac: hmacClaim(webhookUrl, 'GET', { id: 'abc', type: 'product' }) });
    assert.strictEqual(verify('crystallize', '', t, signatureSecret, { url: received, method: 'GET', webhookUrl }), true);
    assert.strictEqual(verify('crystallize', '', t, signatureSecret, { url: received, method: 'GET' }), false);
  });

  it('throws without url, or for a webhookUrl that is not a string', () => {
    assert.throws(() => verify('crystallize', body, token(), signatureSecret), /requires the url option/);
    assert.throws(() => verify('crystallize', body, token(), signatureSecret, { url, webhookUrl: 1 } as any), /webhookUrl/);
  });
});

describe('SendGrid Event Webhook (ECDSA P-256)', () => {
  // https://www.twilio.com/docs/sendgrid/for-developers/tracking-events/getting-started-event-webhook-security-features
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  // The dashboard shows the SPKI DER key as bare base64 (no PEM header)
  const dashboardKey = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const body = '[{"email":"a@example.com","event":"open","timestamp":1700000000}]\r\n';
  const sign = (ts: string, b: string | Buffer, key = privateKey) =>
    createSign('SHA256').update(Buffer.concat([Buffer.from(ts), Buffer.from(b)])).sign(key, 'base64');

  it('verifies with the bare base64 dashboard key, from the headers object', () => {
    const ts = String(now());
    const headers = {
      'X-Twilio-Email-Event-Webhook-Signature': sign(ts, body),
      'X-Twilio-Email-Event-Webhook-Timestamp': ts,
    };
    assert.strictEqual(verify('sendgrid', body, headers, dashboardKey), true);
  });

  it('verifies with a PEM key, and a dashboard key with surrounding whitespace', () => {
    const ts = String(now());
    assert.strictEqual(verify('sendgrid', body, `${sign(ts, body)},t=${ts}`, pem), true);
    assert.strictEqual(verify('sendgrid', Buffer.from(body), `${sign(ts, body)},t=${ts}`, `  ${dashboardKey}\n`), true);
  });

  it('rejects a tampered body, a different timestamp and another key', () => {
    const ts = String(now());
    const sig = sign(ts, body);
    const other = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    assert.strictEqual(verify('sendgrid', body.replace('open', 'click'), `${sig},t=${ts}`, dashboardKey), false);
    assert.strictEqual(verify('sendgrid', body, `${sig},t=${Number(ts) - 1}`, dashboardKey), false);
    assert.strictEqual(verify('sendgrid', body, `${sig},t=${ts}`, other), false);
  });

  it('refuses keys that are not EC P-256', () => {
    const ts = String(now());
    const p384 = generateKeyPairSync('ec', { namedCurve: 'P-384' });
    const sig384 = sign(ts, body, p384.privateKey);
    const der384 = p384.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    assert.strictEqual(verify('sendgrid', body, `${sig384},t=${ts}`, der384), false);
    const rsaKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsaSig = createSign('SHA256').update(Buffer.concat([Buffer.from(ts), Buffer.from(body)])).sign(rsaKey.privateKey, 'base64');
    const rsaPem = rsaKey.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    assert.strictEqual(verify('sendgrid', body, `${rsaSig},t=${ts}`, rsaPem), false);
  });

  it('returns false for a malformed key or signature, and a stale timestamp', () => {
    const ts = String(now());
    const sig = sign(ts, body);
    assert.strictEqual(verify('sendgrid', body, `${sig},t=${ts}`, 'not-a-key!'), false);
    assert.strictEqual(verify('sendgrid', body, `${sig},t=${ts}`, 'QUJD'), false);
    assert.strictEqual(verify('sendgrid', body, `${sig.slice(1)},t=${ts}`, dashboardKey), false);
    const old = String(now() - 600);
    assert.strictEqual(verify('sendgrid', body, `${sign(old, body)},t=${old}`, dashboardKey), false);
  });
});

describe('Twilio (#6: sort order, JSON bodies, empty bodies)', () => {
  // https://www.twilio.com/docs/usage/webhooks/webhooks-security
  const authToken = 'twilio-auth-token';
  const url = 'https://example.com/twilio/sms';
  const sig = (data: string) => createHmac('sha1', authToken).update(Buffer.from(data, 'utf8')).digest('base64');

  it('sorts mixed-case parameter names by code unit (uppercase first)', () => {
    const body = 'body=hello&From=%2B15550001111&AccountSid=AC1&apiVersion=2010-04-01';
    // Code-unit order: AccountSid, From, apiVersion, body
    const expected = sig(`${url}AccountSidAC1From+15550001111apiVersion2010-04-01bodyhello`);
    assert.strictEqual(verify('twilio', body, expected, authToken, { url }), true);
    // localeCompare order (AccountSid, apiVersion, body, From) is not what Twilio signs
    const localeOrder = sig(`${url}AccountSidAC1apiVersion2010-04-01bodyhelloFrom+15550001111`);
    assert.strictEqual(verify('twilio', body, localeOrder, authToken, { url }), false);
  });

  it('includes each value of a repeated parameter, sorted', () => {
    const body = 'MediaUrl=b&To=1&MediaUrl=a';
    assert.strictEqual(verify('twilio', body, sig(`${url}MediaUrlaMediaUrlbTo1`), authToken, { url }), true);
  });

  it('verifies a JSON body with bodySHA256 in the URL', () => {
    const json = '{"event":"call.completed","sid":"CA1"}';
    const hash = createHash('sha256').update(json).digest('hex');
    const jsonUrl = `${url}?bodySHA256=${hash}`;
    assert.strictEqual(verify('twilio', json, { 'x-twilio-signature': sig(jsonUrl) }, authToken, { url: jsonUrl }), true);
    assert.strictEqual(verify('twilio', Buffer.from(json), sig(jsonUrl), authToken, { url: jsonUrl }), true);
  });

  it('rejects a JSON body that does not match bodySHA256, even with a valid URL signature', () => {
    const json = '{"event":"call.completed"}';
    const hash = createHash('sha256').update(json).digest('hex');
    const jsonUrl = `${url}?bodySHA256=${hash}`;
    assert.strictEqual(verify('twilio', '{"event":"forged"}', sig(jsonUrl), authToken, { url: jsonUrl }), false);
  });

  it('verifies an empty body (the URL alone is signed)', () => {
    const getUrl = `${url}?CallSid=CA1&From=%2B1555`;
    assert.strictEqual(verify('twilio', '', sig(getUrl), authToken, { url: getUrl }), true);
    assert.strictEqual(verify('twilio', Buffer.alloc(0), sig(getUrl), authToken, { url: getUrl }), true);
    assert.strictEqual(verify('twilio', '', sig(url), authToken, { url: getUrl }), false);
  });

  it('returns false for invalid UTF-8 in a form body', () => {
    assert.strictEqual(verify('twilio', Buffer.from([0x61, 0x3d, 0xff]), sig(url), authToken, { url }), false);
  });
});

describe('Linear webhookTimestamp (#6)', () => {
  // https://linear.app/developers/webhooks
  const secret = 'linear-signing-secret';
  const bodyAt = (ms: unknown) => JSON.stringify({ action: 'create', type: 'Issue', webhookTimestamp: ms });
  const sig = (b: string) => createHmac('sha256', secret).update(b).digest('hex');

  it('accepts a webhookTimestamp within a minute (the default)', () => {
    const body = bodyAt(Date.now() - 30_000);
    assert.strictEqual(verify('linear', body, { 'linear-signature': sig(body) }, secret), true);
  });

  it('rejects a webhookTimestamp older than a minute by default', () => {
    const body = bodyAt(Date.now() - 120_000);
    assert.strictEqual(verify('linear', body, sig(body), secret), false);
  });

  it('honours the tolerance option (seconds)', () => {
    const body = bodyAt(Date.now() - 120_000);
    assert.strictEqual(verify('linear', body, sig(body), secret, { tolerance: 300 }), true);
    const recent = bodyAt(Date.now() - 30_000);
    assert.strictEqual(verify('linear', recent, sig(recent), secret, { tolerance: 10 }), false);
  });

  it('refuses a body without a numeric webhookTimestamp, or that is not JSON', () => {
    for (const body of [bodyAt(undefined), bodyAt(String(Date.now())), 'not json', 'null']) {
      assert.strictEqual(verify('linear', body, sig(body), secret), false, body);
    }
  });

  it('still rejects a valid timestamp with a wrong signature', () => {
    const body = bodyAt(Date.now());
    assert.strictEqual(verify('linear', body, sig(body + ' '), secret), false);
  });
});

describe('HubSpot v3 URI decoding (#6)', () => {
  // https://developers.hubspot.com/docs/api/webhooks/validating-requests
  const secret = 'hubspot-app-secret';
  const body = '{"eventType":"contact.creation"}';
  const sign = (method: string, uri: string, ts: string) =>
    createHmac('sha256', secret).update(method + uri + body + ts).digest('base64');

  it('decodes the listed characters in the request URI before signing', () => {
    const ts = String(Date.now());
    const received = 'https://example.com/hook?email=a%40b.com&next=%2Fhome%3Fx%3D1&list=%28a%2Cb%29%3B%21%24%27%2a';
    // HubSpot signs the decoded form
    const decoded = "https://example.com/hook?email=a@b.com&next=/home?x%3D1&list=(a,b);!$'*";
    assert.strictEqual(
      decoded,
      received.replace(/%(3A|2F|3F|40|21|24|27|28|29|2A|2C|3B)/gi, (m) => decodeURIComponent(m))
    );
    const sig = sign('POST', decoded, ts);
    assert.strictEqual(verify('hubspot', body, { 'x-hubspot-signature-v3': sig, 'x-hubspot-request-timestamp': ts }, secret, { url: received }), true);
  });

  it('does not decode other escapes (%3D, %20, %25)', () => {
    const ts = String(Date.now());
    const received = 'https://example.com/hook?q=a%3Db%20c%25';
    assert.strictEqual(verify('hubspot', body, `${sign('POST', received, ts)},t=${ts}`, secret, { url: received }), true);
    const overDecoded = 'https://example.com/hook?q=a=b c%';
    assert.strictEqual(verify('hubspot', body, `${sign('POST', overDecoded, ts)},t=${ts}`, secret, { url: received }), false);
  });

  it('an already-decoded URI still verifies', () => {
    const ts = String(Date.now());
    const uri = 'https://example.com/hook?email=a@b.com';
    assert.strictEqual(verify('hubspot', body, `${sign('POST', uri, ts)},t=${ts}`, secret, { url: uri }), true);
  });
});

describe('HubSpot v3 empty body', () => {
  // HubSpot signs method + uri + body + timestamp; a GET has an empty body
  const secret = 'hubspot-app-secret';
  const uri = 'https://example.com/hook?portalId=1';
  it('verifies an empty body (string or Buffer)', () => {
    const ts = String(Date.now());
    const sig = createHmac('sha256', secret).update(`GET${uri}${ts}`).digest('base64');
    assert.strictEqual(verify('hubspot', '', `${sig},t=${ts}`, secret, { url: uri, method: 'GET' }), true);
    assert.strictEqual(verify('hubspot', Buffer.alloc(0), { 'x-hubspot-signature-v3': sig, 'x-hubspot-request-timestamp': ts }, secret, { url: uri, method: 'GET' }), true);
    assert.strictEqual(verify('hubspot', '', `${sig},t=${ts}`, secret, { url: uri, method: 'POST' }), false);
  });
});

describe('Twilio default-port variants', () => {
  // twilio-node checks the URL with and without the default port
  const authToken = 'twilio-auth-token';
  const body = 'Body=hi&From=%2B1555';
  const sig = (u: string) => createHmac('sha1', authToken).update(`${u}BodyhiFrom+1555`).digest('base64');

  it('accepts a signature over the URL with :443 when url has no port', () => {
    assert.strictEqual(verify('twilio', body, sig('https://example.com:443/sms?x=1'), authToken, { url: 'https://example.com/sms?x=1' }), true);
  });

  it('accepts a signature over the URL without :443 when url has it', () => {
    assert.strictEqual(verify('twilio', body, sig('https://example.com/sms'), authToken, { url: 'https://example.com:443/sms' }), true);
  });

  it('uses :80 for http', () => {
    assert.strictEqual(verify('twilio', body, sig('http://example.com:80/sms'), authToken, { url: 'http://example.com/sms' }), true);
    assert.strictEqual(verify('twilio', body, sig('http://example.com:443/sms'), authToken, { url: 'http://example.com/sms' }), false);
  });

  it('removes any port, as twilio-node removePort() does', () => {
    assert.strictEqual(verify('twilio', body, sig('https://example.com/sms'), authToken, { url: 'https://example.com:8443/sms' }), true);
    assert.strictEqual(verify('twilio', body, sig('https://example.com:8443/sms'), authToken, { url: 'https://example.com:8443/sms' }), true);
    // A different non-default port is not substituted
    assert.strictEqual(verify('twilio', body, sig('https://example.com:9443/sms'), authToken, { url: 'https://example.com:8443/sms' }), false);
    // A default port is only added when the URL has no port
    assert.strictEqual(verify('twilio', body, sig('https://example.com:443/sms'), authToken, { url: 'https://example.com:8443/sms' }), false);
  });

  it('applies to JSON bodies with bodySHA256 too', () => {
    const json = '{"a":1}';
    const hash = createHash('sha256').update(json).digest('hex');
    const signed = `https://example.com:443/hook?bodySHA256=${hash}`;
    const s = createHmac('sha1', authToken).update(signed).digest('base64');
    assert.strictEqual(verify('twilio', json, s, authToken, { url: `https://example.com/hook?bodySHA256=${hash}` }), true);
  });
});

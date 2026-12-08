'use strict';

/**
 * webpush.js — a small, zero-dependency Web Push sender.
 *
 * Implements just enough of the Web Push protocol to send ONE real,
 * encrypted push notification:
 *
 *   - Payload encryption:  RFC 8291, "aes128gcm" content encoding
 *   - VAPID identification: RFC 8292, ES256-signed JWT
 *
 * Everything uses Node's built-in `node:crypto` and `node:https`.
 * No npm packages. Requires Node 16+ (uses crypto.hkdfSync).
 */

const crypto = require('node:crypto');
const https = require('node:https');
const { URL } = require('node:url');

/* ------------------------------------------------------------------ */
/* base64url helpers                                                   */
/* ------------------------------------------------------------------ */

function b64urlDecode(str) {
  if (typeof str !== 'string') throw new TypeError('expected a base64url string');
  let s = str.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4 !== 0) s += '=';
  return Buffer.from(s, 'base64');
}

function b64urlEncode(buf) {
  return Buffer.from(buf)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

/* ------------------------------------------------------------------ */
/* HKDF helpers (RFC 5869, SHA-256)                                    */
/* ------------------------------------------------------------------ */

// Full HKDF (extract + expand) — Node's hkdfSync does both steps.
function hkdf(ikm, salt, info, length) {
  return Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, length));
}

function hmac(key, data) {
  return crypto.createHmac('sha256', key).update(data).digest();
}

// HKDF-Expand only (needed by the decrypt path used in --self-test).
function hkdfExpand(prk, info, length) {
  const out = [];
  let prev = Buffer.alloc(0);
  let produced = 0;
  for (let counter = 1; produced < length; counter++) {
    prev = hmac(prk, Buffer.concat([prev, info, Buffer.from([counter])]));
    out.push(prev);
    produced += prev.length;
  }
  return Buffer.concat(out).subarray(0, length);
}

/* ------------------------------------------------------------------ */
/* VAPID keypair generation (ECDSA P-256)                              */
/* ------------------------------------------------------------------ */

function generateVapidKeys() {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return {
    publicKey: b64urlEncode(ecdh.getPublicKey(null, 'uncompressed')), // 65 bytes, 0x04 || X || Y
    privateKey: b64urlEncode(ecdh.getPrivateKey()), // 32 bytes
  };
}

/* ------------------------------------------------------------------ */
/* Payload encryption — RFC 8291 "aes128gcm"                           */
/* ------------------------------------------------------------------ */

/**
 * Encrypt `payload` (Buffer or string) for a push subscription.
 *
 * subscription = { endpoint, keys: { p256dh, auth } } (base64url strings,
 * exactly as the browser's PushSubscription.toJSON() returns them).
 *
 * Returns { body, salt, serverPublicKey } — `body` is the exact byte
 * sequence you POST to the endpoint.
 */
function encryptPayload(subscription, payload) {
  const uaPublic = b64urlDecode(subscription.keys.p256dh); // 65-byte uncompressed point
  const authSecret = b64urlDecode(subscription.keys.auth); // 16 bytes
  if (uaPublic.length !== 65) throw new Error('keys.p256dh must decode to 65 bytes');
  if (authSecret.length !== 16) throw new Error('keys.auth must decode to 16 bytes');

  // Ephemeral sender (application server) keypair for this one message.
  const sender = crypto.createECDH('prime256v1');
  sender.generateKeys();
  const senderPublic = sender.getPublicKey(null, 'uncompressed');

  const ecdhSecret = sender.computeSecret(uaPublic);

  // Key derivation, exactly as RFC 8291 section 3.4 describes:
  //   IKM  = HKDF(auth_secret, ecdh_secret, "WebPush: info\0" || ua_pub || as_pub)
  //   CEK  = HKDF(salt, IKM, "Content-Encoding: aes128gcm\0", 16)
  //   NONCE= HKDF(salt, IKM, "Content-Encoding: nonce\0", 12)
  const keyInfo = Buffer.concat([
    Buffer.from('WebPush: info\0', 'utf8'),
    uaPublic,
    senderPublic,
  ]);
  const ikm = hkdf(ecdhSecret, authSecret, keyInfo, 32);

  const salt = crypto.randomBytes(16);
  const cek = hkdf(ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0', 'utf8'), 16);
  const nonce = hkdf(ikm, salt, Buffer.from('Content-Encoding: nonce\0', 'utf8'), 12);

  // Single record: payload bytes followed by the 0x02 "last record" delimiter.
  const plaintext = Buffer.concat([
    Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8'),
    Buffer.from([0x02]),
  ]);

  const cipher = crypto.createCipheriv('aes-128-gcm', cek, nonce);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);

  // aes128gcm header: salt (16) || record size (uint32 BE) || keyid length (1) || keyid
  const header = Buffer.alloc(16 + 4 + 1);
  salt.copy(header, 0);
  header.writeUInt32BE(4096, 16); // record size
  header.writeUInt8(senderPublic.length, 20);

  const body = Buffer.concat([header, senderPublic, ciphertext]);
  return { body, salt, serverPublicKey: senderPublic };
}

/**
 * Decrypt a body produced by encryptPayload. Not needed to send pushes —
 * it exists so `--self-test` can prove the encryption round-trips, and so
 * readers can see the receiver's side of RFC 8291.
 */
function decryptPayload(body, uaPrivateKeyB64, uaPublicKeyB64, authB64) {
  const salt = body.subarray(0, 16);
  const recordSize = body.readUInt32BE(16);
  const keyIdLen = body.readUInt8(20);
  const senderPublic = body.subarray(21, 21 + keyIdLen);
  const ciphertext = body.subarray(21 + keyIdLen);
  void recordSize; // single-record messages only in this tool

  const uaPublic = b64urlDecode(uaPublicKeyB64);
  const authSecret = b64urlDecode(authB64);

  const receiver = crypto.createECDH('prime256v1');
  receiver.setPrivateKey(b64urlDecode(uaPrivateKeyB64));
  const ecdhSecret = receiver.computeSecret(senderPublic);

  // Receiver side reverses the derivation using extract/expand explicitly.
  const prkKey = hmac(authSecret, ecdhSecret);
  const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0', 'utf8'), uaPublic, senderPublic]);
  const ikm = hkdfExpand(prkKey, keyInfo, 32);
  const prk = hmac(salt, ikm);
  const cek = hkdfExpand(prk, Buffer.from('Content-Encoding: aes128gcm\0', 'utf8'), 16);
  const nonce = hkdfExpand(prk, Buffer.from('Content-Encoding: nonce\0', 'utf8'), 12);

  const tag = ciphertext.subarray(ciphertext.length - 16);
  const data = ciphertext.subarray(0, ciphertext.length - 16);
  const decipher = crypto.createDecipheriv('aes-128-gcm', cek, nonce);
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(data), decipher.final()]);

  // Strip padding: zero bytes, then the 0x02 (last) or 0x01 delimiter.
  let end = plain.length;
  while (end > 0 && plain[end - 1] === 0x00) end--;
  if (end > 0 && (plain[end - 1] === 0x02 || plain[end - 1] === 0x01)) end--;
  return plain.subarray(0, end);
}

/* ------------------------------------------------------------------ */
/* VAPID — RFC 8292                                                    */
/* ------------------------------------------------------------------ */

// Build a private KeyObject from raw VAPID scalars via JWK.
function vapidPrivateKeyObject(publicKeyB64, privateKeyB64) {
  const pub = b64urlDecode(publicKeyB64);
  if (pub.length !== 65 || pub[0] !== 0x04) {
    throw new Error('VAPID public key must be a 65-byte uncompressed P-256 point');
  }
  const jwk = {
    kty: 'EC',
    crv: 'P-256',
    x: b64urlEncode(pub.subarray(1, 33)),
    y: b64urlEncode(pub.subarray(33, 65)),
    d: b64urlEncode(b64urlDecode(privateKeyB64)),
  };
  return crypto.createPrivateKey({ key: jwk, format: 'jwk' });
}

function buildVapidAuthorization(endpoint, vapid, subject) {
  const audience = new URL(endpoint).origin;
  const header = { typ: 'JWT', alg: 'ES256' };
  const claims = {
    aud: audience,
    exp: Math.floor(Date.now() / 1000) + 12 * 60 * 60, // 12 hours (max allowed)
    sub: subject,
  };
  const signingInput =
    b64urlEncode(Buffer.from(JSON.stringify(header))) +
    '.' +
    b64urlEncode(Buffer.from(JSON.stringify(claims)));

  const key = vapidPrivateKeyObject(vapid.publicKey, vapid.privateKey);
  // dsaEncoding 'ieee-p1363' gives the raw R||S signature JWS requires.
  const signature = crypto.sign('sha256', Buffer.from(signingInput, 'utf8'), {
    key,
    dsaEncoding: 'ieee-p1363',
  });

  const jwt = signingInput + '.' + b64urlEncode(signature);
  return { authorization: `vapid t=${jwt}, k=${vapid.publicKey}`, jwt, claims };
}

/* ------------------------------------------------------------------ */
/* Build + send the request                                            */
/* ------------------------------------------------------------------ */

/**
 * Build everything needed for the HTTP request without sending it.
 * Used by --dry-run and by the web app's philosophy: show the developer
 * exactly what would go over the wire.
 */
function buildRequest(subscription, payload, vapid, options = {}) {
  const { body } = encryptPayload(subscription, payload);
  const { authorization } = buildVapidAuthorization(subscription.endpoint, vapid, options.subject);
  const headers = {
    'Content-Encoding': 'aes128gcm',
    'Content-Type': 'application/octet-stream',
    'Content-Length': body.length,
    TTL: String(options.ttl != null ? options.ttl : 86400),
    Authorization: authorization,
  };
  if (options.urgency) headers.Urgency = options.urgency;
  if (options.topic) headers.Topic = options.topic;
  return { method: 'POST', endpoint: subscription.endpoint, headers, body };
}

function sendPush(subscription, payload, vapid, options = {}) {
  const request = buildRequest(subscription, payload, vapid, options);
  const url = new URL(request.endpoint);

  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        method: 'POST',
        hostname: url.hostname,
        port: url.port || 443,
        path: url.pathname + url.search,
        headers: request.headers,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () =>
          resolve({
            statusCode: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
            request,
          })
        );
      }
    );
    req.on('error', reject);
    req.write(request.body);
    req.end();
  });
}

/**
 * Generate a fake browser subscription (fresh UA keys) for --self-test
 * and --dry-run. The endpoint is the RFC example; nothing is sent to it
 * in dry-run mode.
 */
function generateTestSubscription(endpoint = 'https://push.example.com/wpush/v2/test-subscription') {
  const ua = crypto.createECDH('prime256v1');
  ua.generateKeys();
  return {
    subscription: {
      endpoint,
      keys: {
        p256dh: b64urlEncode(ua.getPublicKey(null, 'uncompressed')),
        auth: b64urlEncode(crypto.randomBytes(16)),
      },
    },
    uaPrivateKey: b64urlEncode(ua.getPrivateKey()),
  };
}

module.exports = {
  b64urlDecode,
  b64urlEncode,
  generateVapidKeys,
  encryptPayload,
  decryptPayload,
  buildVapidAuthorization,
  buildRequest,
  sendPush,
  generateTestSubscription,
};

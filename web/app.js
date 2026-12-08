'use strict';

/**
 * infyPushTest — browser side.
 *
 * Everything runs locally with the Web Push API + WebCrypto:
 *   1. Optionally generate a demo VAPID keypair (ECDSA P-256).
 *   2. Subscribe this browser via the service worker.
 *   3. Encrypt a payload for that subscription exactly like a server
 *      would (RFC 8291 aes128gcm) and sign a VAPID JWT (RFC 8292).
 *
 * The one thing a web page cannot do is POST to the push service
 * (CORS) — so this page shows you the exact request and generates the
 * server snippet that sends it. No pretending otherwise.
 */

/* ---------------------------------------------------------------- */
/* small helpers                                                     */
/* ---------------------------------------------------------------- */

const $ = (id) => document.getElementById(id);

function b64urlEncode(bytes) {
  let bin = '';
  new Uint8Array(bytes).forEach((b) => (bin += String.fromCharCode(b)));
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecode(str) {
  let s = String(str).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function concatBytes(...arrays) {
  const total = arrays.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

const text = (s) => new TextEncoder().encode(s);

/* State: the demo keypair lives in memory only. */
let demoKeys = null; // { publicB64, privateB64, privateKey: CryptoKey }

/* ---------------------------------------------------------------- */
/* 1. Demo VAPID keypair (WebCrypto ECDSA)                           */
/* ---------------------------------------------------------------- */

$('btn-demo-keys').addEventListener('click', async () => {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const rawPublic = await crypto.subtle.exportKey('raw', pair.publicKey); // 65 bytes
  const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  demoKeys = {
    publicB64: b64urlEncode(rawPublic),
    privateB64: jwk.d, // base64url already, per JWK spec
    privateKey: pair.privateKey,
  };
  $('vapid-public').value = demoKeys.publicB64;
  $('demo-key-note').hidden = false;
  refreshSnippet();
});

/* ---------------------------------------------------------------- */
/* 2. Subscribe this browser                                         */
/* ---------------------------------------------------------------- */

$('btn-subscribe').addEventListener('click', async () => {
  const status = $('subscribe-status');
  try {
    const publicKey = $('vapid-public').value.trim();
    if (!publicKey) throw new Error('Add a VAPID public key first (step 1).');

    if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
      throw new Error('This browser does not support Web Push.');
    }
    const permission = await Notification.requestPermission();
    if (permission !== 'granted') throw new Error(`Notification permission was "${permission}".`);

    const registration = await navigator.serviceWorker.register('sw.js');
    await navigator.serviceWorker.ready;

    // Reuse an existing subscription for this key if there is one.
    let subscription = await registration.pushManager.getSubscription();
    if (subscription) await subscription.unsubscribe();
    subscription = await registration.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: b64urlDecode(publicKey),
    });

    $('subscription-json').value = JSON.stringify(subscription.toJSON(), null, 2);
    status.textContent = 'Subscribed. The subscription JSON is below — it is tied to the VAPID key above.';
    refreshSnippet();
  } catch (err) {
    status.textContent = `Could not subscribe: ${err.message}`;
  }
});

function readSubscription() {
  const raw = $('subscription-json').value.trim();
  if (!raw) throw new Error('No subscription yet — subscribe (step 2) or paste a subscription JSON.');
  let sub;
  try {
    sub = JSON.parse(raw);
  } catch {
    throw new Error('Subscription box does not contain valid JSON.');
  }
  if (!sub.endpoint || !sub.keys || !sub.keys.p256dh || !sub.keys.auth) {
    throw new Error('Subscription JSON needs endpoint, keys.p256dh and keys.auth.');
  }
  return sub;
}

function readPayload() {
  const rawJson = $('f-json').value.trim();
  if (rawJson) {
    JSON.parse(rawJson); // validate; throws with a useful message
    return rawJson;
  }
  const payload = { title: $('f-title').value, body: $('f-body').value };
  if ($('f-icon').value.trim()) payload.icon = $('f-icon').value.trim();
  if ($('f-url').value.trim()) payload.url = $('f-url').value.trim();
  return JSON.stringify(payload);
}

/* ---------------------------------------------------------------- */
/* 3. Encrypt the payload — RFC 8291, browser edition                */
/*    (same math as cli/webpush.js, done with WebCrypto)             */
/* ---------------------------------------------------------------- */

async function hkdf(ikmBytes, salt, info, bits) {
  const key = await crypto.subtle.importKey('raw', ikmBytes, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt, info },
      key,
      bits
    )
  );
}

async function encryptPayload(subscription, payloadString) {
  const uaPublic = b64urlDecode(subscription.keys.p256dh);
  const authSecret = b64urlDecode(subscription.keys.auth);

  const uaKey = await crypto.subtle.importKey(
    'raw',
    uaPublic,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );
  const senderPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
  const senderPublic = new Uint8Array(await crypto.subtle.exportKey('raw', senderPair.publicKey));
  const ecdhSecret = new Uint8Array(
    await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, senderPair.privateKey, 256)
  );

  const keyInfo = concatBytes(text('WebPush: info\0'), uaPublic, senderPublic);
  const ikm = await hkdf(ecdhSecret, authSecret, keyInfo, 256);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(ikm, salt, text('Content-Encoding: aes128gcm\0'), 128);
  const nonce = await hkdf(ikm, salt, text('Content-Encoding: nonce\0'), 96);

  const plaintext = concatBytes(text(payloadString), new Uint8Array([0x02]));
  const cekKey = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, cekKey, plaintext)
  );

  // aes128gcm header: salt || record size (4096) || keyid length || keyid
  const header = new Uint8Array(16 + 4 + 1);
  header.set(salt, 0);
  new DataView(header.buffer).setUint32(16, 4096);
  header[20] = senderPublic.length;

  return concatBytes(header, senderPublic, ciphertext);
}

/* ---------------------------------------------------------------- */
/* 4. VAPID JWT — RFC 8292 (only possible when we hold the key)      */
/* ---------------------------------------------------------------- */

async function buildVapidJwt(endpoint) {
  if (!demoKeys) return null;
  const header = { typ: 'JWT', alg: 'ES256' };
  const claims = {
    aud: new URL(endpoint).origin,
    exp: Math.floor(Date.now() / 1000) + 12 * 60 * 60,
    sub: 'mailto:you@example.com', // placeholder — use your own in production
  };
  const signingInput =
    b64urlEncode(text(JSON.stringify(header))) + '.' + b64urlEncode(text(JSON.stringify(claims)));
  // WebCrypto ECDSA signatures are already raw R||S — what JWS wants.
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    demoKeys.privateKey,
    text(signingInput)
  );
  return signingInput + '.' + b64urlEncode(signature);
}

/* ---------------------------------------------------------------- */
/* Build button                                                      */
/* ---------------------------------------------------------------- */

$('btn-build').addEventListener('click', async () => {
  const status = $('build-status');
  try {
    const subscription = readSubscription();
    const payload = readPayload();
    const body = await encryptPayload(subscription, payload);

    const headers = {
      'Content-Encoding': 'aes128gcm',
      'Content-Type': 'application/octet-stream',
      'Content-Length': body.length,
      TTL: '86400',
    };
    const jwt = await buildVapidJwt(subscription.endpoint);
    if (jwt) {
      headers.Authorization = `vapid t=${jwt}, k=${demoKeys.publicB64}`;
    } else {
      headers.Authorization =
        'vapid t=<JWT signed with your private key>, k=' +
        ($('vapid-public').value.trim() || '<your VAPID public key>');
    }

    $('request-headers').textContent =
      `POST ${subscription.endpoint}\n` +
      Object.entries(headers)
        .map(([k, v]) => `${k}: ${v}`)
        .join('\n');
    $('request-body').textContent = b64urlEncode(body);
    $('body-size').textContent = body.length;
    $('request-output').hidden = false;
    status.textContent = jwt
      ? 'Built with your demo keypair — this request is complete and real.'
      : 'Built. The Authorization line is a template: only the holder of the VAPID private key can sign it.';
    refreshSnippet();
  } catch (err) {
    status.textContent = `Could not build the request: ${err.message}`;
  }
});

/* ---------------------------------------------------------------- */
/* 5. Server snippet (Node + web-push library)                       */
/* ---------------------------------------------------------------- */

function refreshSnippet() {
  let subscription = null;
  try {
    subscription = readSubscription();
  } catch {
    /* not yet — snippet stays a placeholder */
  }
  if (!subscription) return;

  let payload = '';
  try {
    payload = readPayload();
  } catch {
    payload = '{"title":"infyPushTest"}';
  }

  const publicKey = $('vapid-public').value.trim() || '<YOUR_VAPID_PUBLIC_KEY>';
  const privateKey = demoKeys ? demoKeys.privateB64 : '<YOUR_VAPID_PRIVATE_KEY>';

  $('server-snippet').textContent = `// npm install web-push
const webpush = require('web-push');

webpush.setVapidDetails(
  'mailto:you@example.com', // <-- put your real contact here
  '${publicKey}',
  '${privateKey}'
);

const subscription = ${JSON.stringify(subscription, null, 2)};

webpush
  .sendNotification(subscription, ${JSON.stringify(payload)})
  .then(() => console.log('Push sent'))
  .catch((err) => console.error('Failed:', err.statusCode, err.body));
`;
}

$('subscription-json').addEventListener('input', refreshSnippet);
$('vapid-public').addEventListener('input', refreshSnippet);
['f-title', 'f-body', 'f-icon', 'f-url', 'f-json'].forEach((id) =>
  $(id).addEventListener('input', refreshSnippet)
);

$('btn-copy-snippet').addEventListener('click', async () => {
  await navigator.clipboard.writeText($('server-snippet').textContent);
  $('btn-copy-snippet').textContent = 'Copied';
  setTimeout(() => ($('btn-copy-snippet').textContent = 'Copy snippet'), 1500);
});

#!/usr/bin/env node
'use strict';

/**
 * infypushtest — send one real Web Push notification from the command line.
 *
 * Zero dependencies: the encryption (RFC 8291) and VAPID signing (RFC 8292)
 * live in ./webpush.js and use only Node's built-in crypto.
 *
 *   node cli/infypushtest.js --help
 */

const fs = require('node:fs');
const {
  b64urlDecode,
  b64urlEncode,
  generateVapidKeys,
  buildRequest,
  sendPush,
  generateTestSubscription,
  decryptPayload,
} = require('./webpush');

const HELP = `infypushtest — send one real Web Push test notification

USAGE
  node cli/infypushtest.js --endpoint <url> --p256dh <key> --auth <secret> \\
      --vapid-public <key> --vapid-private <key> --subject <mailto:...> \\
      [payload options]

  Get --endpoint / --p256dh / --auth from a browser subscription:
  open web/index.html, subscribe, and copy the subscription JSON.
  Or pass --subscription-file <file.json> instead of the three flags.

REQUIRED (to send)
  --endpoint <url>          Push service URL from the subscription
  --p256dh <base64url>      Subscription keys.p256dh
  --auth <base64url>        Subscription keys.auth
  --vapid-public <base64url>
  --vapid-private <base64url>
  --subject <mailto:you@example.com | https://your-site>
                            VAPID contact (push services require this)

PAYLOAD OPTIONS
  --title <text>            Notification title        (default: "infyPushTest")
  --body <text>             Notification body text
  --icon <url>              Icon URL
  --url <url>               URL to open on click
  --json <json>             Raw JSON payload string — overrides the fields above
  --ttl <seconds>           How long the push service keeps trying (default 86400)
  --urgency <level>         very-low | low | normal | high

OTHER MODES
  --generate-vapid          Print a fresh VAPID keypair and exit
  --dry-run                 Build the exact request and print it (headers +
                            base64 body) without sending anything. Uses a
                            throwaway test subscription unless you pass a
                            real one.
  --self-test               Encrypt + decrypt a message in-process and verify
                            a VAPID signature. No network. Exit code 0 = pass.
  --help                    This text
`;

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) throw new Error(`unexpected argument: ${a}`);
    const eq = a.indexOf('=');
    if (eq !== -1) {
      args[a.slice(2, eq)] = a.slice(eq + 1);
    } else if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
      args[a.slice(2)] = argv[++i];
    } else {
      args[a.slice(2)] = true; // boolean flag
    }
  }
  return args;
}

function fail(msg) {
  console.error(`error: ${msg}\n\nRun with --help for usage.`);
  process.exit(1);
}

function resolveSubscription(args) {
  if (args['subscription-file']) {
    const parsed = JSON.parse(fs.readFileSync(args['subscription-file'], 'utf8'));
    if (!parsed.endpoint || !parsed.keys) fail('subscription file must be a PushSubscription JSON');
    return parsed;
  }
  if (args.endpoint && args.p256dh && args.auth) {
    return { endpoint: args.endpoint, keys: { p256dh: args.p256dh, auth: args.auth } };
  }
  return null;
}

function resolvePayload(args) {
  if (args.json) return args.json;
  return JSON.stringify({
    title: args.title || 'infyPushTest',
    body: args.body || 'It works. This push was sent by infyPushTest.',
    icon: args.icon || undefined,
    url: args.url || undefined,
  });
}

function runSelfTest() {
  const crypto = require('node:crypto');
  const { buildVapidAuthorization, encryptPayload } = require('./webpush');

  console.log('self-test: generating a throwaway subscription + VAPID keys...');
  const { subscription, uaPrivateKey } = generateTestSubscription();
  const vapid = generateVapidKeys();
  const payload = JSON.stringify({ title: 'self-test', body: 'round-trip check' });

  // 1) Encryption round-trip: encrypt as the server, decrypt as the browser.
  const { body } = encryptPayload(subscription, payload);
  const decrypted = decryptPayload(body, uaPrivateKey, subscription.keys.p256dh, subscription.keys.auth);
  if (decrypted.toString('utf8') !== payload) {
    console.error('FAIL: decrypted payload does not match the original');
    process.exit(1);
  }
  console.log(`ok: encrypted ${body.length} bytes, decrypted back to the exact payload`);

  // 2) VAPID: verify the JWT signature against the public key.
  const { jwt } = buildVapidAuthorization(subscription.endpoint, vapid, 'mailto:test@example.com');
  const [h, c, s] = jwt.split('.');
  const pub = Buffer.from(
    vapid.publicKey.replace(/-/g, '+').replace(/_/g, '/'),
    'base64'
  );
  const jwk = {
    kty: 'EC',
    crv: 'P-256',
    x: b64urlEncode(pub.subarray(1, 33)),
    y: b64urlEncode(pub.subarray(33, 65)),
  };
  const verifyKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  const sig = Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  const valid = crypto.verify(
    'sha256',
    Buffer.from(`${h}.${c}`, 'utf8'),
    { key: verifyKey, dsaEncoding: 'ieee-p1363' },
    sig
  );
  if (!valid) {
    console.error('FAIL: VAPID JWT signature did not verify');
    process.exit(1);
  }
  console.log('ok: VAPID JWT signature verifies against the public key');

  // 3) Independent check: decrypt the worked example from RFC 8291
  //    section 5. If the key derivation drifted from the spec, this fails
  //    even when the round-trip above passes.
  const rfcBody = b64urlDecode(
    'DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml' +
      'mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT' +
      'pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN'
  );
  const rfcPlain = decryptPayload(
    rfcBody,
    'q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94',
    'BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4',
    'BTBZMqHH6r4Tts7J_aSIgg'
  );
  if (rfcPlain.toString('utf8') !== 'When I grow up, I want to be a watermelon') {
    console.error('FAIL: RFC 8291 section 5 test vector did not decrypt');
    process.exit(1);
  }
  console.log('ok: RFC 8291 section 5 test vector decrypts to the RFC plaintext');
  console.log('self-test passed.');
}

async function main() {
  const args = parseArgs(process.argv.slice(2));

  if (args.help || process.argv.length <= 2) {
    console.log(HELP);
    return;
  }

  if (args['generate-vapid']) {
    const keys = generateVapidKeys();
    console.log(JSON.stringify(keys, null, 2));
    console.log('\nKeep the private key secret. The public key goes in your web page.');
    return;
  }

  if (args['self-test']) {
    runSelfTest();
    return;
  }

  const payload = resolvePayload(args);
  const ttl = args.ttl != null ? Number(args.ttl) : undefined;
  const options = { subject: args.subject, ttl, urgency: args.urgency };

  if (args['dry-run']) {
    // Use the caller's subscription/VAPID if given, else throwaway values,
    // so the printed request is shaped exactly like a real one.
    const sub = resolveSubscription(args) || generateTestSubscription().subscription;
    const vapid =
      args['vapid-public'] && args['vapid-private']
        ? { publicKey: args['vapid-public'], privateKey: args['vapid-private'] }
        : generateVapidKeys();
    if (!options.subject) options.subject = 'mailto:test@example.com';

    const req = buildRequest(sub, payload, vapid, options);
    console.log(`POST ${req.endpoint}`);
    for (const [k, v] of Object.entries(req.headers)) console.log(`${k}: ${v}`);
    console.log(`\nBody (${req.body.length} bytes, base64):`);
    console.log(req.body.toString('base64'));
    console.log('\n(dry run — nothing was sent)');
    return;
  }

  // Real send: everything is required.
  const subscription = resolveSubscription(args);
  if (!subscription) fail('missing subscription: pass --endpoint/--p256dh/--auth or --subscription-file');
  if (!args['vapid-public'] || !args['vapid-private']) fail('missing --vapid-public / --vapid-private');
  if (!args.subject) fail('missing --subject (e.g. --subject mailto:you@example.com)');

  const vapid = { publicKey: args['vapid-public'], privateKey: args['vapid-private'] };
  console.log(`Sending to ${subscription.endpoint} ...`);
  const res = await sendPush(subscription, payload, vapid, options);

  if (res.statusCode >= 200 && res.statusCode < 300) {
    console.log(`Delivered to the push service (HTTP ${res.statusCode}). Check your device.`);
  } else {
    console.error(`Push service rejected the request: HTTP ${res.statusCode}`);
    if (res.body) console.error(res.body);
    if (res.statusCode === 404 || res.statusCode === 410) {
      console.error('The subscription is gone (browser unsubscribed or expired). Subscribe again.');
    }
    process.exit(1);
  }
}

main().catch((err) => fail(err.message));

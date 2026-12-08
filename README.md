# infyPushTest

A tiny, free tool for testing Web Push notifications — without creating a
OneSignal or Firebase account first.

<!-- Screenshot placeholder: web app, subscribed, with the built request shown.
     Add docs/screenshot.png once the page has been run in a real browser. -->

## Why

Testing Web Push usually goes like this: sign up for a push SaaS, add their
SDK, click through a dashboard, and still not know what actually got sent to
the browser. The protocol underneath is not complicated — it's one encrypted
POST — but the tooling hides it.

infyPushTest shows you the whole thing:

1. **A web page** (`web/`) that subscribes your browser against *your own*
   VAPID key (or a demo pair it generates in the browser), lets you compose a
   payload, and then shows you the **exact subscription JSON** and the **exact
   encrypted request** your server would send — headers, VAPID token, and the
   encrypted body, all computed in front of you with WebCrypto.
2. **A small CLI** (`cli/`) that takes an endpoint, keys, and a payload and
   sends **one real test push**. Zero npm dependencies — the encryption
   (RFC 8291) and VAPID signing (RFC 8292) are implemented with Node's
   built-in crypto, in one readable file, on purpose. Reading
   `cli/webpush.js` is a decent way to learn the protocol.

## Quickstart

### The web page

Service workers don't run from `file://`, so serve the folder:

```bash
python3 -m http.server 8080 --directory web
# open http://localhost:8080
```

Then: generate a demo keypair (or paste your own VAPID public key) →
subscribe the browser → compose a payload → build the request. The page
generates a copy-paste Node snippet (using the `web-push` library) with all
your values filled in, because the one thing a browser tab genuinely cannot
do is POST to a push service — CORS blocks it. So the page does the honest
half (keys, subscription, encryption, signing) and shows you the rest.

### The CLI

Requires Node 16 or newer. No install step — there are no dependencies.

```bash
# 1. Generate VAPID keys (once; keep the private key secret)
node cli/infypushtest.js --generate-vapid

# 2. Get a subscription: run the web page above, or use your own app.
#    Then send one real push:
node cli/infypushtest.js \
  --endpoint "https://fcm.googleapis.com/fcm/send/…" \
  --p256dh "…" --auth "…" \
  --vapid-public "…" --vapid-private "…" \
  --subject "mailto:you@example.com" \
  --title "Hello" --body "It works"

# Or read the subscription from a file instead:
node cli/infypushtest.js --subscription-file sub.json \
  --vapid-public "…" --vapid-private "…" \
  --subject "mailto:you@example.com" --title "Hello"
```

Not sure it's working? Two no-network checks:

```bash
node cli/infypushtest.js --self-test   # encrypts + decrypts in-process, verifies a VAPID signature
node cli/infypushtest.js --dry-run     # prints the exact request it would send, sends nothing
```

(`--subscription-file` is git-ignored by default in this repo, so real
subscriptions don't get committed by accident.)

## What it can't do

Honesty section — the limits are real:

- **The web page cannot send the push for you.** Browsers block the POST to
  the push service (CORS). The page prepares and shows everything; sending
  takes the snippet or the CLI. Any tool that claims to send from a static
  page alone is sending from *their* server, with *their* keys.
- **Demo keys are demo keys.** The in-browser keypair is generated with
  WebCrypto and the private key never leaves the page — but for production,
  generate VAPID keys on your server and keep the private key there.
- **No delivery guarantees.** The CLI reports what the push service answered
  (including 404/410 when a subscription is dead). Whether the device shows
  the notification depends on the browser, the OS, and the user's settings.
- **One message per run.** No campaigns, no scheduling, no audience storage,
  no analytics. It's a test tool, not a push platform. If you outgrow it,
  that's the point where a real service — or a self-hosted sender built on
  the same protocol — makes sense.
- **Subscriptions are per-browser, per-device.** A subscription made in
  desktop Chrome says nothing about your phone. Test where your users are.

## Layout

```
web/            the static page (index.html, app.js, sw.js, style.css)
cli/            infypushtest.js (CLI) + webpush.js (the protocol, zero-dep)
```

## License

MIT — see `LICENSE`. Do whatever you want with it; a GitHub star is thanks
enough if it saved you a SaaS signup.

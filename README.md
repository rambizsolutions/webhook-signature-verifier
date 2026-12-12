# Webhook Signature Verifier

An offline, client-side tool for debugging webhook signature mismatches. Paste the raw
request body, the signature header, and the shared secret; the tool recomputes
HMAC-SHA256 (and optionally SHA1) in the browser via WebCrypto and compares the result
against the provided signature in both hex and base64. It reports match/mismatch and
shows the exact canonical string that was hashed.

## What it does

- Parses common signature header formats:
  - plain hex or base64
  - Stripe style `t=1700000000,v1=<hex>` (multiple `v1=` values supported)
  - GitHub style `sha256=<hex>`
  - Slack style `v0=<hex>`
- Tries a set of canonical-string variants controlled by toggles:
  - raw body
  - body with a trailing newline appended
  - body with a trailing newline stripped
  - JSON re-serialized compactly (`JSON.stringify`)
  - JSON re-serialized with sorted keys (stable stringify)
  - timestamp + `.` + body (Stripe)
  - timestamp + body
- Compares each computed digest against every candidate signature in both hex and
  base64, and highlights which variant and encoding produced the match.
- Shows a table of every variant tried with its hex and base64 digest, so you can see
  exactly what your server is (or isn't) doing.

## How to run

No build step, no server, no network. Open `index.html` directly in a modern browser
(Chrome, Firefox, Safari, Edge). WebCrypto requires a secure context; `file://` is
accepted by current browsers for `crypto.subtle`. If your browser blocks it, serve the
folder locally, e.g. `python3 -m http.server` and open `http://localhost:8000/`.

## How to test

```
node tests/logic.test.js
```

Uses only Node's built-in `assert` and `crypto`. Prints `ok - N checks passed` and exits
non-zero on failure. The test suite requires `../assets/logic.js` and exercises the pure
functions: encoding helpers, header parsing, canonical-string variant building, and
end-to-end evaluation against real HMACs computed with `node:crypto`.

## Limits

- Only HMAC-SHA256 and HMAC-SHA1 are supported. RSA/Ed25519 signatures are out of scope.
- The tool does not verify timestamps against a tolerance window; it only uses the
  timestamp as part of the canonical string when the relevant toggle is on.
- JSON re-serialization uses `JSON.parse`/`JSON.stringify`, so it will not preserve
  duplicate keys, number formatting, or whitespace from the original body.
- Signature comparison is byte equality after decoding; it is not a full constant-time
  implementation across the network, only within the local comparison loop.
- The tool never sends data anywhere; everything runs in the page.

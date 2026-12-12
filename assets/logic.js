/* Pure logic for the webhook signature verifier.
 * No DOM, no crypto here: only string canonicalization, encoding helpers,
 * and comparison. The actual HMAC is computed by the caller (WebCrypto in
 * the browser, node:crypto in tests) and passed in as hex/base64 strings.
 */
(function (root) {
  "use strict";

  // ---- Encoding helpers -------------------------------------------------

  function bytesToHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      var b = bytes[i] & 0xff;
      out += (b < 16 ? "0" : "") + b.toString(16);
    }
    return out;
  }

  function bytesToBase64(bytes) {
    var bin = "";
    for (var i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i] & 0xff);
    }
    if (typeof btoa === "function") return btoa(bin);
    // Node fallback
    return Buffer.from(bin, "binary").toString("base64");
  }

  function hexToBytes(hex) {
    var clean = String(hex).trim().replace(/^0x/i, "");
    if (clean.length % 2 !== 0 || /[^0-9a-fA-F]/.test(clean)) return null;
    var out = new Uint8Array(clean.length / 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.substr(i * 2, 2), 16);
    }
    return out;
  }

  function base64ToBytes(b64) {
    var clean = String(b64).trim();
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) return null;
    try {
      var bin;
      if (typeof atob === "function") {
        bin = atob(clean);
      } else {
        bin = Buffer.from(clean, "base64").toString("binary");
      }
      var out = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i) & 0xff;
      return out;
    } catch (e) {
      return null;
    }
  }

  // Constant-time-ish comparison of two byte arrays.
  function bytesEqual(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }

  // ---- Signature header parsing ----------------------------------------

  // Parses a signature header into a list of candidate signatures.
  // Handles:
  //   - plain hex or base64
  //   - Stripe style: t=1700000000,v1=hex,v1=hex2
  //   - GitHub style: sha256=hex
  //   - Slack style: v0=hex
  // Returns { timestamp: string|null, candidates: [{scheme, value}] }
  function parseSignatureHeader(header) {
    var raw = String(header == null ? "" : header).trim();
    var result = { timestamp: null, candidates: [] };
    if (!raw) return result;

    if (raw.indexOf("=") === -1) {
      result.candidates.push({ scheme: "raw", value: raw });
      return result;
    }

    var parts = raw.split(",");
    for (var i = 0; i < parts.length; i++) {
      var part = parts[i].trim();
      if (!part) continue;
      var eq = part.indexOf("=");
      if (eq === -1) {
        result.candidates.push({ scheme: "raw", value: part });
        continue;
      }
      var key = part.slice(0, eq).trim();
      var val = part.slice(eq + 1).trim();
      if (key === "t" || key === "timestamp" || key === "ts") {
        result.timestamp = val;
      } else {
        result.candidates.push({ scheme: key, value: val });
      }
    }
    return result;
  }

  // ---- Canonical string variants ---------------------------------------

  function tryParseJson(text) {
    try {
      return { ok: true, value: JSON.parse(text) };
    } catch (e) {
      return { ok: false, value: null };
    }
  }

  function stableStringify(value) {
    if (value === null || typeof value !== "object") return JSON.stringify(value);
    if (Array.isArray(value)) {
      var arr = [];
      for (var i = 0; i < value.length; i++) arr.push(stableStringify(value[i]));
      return "[" + arr.join(",") + "]";
    }
    var keys = Object.keys(value).sort();
    var parts = [];
    for (var k = 0; k < keys.length; k++) {
      parts.push(JSON.stringify(keys[k]) + ":" + stableStringify(value[keys[k]]));
    }
    return "{" + parts.join(",") + "}";
  }

  // Builds the list of canonical-string variants to try.
  // opts: { trailingNewline, stripTrailingNewline, reserialize, reserializeSorted,
  //         timestampPrefix, timestampDot }
  // timestamp: string|null from the header
  function buildVariants(body, opts, timestamp) {
    opts = opts || {};
    var variants = [];
    var seen = {};

    function add(name, str) {
      if (seen[str]) return;
      seen[str] = true;
      variants.push({ name: name, text: str });
    }

    var base = String(body == null ? "" : body);
    add("raw body", base);

    if (opts.stripTrailingNewline) {
      var stripped = base.replace(/\r?\n$/, "");
      if (stripped !== base) add("body without trailing newline", stripped);
    }

    if (opts.trailingNewline) {
      add("body + trailing newline", base + "\n");
    }

    var parsed = tryParseJson(base);
    if (parsed.ok) {
      if (opts.reserialize) {
        add("JSON re-serialized (compact)", JSON.stringify(parsed.value));
      }
      if (opts.reserializeSorted) {
        add("JSON re-serialized (sorted keys)", stableStringify(parsed.value));
      }
    }

    if (timestamp != null && timestamp !== "") {
      if (opts.timestampPrefix) {
        add("timestamp + '.' + body", timestamp + "." + base);
      }
      if (opts.timestampDot) {
        add("timestamp + body", timestamp + base);
      }
    }

    return variants;
  }

  // ---- Comparison ------------------------------------------------------

  // Given a computed digest (bytes) and a candidate signature string,
  // decide whether they match, trying hex and base64 decoding.
  function signatureMatches(computedBytes, candidate) {
    var asHex = hexToBytes(candidate);
    if (asHex && bytesEqual(computedBytes, asHex)) return "hex";
    var asB64 = base64ToBytes(candidate);
    if (asB64 && bytesEqual(computedBytes, asB64)) return "base64";
    return null;
  }

  // Evaluate all variants against all candidate signatures for one algorithm.
  // digests: array of { variantName, text, bytes } produced by the caller.
  // candidates: array of { scheme, value } from parseSignatureHeader.
  function evaluate(digests, candidates) {
    var rows = [];
    for (var i = 0; i < digests.length; i++) {
      var d = digests[i];
      var hex = bytesToHex(d.bytes);
      var b64 = bytesToBase64(d.bytes);
      var matched = null;
      var matchedScheme = null;
      for (var j = 0; j < candidates.length; j++) {
        var enc = signatureMatches(d.bytes, candidates[j].value);
        if (enc) {
          matched = enc;
          matchedScheme = candidates[j].scheme;
          break;
        }
      }
      rows.push({
        variant: d.variantName,
        text: d.text,
        hex: hex,
        base64: b64,
        match: matched,
        scheme: matchedScheme
      });
    }
    return rows;
  }

  var api = {
    bytesToHex: bytesToHex,
    bytesToBase64: bytesToBase64,
    hexToBytes: hexToBytes,
    base64ToBytes: base64ToBytes,
    bytesEqual: bytesEqual,
    parseSignatureHeader: parseSignatureHeader,
    stableStringify: stableStringify,
    buildVariants: buildVariants,
    signatureMatches: signatureMatches,
    evaluate: evaluate
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.WebhookSigLogic = api;
  }
})(typeof window !== "undefined" ? window : null);

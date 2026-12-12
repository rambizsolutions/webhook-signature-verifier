"use strict";

var assert = require("assert");
var crypto = require("crypto");
var L = require("../assets/logic.js");

var checks = 0;
function check(name, fn) {
  try {
    fn();
    checks++;
  } catch (e) {
    console.error("not ok - " + name);
    console.error(e && e.stack ? e.stack : e);
    process.exit(1);
  }
}

function hmacBytes(algo, secret, text) {
  return new Uint8Array(crypto.createHmac(algo, secret).update(text, "utf8").digest());
}

// ---- Encoding helpers -------------------------------------------------

check("bytesToHex round-trips", function () {
  var bytes = new Uint8Array([0, 15, 16, 255]);
  assert.strictEqual(L.bytesToHex(bytes), "000f10ff");
  var back = L.hexToBytes("000f10ff");
  assert.deepStrictEqual(Array.from(back), [0, 15, 16, 255]);
});

check("hexToBytes rejects odd/invalid", function () {
  assert.strictEqual(L.hexToBytes("abc"), null);
  assert.strictEqual(L.hexToBytes("zz"), null);
});

check("base64 round-trips", function () {
  var bytes = new Uint8Array([1, 2, 3, 250, 251]);
  var b64 = L.bytesToBase64(bytes);
  var back = L.base64ToBytes(b64);
  assert.deepStrictEqual(Array.from(back), Array.from(bytes));
});

check("bytesEqual", function () {
  assert.strictEqual(L.bytesEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2])), true);
  assert.strictEqual(L.bytesEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3])), false);
  assert.strictEqual(L.bytesEqual(new Uint8Array([1]), new Uint8Array([1, 2])), false);
});

// ---- Header parsing ---------------------------------------------------

check("parse plain hex header", function () {
  var p = L.parseSignatureHeader("deadbeef");
  assert.strictEqual(p.timestamp, null);
  assert.strictEqual(p.candidates.length, 1);
  assert.strictEqual(p.candidates[0].value, "deadbeef");
});

check("parse Stripe style header", function () {
  var p = L.parseSignatureHeader("t=1700000000,v1=abc123,v1=def456");
  assert.strictEqual(p.timestamp, "1700000000");
  assert.strictEqual(p.candidates.length, 2);
  assert.strictEqual(p.candidates[0].scheme, "v1");
  assert.strictEqual(p.candidates[1].value, "def456");
});

check("parse GitHub style header", function () {
  var p = L.parseSignatureHeader("sha256=abcdef");
  assert.strictEqual(p.candidates.length, 1);
  assert.strictEqual(p.candidates[0].scheme, "sha256");
  assert.strictEqual(p.candidates[0].value, "abcdef");
});

// ---- Canonical variants ----------------------------------------------

check("buildVariants includes raw body", function () {
  var v = L.buildVariants("hello", {}, null);
  assert.strictEqual(v[0].name, "raw body");
  assert.strictEqual(v[0].text, "hello");
});

check("buildVariants trailing newline", function () {
  var v = L.buildVariants("hello", { trailingNewline: true }, null);
  var names = v.map(function (x) { return x.name; });
  assert.ok(names.indexOf("body + trailing newline") !== -1);
  var hit = v.filter(function (x) { return x.name === "body + trailing newline"; })[0];
  assert.strictEqual(hit.text, "hello\n");
});

check("buildVariants strip trailing newline", function () {
  var v = L.buildVariants("hello\n", { stripTrailingNewline: true }, null);
  var hit = v.filter(function (x) { return x.name === "body without trailing newline"; })[0];
  assert.ok(hit);
  assert.strictEqual(hit.text, "hello");
});

check("buildVariants JSON reserialize", function () {
  var v = L.buildVariants('{ "b": 2, "a": 1 }', { reserialize: true }, null);
  var hit = v.filter(function (x) { return x.name === "JSON re-serialized (compact)"; })[0];
  assert.ok(hit);
  assert.strictEqual(hit.text, '{"b":2,"a":1}');
});

check("buildVariants JSON sorted keys", function () {
  var v = L.buildVariants('{"b":2,"a":1}', { reserializeSorted: true }, null);
  var hit = v.filter(function (x) { return x.name === "JSON re-serialized (sorted keys)"; })[0];
  assert.ok(hit);
  assert.strictEqual(hit.text, '{"a":1,"b":2}');
});

check("buildVariants timestamp prefix", function () {
  var v = L.buildVariants("body", { timestampPrefix: true }, "123");
  var hit = v.filter(function (x) { return x.name === "timestamp + '.' + body"; })[0];
  assert.ok(hit);
  assert.strictEqual(hit.text, "123.body");
});

check("buildVariants timestamp dot", function () {
  var v = L.buildVariants("body", { timestampDot: true }, "123");
  var hit = v.filter(function (x) { return x.name === "timestamp + body"; })[0];
  assert.ok(hit);
  assert.strictEqual(hit.text, "123body");
});

check("buildVariants dedupes identical strings", function () {
  var v = L.buildVariants("x", { trailingNewline: false, stripTrailingNewline: false }, null);
  assert.strictEqual(v.length, 1);
});

// ---- Signature matching ----------------------------------------------

check("signatureMatches hex", function () {
  var bytes = hmacBytes("sha256", "secret", "hello");
  var hex = L.bytesToHex(bytes);
  assert.strictEqual(L.signatureMatches(bytes, hex), "hex");
});

check("signatureMatches base64", function () {
  var bytes = hmacBytes("sha256", "secret", "hello");
  var b64 = L.bytesToBase64(bytes);
  assert.strictEqual(L.signatureMatches(bytes, b64), "base64");
});

check("signatureMatches rejects wrong", function () {
  var bytes = hmacBytes("sha256", "secret", "hello");
  assert.strictEqual(L.signatureMatches(bytes, "deadbeef"), null);
});

// ---- End-to-end evaluate ---------------------------------------------

check("evaluate finds the matching variant", function () {
  var secret = "whsec_test";
  var body = '{"id":"evt_1","amount":100}';
  var canonical = body + "\n";
  var sig = L.bytesToHex(hmacBytes("sha256", secret, canonical));

  var variants = L.buildVariants(body, { trailingNewline: true }, null);
  var digests = variants.map(function (v) {
    return { variantName: v.name, text: v.text, bytes: hmacBytes("sha256", secret, v.text) };
  });
  var candidates = L.parseSignatureHeader(sig).candidates;
  var rows = L.evaluate(digests, candidates);

  var hits = rows.filter(function (r) { return r.match; });
  assert.strictEqual(hits.length, 1);
  assert.strictEqual(hits[0].variant, "body + trailing newline");
  assert.strictEqual(hits[0].match, "hex");
});

check("evaluate with Stripe timestamp prefix", function () {
  var secret = "whsec_test";
  var body = '{"a":1}';
  var ts = "1700000000";
  var canonical = ts + "." + body;
  var sig = L.bytesToBase64(hmacBytes("sha256", secret, canonical));

  var variants = L.buildVariants(body, { timestampPrefix: true }, ts);
  var digests = variants.map(function (v) {
    return { variantName: v.name, text: v.text, bytes: hmacBytes("sha256", secret, v.text) };
  });
  var candidates = L.parseSignatureHeader("t=" + ts + ",v1=" + sig).candidates;
  var rows = L.evaluate(digests, candidates);

  var hits = rows.filter(function (r) { return r.match; });
  assert.strictEqual(hits.length, 1);
  assert.strictEqual(hits[0].variant, "timestamp + '.' + body");
  assert.strictEqual(hits[0].match, "base64");
});

check("evaluate SHA1", function () {
  var secret = "s";
  var body = "payload";
  var sig = L.bytesToHex(hmacBytes("sha1", secret, body));
  var variants = L.buildVariants(body, {}, null);
  var digests = variants.map(function (v) {
    return { variantName: v.name, text: v.text, bytes: hmacBytes("sha1", secret, v.text) };
  });
  var rows = L.evaluate(digests, L.parseSignatureHeader(sig).candidates);
  assert.strictEqual(rows.filter(function (r) { return r.match; }).length, 1);
});

check("evaluate no match returns zero hits", function () {
  var variants = L.buildVariants("body", {}, null);
  var digests = variants.map(function (v) {
    return { variantName: v.name, text: v.text, bytes: hmacBytes("sha256", "s", v.text) };
  });
  var rows = L.evaluate(digests, L.parseSignatureHeader("deadbeef").candidates);
  assert.strictEqual(rows.filter(function (r) { return r.match; }).length, 0);
});

console.log("ok - " + checks + " checks passed");

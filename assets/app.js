/* UI wiring. All arithmetic/canonicalization lives in logic.js. */
(function () {
  "use strict";

  var L = window.WebhookSigLogic;

  var el = {
    body: document.getElementById("body"),
    secret: document.getElementById("secret"),
    signature: document.getElementById("signature"),
    algSha256: document.getElementById("algSha256"),
    algSha1: document.getElementById("algSha1"),
    optTrailingNewline: document.getElementById("optTrailingNewline"),
    optStripTrailingNewline: document.getElementById("optStripTrailingNewline"),
    optReserialize: document.getElementById("optReserialize"),
    optReserializeSorted: document.getElementById("optReserializeSorted"),
    optTimestampPrefix: document.getElementById("optTimestampPrefix"),
    optTimestampDot: document.getElementById("optTimestampDot"),
    run: document.getElementById("run"),
    status: document.getElementById("status"),
    resultsCard: document.getElementById("resultsCard"),
    verdict: document.getElementById("verdict"),
    matches: document.getElementById("matches"),
    variantsBody: document.querySelector("#variants tbody")
  };

  function setStatus(msg, isError) {
    el.status.textContent = msg || "";
    el.status.className = "status" + (isError ? " error" : "");
  }

  function readOpts() {
    return {
      trailingNewline: el.optTrailingNewline.checked,
      stripTrailingNewline: el.optStripTrailingNewline.checked,
      reserialize: el.optReserialize.checked,
      reserializeSorted: el.optReserializeSorted.checked,
      timestampPrefix: el.optTimestampPrefix.checked,
      timestampDot: el.optTimestampDot.checked
    };
  }

  function toBytes(str) {
    return new TextEncoder().encode(str);
  }

  async function hmac(algo, secret, text) {
    var key = await crypto.subtle.importKey(
      "raw",
      toBytes(secret),
      { name: "HMAC", hash: algo },
      false,
      ["sign"]
    );
    var sig = await crypto.subtle.sign("HMAC", key, toBytes(text));
    return new Uint8Array(sig);
  }

  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  async function run() {
    el.resultsCard.hidden = true;
    el.matches.innerHTML = "";
    el.variantsBody.innerHTML = "";

    var body = el.body.value;
    var secret = el.secret.value;
    var header = el.signature.value;

    if (!secret) {
      setStatus("Enter the shared secret.", true);
      return;
    }
    if (!header.trim()) {
      setStatus("Enter the signature header value.", true);
      return;
    }

    var parsed = L.parseSignatureHeader(header);
    if (parsed.candidates.length === 0) {
      setStatus("Could not find a signature value in the header.", true);
      return;
    }

    var opts = readOpts();
    var variants = L.buildVariants(body, opts, parsed.timestamp);

    var algos = [];
    if (el.algSha256.checked) algos.push({ name: "SHA-256", hash: "SHA-256" });
    if (el.algSha1.checked) algos.push({ name: "SHA-1", hash: "SHA-1" });
    if (algos.length === 0) {
      setStatus("Select at least one algorithm.", true);
      return;
    }

    el.run.disabled = true;
    setStatus("Computing…");

    try {
      var allRows = [];
      for (var a = 0; a < algos.length; a++) {
        var digests = [];
        for (var v = 0; v < variants.length; v++) {
          var bytes = await hmac(algos[a].hash, secret, variants[v].text);
          digests.push({ variantName: variants[v].name, text: variants[v].text, bytes: bytes });
        }
        var rows = L.evaluate(digests, parsed.candidates);
        for (var r = 0; r < rows.length; r++) {
          rows[r].alg = algos[a].name;
          allRows.push(rows[r]);
        }
      }

      render(allRows, parsed);
    } catch (e) {
      setStatus("Error: " + (e && e.message ? e.message : String(e)), true);
    } finally {
      el.run.disabled = false;
    }
  }

  function render(rows, parsed) {
    var hits = rows.filter(function (r) { return r.match; });

    el.resultsCard.hidden = false;

    if (hits.length === 0) {
      el.verdict.textContent = "No match. None of the tried variants produced the provided signature.";
      el.verdict.className = "verdict bad";
      setStatus("Checked " + rows.length + " variant(s).");
    } else {
      el.verdict.textContent = "Match found — " + hits.length + " variant(s) reproduce the signature.";
      el.verdict.className = "verdict ok";
      setStatus("Checked " + rows.length + " variant(s).");

      var html = "";
      for (var i = 0; i < hits.length; i++) {
        var h = hits[i];
        html += '<div class="match-item">' +
          '<div><span class="tag">MATCH</span> — ' + escapeHtml(h.alg) + ' / ' + escapeHtml(h.variant) +
          (h.scheme ? ' (header scheme: ' + escapeHtml(h.scheme) + ')' : '') + '</div>' +
          '<div>Canonical string hashed:</div>' +
          '<code>' + escapeHtml(h.text) + '</code>' +
          '<div>Encoding matched: ' + escapeHtml(h.match) + '</div>' +
          '</div>';
      }
      el.matches.innerHTML = html;
    }

    var tbody = "";
    for (var j = 0; j < rows.length; j++) {
      var row = rows[j];
      tbody += '<tr' + (row.match ? ' class="hit"' : '') + '>' +
        '<td>' + escapeHtml(row.alg) + '</td>' +
        '<td>' + escapeHtml(row.variant) + '</td>' +
        '<td><code>' + escapeHtml(row.text) + '</code></td>' +
        '<td><code>' + escapeHtml(row.hex) + '</code></td>' +
        '<td><code>' + escapeHtml(row.base64) + '</code></td>' +
        '<td>' + (row.match ? '✓ ' + escapeHtml(row.match) : '—') + '</td>' +
        '</tr>';
    }
    el.variantsBody.innerHTML = tbody;
  }

  el.run.addEventListener("click", run);
})();

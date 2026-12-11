/*! DagSeal Cloud SDK for JavaScript — v1.0.0 — https://dagseal.com/sdk
 * Works in browsers and in Node.js 18+ (uses fetch and Web Crypto). No dependencies, no crypto wallet needed.
 *
 *   const ds = DagSealCloud.create({ apiKey: "dsk_..." });            // keep the key on your SERVER, never in a public page
 *   const r  = await ds.registerResult({ game: "Race X", player: "account-8841", score: { time: 61.204 }, replay: fileOrBytes });
 *   r.code  // "DS-B385-1BB0-DB8A-A2FF"   r.link  // page anyone can open to check it
 *   const v = await DagSealCloud.verify("DS-B385-1BB0-DB8A-A2FF");    // free, no key: v.verdict === "authentic"
 *
 * Node:   const DagSealCloud = require("./dagseal-cloud.js");
 * Browser: <script src="https://dagseal.com/sdk/dagseal-cloud.js"></script>  → window.DagSealCloud
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.DagSealCloud = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  var DEFAULT_URL = "https://cloud.dagseal.com";
  var VERSION = "1.0.0";

  function cryptoSubtle() {
    if (typeof globalThis !== "undefined" && globalThis.crypto && globalThis.crypto.subtle) return globalThis.crypto.subtle;
    try { return require("crypto").webcrypto.subtle; } catch (_) { throw new Error("DagSeal: Web Crypto is not available"); }
  }

  /** SHA-256 of a string, ArrayBuffer, typed array, Node Buffer, Blob or File → 64 hex characters. */
  async function sha256(data) {
    var bytes;
    if (typeof data === "string") bytes = new TextEncoder().encode(data);
    else if (typeof Blob !== "undefined" && data instanceof Blob) bytes = new Uint8Array(await data.arrayBuffer());
    else if (data instanceof ArrayBuffer) bytes = new Uint8Array(data);
    else if (ArrayBuffer.isView(data)) bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    else throw new Error("DagSeal: sha256() needs a string, bytes, a Blob or a File");
    var h = await cryptoSubtle().digest("SHA-256", bytes);
    return Array.from(new Uint8Array(h)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
  }

  function isHex64(s) { return typeof s === "string" && /^[0-9a-fA-F]{64}$/.test(s); }

  /** "ds-b3851bb0db8aa2ff" / "B3851BB0DB8AA2FF" → "DS-B385-1BB0-DB8A-A2FF" (null if not a code). */
  function formatCode(code) {
    var c = String(code || "").replace(/^DS-?/i, "").replace(/[^0-9a-fA-F]/g, "").toUpperCase();
    return c.length === 16 ? "DS-" + c.match(/.{4}/g).join("-") : null;
  }

  async function call(url, path, opts) {
    var r = await fetch(url.replace(/\/$/, "") + path, opts);
    var j = null; try { j = await r.json(); } catch (_) {}
    if (!r.ok && r.status !== 202) {
      var e = new Error("DagSeal: " + ((j && (j.message || j.error)) || ("HTTP " + r.status)));
      e.status = r.status; e.body = j; throw e;
    }
    return j;
  }

  /** Free check of a code (or of a file hash + issuer). No API key. Returns {verdict, record, link, txHash, txUrl, ...}. */
  async function verify(codeOrHash, options) {
    options = options || {};
    var url = options.url || DEFAULT_URL, q;
    var code = formatCode(codeOrHash);
    if (code) q = "code=" + encodeURIComponent(code);
    else if (isHex64(codeOrHash) && options.issuer) q = "hash=" + codeOrHash.toLowerCase() + "&issuer=" + encodeURIComponent(options.issuer);
    else throw new Error("DagSeal: verify() needs a DS-… code, or a SHA-256 hash with {issuer}");
    return call(url, "/v1/verify?" + q, { method: "GET" });
  }

  /**
   * A client for your DagSeal Cloud account (studio, tournament, school, company).
   * @param {{apiKey: string, url?: string}} options
   */
  function create(options) {
    options = options || {};
    if (!/^dsk_/.test(options.apiKey || "")) throw new Error("DagSeal: create() needs your API key (dsk_…)");
    var url = options.url || DEFAULT_URL, key = options.apiKey;
    var post = function (path, body) {
      return call(url, path, { method: "POST", headers: { "content-type": "application/json", "x-api-key": key }, body: JSON.stringify(body) });
    };
    return {
      /**
       * Register a game result (score, time, tournament placing). The record is tied to the player's account.
       * @param {{game: string, player: string, score?: any, replay?: any, replaySha256?: string, mode?: string, maxPrice?: number}} r
       *   replay: the replay/screenshot/video file (its SHA-256 is computed here; the file is never sent)
       * @returns {Promise<{code: string, link: string, manifest: string, hash: string, txHash: string, txUrl: string}>}
       *   Keep `manifest` with the player's profile: it is what was registered.
       */
      registerResult: async function (r) {
        if (!r || !r.game || !r.player) throw new Error("DagSeal: registerResult() needs game and player");
        var body = { game: String(r.game), player: String(r.player) };
        if (r.score !== undefined) body.score = r.score;
        if (r.mode) body.mode = String(r.mode);
        if (r.replaySha256) body.replaySha256 = r.replaySha256;
        else if (r.replay != null) body.replaySha256 = await sha256(r.replay);
        if (r.maxPrice != null) body.maxPrice = r.maxPrice;
        return post("/v1/results", body);
      },
      /** Seal any file (map, mod, artwork, certificate): only its SHA-256 is registered. */
      seal: async function (fileOrHash, extra) {
        var h = isHex64(fileOrHash) ? fileOrHash.toLowerCase() : await sha256(fileOrHash);
        var body = { sha256: h }; if (extra && extra.docType != null) body.docType = extra.docType;
        return post("/v1/seal", body);
      },
      /** Current balance of your account. */
      balance: function () { return call(url, "/v1/balance", { method: "GET", headers: { "x-api-key": key } }); },
      verify: function (codeOrHash, o) { return verify(codeOrHash, Object.assign({ url: url }, o || {})); }
    };
  }

  return { create: create, verify: verify, sha256: sha256, formatCode: formatCode, version: VERSION };
});

/*!
 * DagSeal SDK v1.0 — proof of authenticity for games and documents on BlockDAG.
 * Works in the browser and in Node.js 18+. Requires ethers v6.
 *
 * Apache License 2.0 (SDK code only; no rights to the DagSeal name or logo) —
 * see https://dagseal.com/sdk/LICENSE-SDK.txt
 * OFFICIAL.contract is the official DagSeal contract; records made with another
 * contract are not DagSeal records.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(require("ethers"));
  else root.DagSeal = factory(root.ethers);
})(typeof self !== "undefined" ? self : this, function (ethers) {
  "use strict";

  const OFFICIAL = Object.freeze({
    contract: "0x5468D13182e6A5e13A81170989F7C3B82Bd6F837", // official DagSeal contract (deployed 2026-09-29, tx 0x23ae45c9…c16b)
    rpcUrl: "https://rpc.bdagnode.org,https://rpc.escrowhubs.io,https://rpc.bdagexplorer.com", // tried in order; all in sync on 10/12/2026
    chainId: 1404,
    explorer: "https://explorer.bdagexplorer.com",
    verifyUrl: "https://dagseal.com/",              // public verification page
    deployBlock: 22839646                           // block where the contract was deployed (speeds up transaction lookups)
  });

  /** Document types. 0–4 general, 5–7 games. Values up to 15 are accepted by the contract. */
  const DocType = Object.freeze({
    CERTIFICATE: 0, DIPLOMA: 1, RECEIPT: 2, CONTRACT: 3, STATEMENT: 4,
    GAME_RECORD: 5, TOURNAMENT_RESULT: 6, ORIGINAL_WORK: 7
  });

  const REC = "tuple(bool found, bytes32 hash, address issuer, string issuerName, bool issuerVerified, bool issuerBlocked, uint64 registeredAt, uint64 validUntil, uint8 docType, bool revoked, bytes8 shortCode)";
  const ABI = [
    "function verify(bytes32 hash, address issuer) view returns (" + REC + ")",
    "function verifyShortCode(bytes8 code) view returns (" + REC + ")",
    "function claimants(bytes32 hash, uint256 offset, uint256 limit) view returns (" + REC + "[])",
    "function issuerStatus(address who) view returns (tuple(bool exists, string name, bool verified, bool blocked, bool trialActive, uint64 trialEnds, uint32 trialDocsLeft, uint64 planUntil, uint256 feePerDocument, uint256 planPrice, uint64 planDuration, uint32 planDocsLeft, uint32 planQuota))",
    "function registerIssuer(string name)",
    "function register(bytes32 hash, uint8 docType, uint64 validUntil) payable",
    "function registerBatch(bytes32[] hashes, uint8 docType, uint64 validUntil) payable",
    "function buyPlan(uint256 periods, uint64 expectedDuration, uint32 expectedQuota) payable",
    "function revoke(bytes32 hash)",
    "event DocumentRegistered(bytes32 indexed hash, address indexed issuer, bytes8 shortCode, uint8 docType, uint64 validUntil, bool paid)",
    "event DocumentRevoked(bytes32 indexed hash, address indexed issuer)",
    "error WrongPayment(uint256 expected, uint256 sent)", "error NotAnIssuer()", "error IssuerIsBlocked()",
    "error AlreadyRegistered()", "error ContractPaused()", "error InvalidValidity()", "error PlanTermsChanged(uint64 currentDuration)",
    "error ShortCodeTaken()", "error BatchTooLarge()", "error InvalidName()", "error NotFound()", "error AlreadyRevoked()"
  ];

  // ---------- hashing (identical to the DagSeal web app) ----------
  const subtle = (globalThis.crypto && globalThis.crypto.subtle) || null;
  function toHex(buf) { return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, "0")).join(""); }
  async function toBytes(input) {
    if (typeof input === "string") return new TextEncoder().encode(input);
    if (typeof Blob !== "undefined" && input instanceof Blob) return new Uint8Array(await input.arrayBuffer());
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    throw new TypeError("hash() accepts a string, Blob/File, ArrayBuffer, Uint8Array or Buffer");
  }
  /** SHA-256 of a file or data, as 64 lowercase hex chars (no 0x). */
  async function hash(input) {
    const bytes = await toBytes(input);
    if (subtle) return toHex(await subtle.digest("SHA-256", bytes));
    return require("crypto").createHash("sha256").update(bytes).digest("hex"); // older Node
  }

  // ---------- codes and links ----------
  const clean = h => String(h).toLowerCase().replace(/^0x/, "");
  function formatCode(shortCode) { const h = clean(shortCode); return "DS-" + h.toUpperCase().match(/.{4}/g).join("-"); }
  function parseCode(code) { const h = String(code || "").trim().replace(/^DS-?/i, "").replace(/[^0-9a-f]/gi, ""); return h.length === 16 ? h.toLowerCase() : null; }
  /**
   * Fair gas price for BlockDAG. Some RPC nodes suggest a very high price (e.g. 500 gwei) while blocks
   * accept far less (base fee is a few wei; 0.001–0.002 gwei transactions are mined). We pay
   *   max(2 × base fee, min(target, the node's suggestion)),  target = 0.002 gwei by default.
   * If the node rejects that as underpriced, _send retries once with the node's own price (unless noFallback).
   */
  const TARGET_GAS_PRICE = 2000000n;   // 0.002 gwei
  async function fairGasPrice(provider, target = TARGET_GAS_PRICE) {
    const [blk, sugg] = await Promise.all([provider.getBlock("latest").catch(() => null), provider.send("eth_gasPrice", []).then(BigInt).catch(() => null)]);
    const base = blk && blk.baseFeePerGas != null ? BigInt(blk.baseFeePerGas) : 0n;
    let gp = sugg != null && sugg < BigInt(target) ? sugg : BigInt(target);
    if (gp < base * 2n) gp = base * 2n;
    if (gp <= 0n) gp = BigInt(target);
    return gp;
  }
  const isUnderpriced = e => /underpriced|fee too low|gas price too low|max fee per gas less than block base fee/i.test(String(e && (e.shortMessage || e.message || "") + " " + (e && e.info && JSON.stringify(e.info.error || "") || "")));

  function verifyLink(issuer, fileHash, base) { return (base || OFFICIAL.verifyUrl) + "#" + clean(issuer) + clean(fileHash); }

  // ---------- result manifests: link a record to a player's game account ----------
  function canon(v) {
    if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
    if (v && typeof v === "object") return "{" + Object.keys(v).sort().map(k => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
    return JSON.stringify(v);
  }
  /**
   * Build the proof manifest for a game result. The manifest (not the replay) is what gets
   * registered, so the record is tied to the player's account. Keep the manifest with the
   * player's profile; anyone holding it can verify it on the DagSeal page.
   * @param {object} r {game, player (account id or gamertag), score, replayHash?, mode?, extra?}
   */
  function resultManifest(r) {
    if (!r || !r.game || !r.player) throw new Error("resultManifest needs at least game and player");
    const m = { v: 1, kind: "dagseal.game-result", game: String(r.game), player: String(r.player),
      score: r.score ?? null, at: r.at || new Date().toISOString() };
    if (r.replayHash) m.replayHash = clean(r.replayHash);
    if (r.mode) m.mode = String(r.mode);
    if (r.extra) m.extra = r.extra;
    return canon(m);
  }

  function norm(r) {
    return {
      found: r.found, hash: clean(r.hash), issuer: r.issuer, issuerName: r.issuerName,
      issuerVerified: r.issuerVerified, issuerBlocked: r.issuerBlocked,
      registeredAt: Number(r.registeredAt), validUntil: Number(r.validUntil), docType: Number(r.docType),
      revoked: r.revoked, shortCode: clean(r.shortCode), code: r.found ? formatCode(r.shortCode) : null
    };
  }
  /** One-word verdict for a record: "authentic" (original, unchanged) | "expired" | "revoked" | "blocked" | "mismatch" | "not_found". */
  function verdict(rec, fileHash) {
    if (!rec || !rec.found) return "not_found";
    if (rec.issuerBlocked) return "blocked";
    if (rec.revoked) return "revoked";
    if (fileHash && clean(fileHash) !== rec.hash) return "mismatch";
    if (rec.validUntil && rec.validUntil < Date.now() / 1000) return "expired";
    // DagSeal proves the file is original; it does not confirm issuer identities.
    return "authentic";
  }

  /**
   * Provider over one or more RPC URLs ("a,b,c"). With several, each request goes to the last server that worked;
   * if that server fails (timeout, HTTP error such as a Cloudflare 403, "unavailable"), the same request is tried
   * on the next one. Contract reverts are real answers and are never retried elsewhere.
   */
  const RETRY_ON = /unavailable|timed? ?out|too many|rate limit|head unavailable|not available|not allowed|does not exist|method not found|-32601|bad gateway|service unavailable/i;
  function makeProvider(urls, chainId) {
    const list = (Array.isArray(urls) ? urls : String(urls || "").split(",")).map(u => String(u).trim()).filter(Boolean);
    if (list.length <= 1) return new ethers.JsonRpcProvider(list[0], chainId, { staticNetwork: true, cacheTimeout: -1 });
    class MultiRpcProvider extends ethers.JsonRpcProvider {
      constructor() { super(list[0], chainId, { staticNetwork: true, cacheTimeout: -1 }); this._urls = list; this._at = 0; }
      async _send(payload) {
        let err; const n = this._urls.length;
        for (let k = 0; k < 2 * n; k++) {                // two rounds: a busy server often answers on the second try
          const i = (this._at + k) % n, last = k === 2 * n - 1;
          const req = new ethers.FetchRequest(this._urls[i]); req.body = JSON.stringify(payload); req.setHeader("content-type", "application/json"); req.timeout = k < n ? 10000 : 20000;
          try {
            const res = await req.send(); res.assertOk();
            let out = res.bodyJson; if (!Array.isArray(out)) out = [out];
            const bad = out.find(x => x && x.error && RETRY_ON.test(String(x.error.message) + " " + x.error.code));
            if (bad && !last) { err = new Error(String(bad.error.message)); continue; }
            this._at = i; return out;
          } catch (e) { err = e; }
        }
        throw err;
      }
    }
    return new MultiRpcProvider();
  }

  class Client {
    /**
     * @param {object} [opts]
     * @param {ethers.Signer} [opts.signer]  a wallet, needed only to register (server side)
     * @param {string} [opts.rpcUrl]
     * @param {string} [opts.verifyUrl]      your own verify page, if you host one
     */
    constructor(opts = {}) {
      if (!ethers) throw new Error("DagSeal SDK needs ethers v6");
      // opts.testNetwork = {contract, rpcUrl, chainId}: only for local/test chains, never for BlockDAG mainnet.
      const net = opts.testNetwork;
      if (net && Number(net.chainId) === OFFICIAL.chainId) throw new Error("DagSeal: testNetwork cannot point at the official chain");
      const contract = net ? net.contract : OFFICIAL.contract;
      const chainId = net ? Number(net.chainId) : OFFICIAL.chainId;
      if (!/^0x[0-9a-fA-F]{40}$/.test(contract || "")) throw new Error("DagSeal: official contract address not set in this SDK build");
      this.opts = opts;
      this.provider = opts.signer?.provider || makeProvider(net ? net.rpcUrl : (opts.rpcUrl || OFFICIAL.rpcUrl), chainId);
      this.read = new ethers.Contract(contract, ABI, this.provider);
      this.write = opts.signer ? this.read.connect(opts.signer) : null;
    }

    // ----- reading: free, no wallet needed -----
    async verify(fileHash, issuer) { return norm(await this.read.verify("0x" + clean(fileHash), issuer)); }
    async verifyCode(code) { const c = parseCode(code); if (!c) throw new Error("Invalid DagSeal code"); return norm(await this.read.verifyShortCode("0x" + c)); }
    /**
     * Transaction hashes of a record, read from the contract's events:
     * {registeredTx, revokedTx, registeredUrl, revokedUrl}. Null when the node cannot search that far back.
     */
    async txOf(fileHash, issuer, fromBlock) {
      const h = "0x" + clean(fileHash), from = fromBlock ?? this.opts.fromBlock ?? (this.opts.testNetwork ? 0 : OFFICIAL.deployBlock);
      const ex = (this.opts.explorer || (this.opts.testNetwork ? "" : OFFICIAL.explorer)).replace(/\/$/, "");
      const url = tx => (tx && ex ? ex + "/tx/" + tx : null);
      try {
        const [reg, rev] = await Promise.all([
          this.read.queryFilter(this.read.filters.DocumentRegistered(h, issuer), from),
          this.read.queryFilter(this.read.filters.DocumentRevoked(h, issuer), from)
        ]);
        const registeredTx = reg.length ? reg[reg.length - 1].transactionHash : null;
        const revokedTx = rev.length ? rev[rev.length - 1].transactionHash : null;
        return { registeredTx, revokedTx, registeredUrl: url(registeredTx), revokedUrl: url(revokedTx) };
      } catch (_) { return null; }
    }
    async findByFile(fileHash, limit = 50) { return (await this.read.claimants("0x" + clean(fileHash), 0, limit)).map(norm); }
    async status(address) {
      const s = await this.read.issuerStatus(address || await this._me());
      return { exists: s.exists, name: s.name, verified: s.verified, blocked: s.blocked, trialActive: s.trialActive,
        trialEnds: Number(s.trialEnds), trialDocsLeft: Number(s.trialDocsLeft), planUntil: Number(s.planUntil),
        planDocsLeft: Number(s.planDocsLeft), planQuota: Number(s.planQuota), fee: s.feePerDocument,
        planPrice: s.planPrice, planDuration: Number(s.planDuration) };
    }
    /** Price the next `count` registrations will cost this issuer, in wei. */
    async quote(count = 1) {
      const s = await this.status();
      const free = Math.min(count, s.planUntil > Date.now() / 1000 ? s.planDocsLeft : 0) ;
      const trial = s.trialActive ? Math.min(count - free, s.trialDocsLeft) : 0;
      return BigInt(count - free - trial) * s.fee;
    }

    // ----- writing: needs the studio's wallet -----
    async setupIssuer(name) { return this._send(ov => this.write.registerIssuer(name, ov)); }

    /**
     * Register one file. Returns {txHash, code, link, hash}.
     * @param {string|Blob|Uint8Array|ArrayBuffer} fileOrHash  data, or a 64-hex SHA-256
     * @param {object} [o] {docType, validUntil (unix seconds, 0 = no expiry)}
     */
    async register(fileOrHash, o = {}) {
      const h = (typeof fileOrHash === "string" && /^(0x)?[0-9a-fA-F]{64}$/.test(fileOrHash)) ? clean(fileOrHash) : await hash(fileOrHash);
      const value = await this.quote(1);
      const txHash = await this._send(ov => this.write.register("0x" + h, o.docType ?? DocType.GAME_RECORD, o.validUntil || 0, { value, ...ov }));
      try {
        const me = await this._me(); const rec = await this.verify(h, me);
        return { txHash, hash: h, code: rec.code, link: verifyLink(me, h, this.opts.verifyUrl) };
      } catch (e) { e.txHash = txHash; e.mined = true; throw e; }   // the record IS on-chain; only the read-back failed
    }

    /**
     * Register a game result tied to a player's account.
     * Returns {manifest, txHash, hash, code, link}. Store `manifest` with the player's profile.
     */
    async registerResult(r) {
      const manifest = resultManifest(r);
      const out = await this.register(manifest, { docType: r.docType ?? DocType.GAME_RECORD });
      return { manifest, ...out };
    }

    /** Register up to 100 hashes in one transaction. */
    async registerBatch(hashes, o = {}) {
      const hs = hashes.map(clean);
      const value = await this.quote(hs.length);
      const txHash = await this._send(ov => this.write.registerBatch(hs.map(h => "0x" + h), o.docType ?? DocType.GAME_RECORD, o.validUntil || 0, { value, ...ov }));
      const me = await this._me();
      return { txHash, items: hs.map(h => ({ hash: h, link: verifyLink(me, h, this.opts.verifyUrl) })) };
    }

    async buyPlan(periods = 1) {
      const s = await this.status();
      return this._send(ov => this.write.buyPlan(periods, s.planDuration, s.planQuota, { value: s.planPrice * BigInt(periods), ...ov }));
    }
    async revoke(fileHash) { return this._send(ov => this.write.revoke("0x" + clean(fileHash), ov)); }

    /** Gas price this client pays (see fairGasPrice). opts.gasPrice: a fixed price in wei, or "node" for the node's own suggestion. */
    async gasPrice() {
      if (this.opts.gasPrice === "node") return BigInt(await this.provider.send("eth_gasPrice", []));
      if (this.opts.gasPrice != null) return BigInt(this.opts.gasPrice);
      return fairGasPrice(this.provider, this.opts.targetGasPrice ?? TARGET_GAS_PRICE);
    }
    async txOverrides() { return this.opts.gasPrice === "node" ? {} : { gasPrice: await this.gasPrice() }; }
    async _me() { if (!this.opts.signer) throw new Error("A signer (wallet) is required for this call"); return this.opts.signer.getAddress(); }
    async _send(fn) {
      if (!this.write) throw new Error("A signer (wallet) is required to write");
      let tx = null;
      try {
        const ov = await this.txOverrides();
        try { tx = await fn(ov); }
        catch (e0) { if (!ov.gasPrice || this.opts.noFallback || !isUnderpriced(e0)) throw e0; tx = await fn({}); }   // node wants more: use its own price
        const rc = await tx.wait(); if (rc && rc.status === 0) { const e = new Error("reverted"); e.reverted = true; throw e; } return tx.hash; }
      catch (e) {
        if (tx && !e.reverted) {                     // sent, but we could not confirm the result: keep the hash
          const err = new Error("DagSeal: transaction sent, confirmation unknown (" + (e.shortMessage || e.message) + ")");
          err.code = "TX_UNCONFIRMED"; err.txHash = tx.hash; err.cause = e; throw err;
        }
        const data = e?.data || e?.info?.error?.data || e?.error?.data;
        let name = null; try { name = data && this.read.interface.parseError(data)?.name; } catch (_) {}
        const err = new Error("DagSeal: " + (name || e.shortMessage || e.message)); err.code = name || "TX_FAILED"; err.cause = e;
        if (tx) { err.txHash = tx.hash; err.reverted = true; }
        throw err;
      }
    }
  }

  return { Client, DocType, OFFICIAL, fairGasPrice, makeProvider, hash, verdict, formatCode, parseCode, verifyLink, resultManifest, version: "1.0.0" };
});

import { webcrypto } from "node:crypto";
if (!globalThis.crypto) globalThis.crypto = webcrypto;
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import worker from "../worker/index.js";

function uiTimeout(callback, delay, ...args) {
  const timer = setTimeout(callback, delay, ...args);
  return delay > 10_000 ? timer.unref() : timer;
}

// Lightweight transactional in-memory D1 mock supporting ProofPass SQL queries & UNIQUE constraints
function createMockD1() {
  const state = {
    passports: new Map(), // key: lower(username)
    credentials: [],      // array of rows
    settlements: new Map(), // key: payment_id
    settlementTxids: new Set(),
    audits: new Map(),
    pendingPayments: new Map(),
    connectedApps: new Map(), // key: network|domain
  };

  function countPaidStamps(s, username, uid, network) {
    const isPaid = (row, type) => /^[a-f0-9]{64}$/i.test(row.txid || "") && row.amount_pi > 0
      && ["identity_verify", "credential_stamp"].includes(type);
    const allSettlements = [...s.settlements.values()];
    const settled = allSettlements.filter((row) => row.username === username && row.pi_uid === uid
      && row.payment_network === network && isPaid(row, row.purchase_type));
    const legacy = s.credentials.filter((row) => row.username === username && (!row.payment_network || row.payment_network === network)
      && isPaid(row, row.type) && !allSettlements.some((a) => a.txid === row.txid || a.payment_id === row.payment_id));
    return new Set([...settled, ...legacy].map((row) => row.txid.toLowerCase())).size;
  }

  function execOne(sql, args, s) {
    const q = sql.replace(/\s+/g, " ").trim();

    if (/^CREATE (TABLE|INDEX)|^ALTER TABLE/i.test(q)) return { success: true };

    if (/^SELECT \( SELECT COUNT\(\*\) FROM/i.test(q)) {
      const [username, uid, network] = args;
      const active = [...s.connectedApps.values()].filter((app) => app.owner_pi_uid === uid
        && app.network === network && app.status === "verified" && Number.isFinite(Date.parse(app.expires_at)));
      return { paid_count: countPaidStamps(s, username, uid, network), ownership_expires_at: active.map((a) => a.expires_at).sort().at(-1) || null };
    }

    if (/^SELECT \* FROM passports WHERE username = \?/i.test(q)) {
      const row = s.passports.get(String(args[0] || "").toLowerCase()) || null;
      return row ? { ...row } : null;
    }

    if (/^SELECT \* FROM payment_settlements WHERE payment_id = \? OR txid = \?/i.test(q)) {
      const [pid, txid] = args;
      for (const row of s.settlements.values()) {
        if (row.payment_id === pid || row.txid === txid) return { ...row };
      }
      return null;
    }

    if (/^SELECT .* FROM credentials WHERE payment_id = \? OR txid = \?/i.test(q)) {
      const [pid, txid] = args;
      const found = s.credentials.find(
        (c) => (pid && c.payment_id === pid) || (txid && c.txid === txid)
      );
      return found ? { ...found } : null;
    }

    if (/^SELECT .* FROM credentials WHERE username = \?/i.test(q)) {
      const u = String(args[0] || "").toLowerCase();
      const rows = s.credentials.filter((c) => c.username.toLowerCase() === u).map((c) => ({ ...c }));
      return { results: rows };
    }

    if (/^INSERT INTO passports \(username, pi_uid, passport_id, verified, trust_score, created_at, updated_at\)/i.test(q)) {
      const [username, pi_uid, passport_id, created_at, updated_at] = args;
      s.passports.set(username.toLowerCase(), {
        username, pi_uid, passport_id, verified: 0, trust_score: 35,
        txid: null, ledger_number: null, payment_id: null, amount_pi: 0,
        proof_hash: null, pq_hash_sha512: null, created_at, updated_at,
      });
      return { success: true };
    }

    if (/^UPDATE passports SET pi_uid = \?, updated_at = \? WHERE username = \?/i.test(q)) {
      const [pi_uid, updated_at, username] = args;
      const row = s.passports.get(username.toLowerCase());
      if (row) { row.pi_uid = pi_uid; row.updated_at = updated_at; }
      return { success: true };
    }

    if (/^INSERT INTO payment_settlements/i.test(q)) {
      const [payment_id, txid, username, pi_uid, credential_id, purchase_type, amount_pi, payment_network, settled_at] = args;
      if (s.settlements.has(payment_id) || s.settlementTxids.has(txid)) {
        throw new Error("UNIQUE constraint failed: payment_settlements");
      }
      s.settlements.set(payment_id, { payment_id, txid, username, pi_uid, credential_id, purchase_type, amount_pi, payment_network, settled_at });
      s.settlementTxids.add(txid);
      return { success: true };
    }

    if (/^INSERT INTO credentials/i.test(q)) {
      const [id, username, type, title, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at] = args;
      if (s.credentials.some((c) => c.id === id)) throw new Error("UNIQUE constraint failed: credentials.id");
      s.credentials.unshift({ id, username, type, title, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at });
      return { success: true };
    }

    if (/^INSERT INTO passports \(\s*username, pi_uid, passport_id, verified, trust_score, txid/i.test(q)) {
      const [username, pi_uid, passport_id, trust_score, txid, ledger_number, payment_id, amount_pi, proof_hash, pq_hash_sha512, created_at, updated_at] = args;
      s.passports.set(username.toLowerCase(), {
        username, pi_uid, passport_id, verified: 1, trust_score, txid, ledger_number,
        payment_id, amount_pi, proof_hash, pq_hash_sha512, created_at, updated_at,
      });
      return { success: true };
    }

    if (/^UPDATE passports SET pi_uid = \?, verified = 1/i.test(q)) {
      const [pi_uid, txid, ledger_number, payment_id, amount_pi, proof_hash, pq_hash_sha512, updated_at, username] = args;
      const trust_score = 85;
      const row = s.passports.get(username.toLowerCase());
      if (row) {
        row.pi_uid = pi_uid;
        row.verified = 1;
        row.trust_score = trust_score;
        row.txid = txid;
        row.ledger_number = ledger_number;
        row.payment_id = payment_id;
        row.amount_pi = Number(row.amount_pi || 0) + Number(amount_pi || 0);
        row.proof_hash = proof_hash;
        row.pq_hash_sha512 = pq_hash_sha512;
        row.updated_at = updated_at;
      }
      return { success: true };
    }

    if (/^INSERT INTO pending_payments/i.test(q) && /ON CONFLICT\(payment_id\) DO UPDATE/i.test(q)) {
      const [payment_id, txid, username, pi_uid, purchase_type, amount_pi, payment_network, created_at, updated_at] = args;
      const existing = s.pendingPayments.get(payment_id);
      if (!existing) {
        s.pendingPayments.set(payment_id, {
          payment_id, txid, username, pi_uid, purchase_type, amount_pi, payment_network,
          status: "pending_verification", created_at, updated_at,
        });
      } else if (
        existing.status === "pending_verification" &&
        existing.payment_id === payment_id &&
        existing.txid === txid &&
        existing.pi_uid === pi_uid &&
        existing.payment_network === payment_network
      ) {
        existing.updated_at = updated_at;
      }
      // If existing.status === "settled" (or anything other than pending_verification), do NOT overwrite!
      return { success: true };
    }

    if (/^SELECT .* FROM pending_payments p WHERE p\.pi_uid = \? AND p\.payment_network = \? AND p\.status = 'pending_verification' AND NOT EXISTS/i.test(q)) {
      const [uid, net] = args;
      const rows = [...s.pendingPayments.values()]
        .filter((r) => {
          if (r.pi_uid !== uid || r.payment_network !== net || r.status !== "pending_verification") return false;
          if (s.settlements.has(r.payment_id) || s.settlementTxids.has(r.txid)) return false;
          return true;
        })
        .map((r) => ({ ...r }));
      return { results: rows };
    }

    if (/^UPDATE pending_payments SET status = '([^']+)', updated_at = \? WHERE payment_id = \? OR txid = \?/i.test(q)) {
      const m = q.match(/SET status = '([^']+)'/i);
      const nextStatus = m ? m[1] : "settled";
      const [updated_at, pid, txid] = args;
      for (const row of s.pendingPayments.values()) {
        if (row.payment_id === pid || row.txid === txid) {
          row.status = nextStatus;
          row.updated_at = updated_at;
        }
      }
      return { success: true };
    }

    if (/^SELECT \* FROM connected_apps WHERE pinet_domain = \? AND network = \? AND status = 'verified'/i.test(q)) {
      const [pinetDomain, net] = args;
      const row = [...s.connectedApps.values()].find((r) => r.pinet_domain === pinetDomain && r.network === net && r.status === "verified") || null;
      return row ? { ...row } : null;
    }
    if (/^UPDATE connected_apps SET pinet_domain = \?, updated_at = \? WHERE domain = \? AND network = \? AND owner_pi_uid = \?/i.test(q)) {
      const [pinetDomain, updatedAt, domain, net, ownerUid] = args;
      const key = `${net}|${domain}`;
      const row = s.connectedApps.get(key);
      if (row && row.owner_pi_uid === ownerUid) {
        row.pinet_domain = pinetDomain;
        row.updated_at = updatedAt;
        return { success: true, meta: { changes: 1 } };
      }
      return { success: true, meta: { changes: 0 } };
    }

    if (/^SELECT \* FROM connected_apps WHERE domain = \? AND network = \?/i.test(q)) {
      const [domain, net] = args;
      const row = s.connectedApps.get(`${net}|${domain}`) || null;
      return row ? { ...row } : null;
    }

    if (/^SELECT \* FROM connected_apps WHERE owner_pi_uid = \? AND network = \?/i.test(q)) {
      const [ownerUid, net] = args;
      const rows = [...s.connectedApps.values()]
        .filter((r) => r.owner_pi_uid === ownerUid && r.network === net)
        .map((r) => ({ ...r }));
      return { results: rows };
    }
    if (/^SELECT \* FROM connected_apps WHERE network = \? AND status = 'verified'/i.test(q)) {
      const [net] = args;
      const rows = [...s.connectedApps.values()]
        .filter((r) => r.network === net && r.status === "verified")
        .map((r) => ({ ...r }));
      return { results: rows };
    }

    if (/^INSERT INTO connected_apps/i.test(q)) {
      const [id, domain, network, app_name, app_url, owner_username, owner_pi_uid, verification_token, token_expires_at, https_ok, validation_key_ok, pi_sdk_ok, checks_passed, trust_score, created_at, updated_at] = args;
      const key = `${network}|${domain}`;
      const existing = s.connectedApps.get(key);
      if (existing?.status === "verified" && Date.parse(existing.expires_at) > Date.parse(updated_at)) {
        return { success: true, meta: { changes: 0 } };
      }
      const row = existing || {};
      Object.assign(row, {
        id: existing?.id || id, domain, network, app_name, app_url, owner_username, owner_pi_uid,
        status: "pending_ownership", verification_token, token_expires_at,
        verified_at: null, expires_at: null,
        https_ok, validation_key_ok, pi_sdk_ok, checks_passed, trust_score, created_at, updated_at,
      });
      s.connectedApps.set(key, row);
      return { success: true, meta: { changes: 1 } };
    }

    if (/^UPDATE connected_apps SET status = 'verified'/i.test(q)) {
      const [verified_at, expires_at, updated_at, id, domain, network, app_url, owner_pi_uid, expectedToken, nowIso] = args;
      const row = s.connectedApps.get(`${network}|${domain}`);
      const matches = Boolean(
        row &&
        row.id === id &&
        row.domain === domain &&
        row.network === network &&
        row.app_url === app_url &&
        String(row.owner_pi_uid) === String(owner_pi_uid) &&
        ["verified", "pending_ownership"].includes(row.status) &&
        row.verification_token === expectedToken &&
        row.token_expires_at &&
        row.token_expires_at > nowIso
      );
      if (matches) {
        Object.assign(row, {
          status: "verified", verification_token: null, token_expires_at: null,
          verified_at, expires_at, updated_at,
        });
        return { success: true, meta: { changes: 1 } };
      }
      return { success: true, meta: { changes: 0 } };
    }

    if (/^INSERT OR REPLACE INTO app_audits/i.test(q)) {
      s.audits.set(String(args[0]), args);
      return { success: true };
    }

    if (/^SELECT COUNT\(\*\) AS c FROM/i.test(q)) {
      if (q.includes("passports")) return { c: [...s.passports.values()].filter((p) => p.verified).length };
      if (q.includes("credentials")) return { c: s.credentials.length };
      return { c: s.audits.size };
    }

    return { success: true };
  }

  return {
    _state: state,
    prepare(sql) {
      let bound = [];
      const stmt = {
        _sql: sql,
        _args: () => bound,
        bind(...a) { bound = a; return stmt; },
        async first() { return execOne(sql, bound, state); },
        async all() { return execOne(sql, bound, state); },
        async run() { return execOne(sql, bound, state); },
      };
      return stmt;
    },
    async batch(stmts) {
      // Atomic snapshot rollback on error
      const snap = {
        passports: new Map([...state.passports.entries()].map(([k, v]) => [k, { ...v }])),
        credentials: state.credentials.map((c) => ({ ...c })),
        settlements: new Map([...state.settlements.entries()].map(([k, v]) => [k, { ...v }])),
        settlementTxids: new Set([...state.settlementTxids]),
        audits: new Map(state.audits),
        pendingPayments: new Map([...state.pendingPayments.entries()].map(([k, v]) => [k, { ...v }])),
      };
      try {
        const out = [];
        for (const st of stmts) out.push(execOne(st._sql, st._args(), state));
        return out;
      } catch (err) {
        state.passports = snap.passports;
        state.credentials = snap.credentials;
        state.settlements = snap.settlements;
        state.settlementTxids = snap.settlementTxids;
        state.audits = snap.audits;
        state.pendingPayments = snap.pendingPayments;
        throw err;
      }
    },
  };
}

// Mock Pi Platform API + Horizon + App Audit fetches
const MOCK_TXID = "a".repeat(64);
const MOCK_TXID_UNCONFIRMED = "d".repeat(64);
const MOCK_TXID_HORIZON_FAIL = "e".repeat(64);
const MOCK_TXID_RACE = "1".repeat(64);
const LEGACY_TXID = "b".repeat(64);
const mockPayments = new Map();
let piApproveCalls = 0;
let piCompleteCalls = 0;

globalThis.fetch = async (url, opts = {}) => {
  const u = String(url);
  const auth = (opts.headers && (opts.headers.Authorization || opts.headers.authorization)) || "";

  if (u.endsWith("/v2/me")) {
    if (auth === "Bearer valid_token_alice") {
      return new Response(JSON.stringify({ uid: "uid-alice-123", username: "AlicePi" }), { status: 200 });
    }
    if (auth === "Bearer valid_token_legacy") {
      return new Response(JSON.stringify({ uid: "uid-legacy", username: "LegacyUser" }), { status: 200 });
    }
    if (auth === "Bearer valid_token_racer") {
      return new Response(JSON.stringify({ uid: "uid-racer-999", username: "RacerPi" }), { status: 200 });
    }
    if (auth === "Bearer valid_token_resume") {
      return new Response(JSON.stringify({ uid: "uid-resume-777", username: "ResumePi" }), { status: 200 });
    }
    if (auth === "Bearer valid_token_offline") {
      return new Response(JSON.stringify({ uid: "uid-offline-888", username: "OfflinePi" }), { status: 200 });
    }
    if (auth === "Bearer valid_token_delayed") {
      return new Response(JSON.stringify({ uid: "uid-delayed-555", username: "DelayedPi" }), { status: 200 });
    }
    if (auth === "Bearer valid_token_acct1") {
      return new Response(JSON.stringify({ uid: "uid-acct-1", username: "AccountOne" }), { status: 200 });
    }
    if (auth === "Bearer valid_token_acct2") {
      return new Response(JSON.stringify({ uid: "uid-acct-2", username: "AccountTwo" }), { status: 200 });
    }
    return new Response(JSON.stringify({ message: "Unauthorized" }), { status: 401 });
  }

  const payGet = u.match(/\/v2\/payments\/([^/]+)$/);
  if (payGet && (!opts.method || opts.method === "GET")) {
    const p = mockPayments.get(payGet[1]);
    if (p && typeof p._onFetchGate === "function") {
      await p._onFetchGate();
    }
    if (!p) return new Response(JSON.stringify({ message: "Not found" }), { status: 404 });
    return new Response(JSON.stringify(p), { status: 200 });
  }

  const payApprove = u.match(/\/v2\/payments\/([^/]+)\/approve$/);
  if (payApprove && opts.method === "POST") {
    piApproveCalls += 1;
    const p = mockPayments.get(payApprove[1]);
    return new Response(JSON.stringify({ ...p, status: { ...p.status, developer_approved: true } }), { status: 200 });
  }

  const payComplete = u.match(/\/v2\/payments\/([^/]+)\/complete$/);
  if (payComplete && opts.method === "POST") {
    piCompleteCalls += 1;
    const p = mockPayments.get(payComplete[1]);
    // Simulate slight async delay for concurrency test
    if (payComplete[1] === "pay-race-1") {
      await new Promise((r) => setTimeout(r, 15));
    }
    const verifiedFlag = p._unverifiedTx ? false : true;
    p.status = { ...p.status, developer_completed: true, transaction_verified: verifiedFlag };
    return new Response(JSON.stringify(p), { status: 200 });
  }

  if (u.includes("/transactions/")) {
    if (u.includes(MOCK_TXID_HORIZON_FAIL)) {
      return new Response(JSON.stringify({ hash: MOCK_TXID_HORIZON_FAIL, ledger: 28199998, successful: false }), { status: 200 });
    }
    return new Response(JSON.stringify({ hash: MOCK_TXID, ledger: 28199999, successful: true }), { status: 200 });
  }

  if (u.startsWith("https://live-now.hriguisofiane.workers.dev")) {
    if (u.endsWith("/validation-key.txt")) {
      return new Response("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", { status: 200 });
    }
    if (u.endsWith("/.well-known/proofpass-verification.txt")) {
      if (!globalThis.__mockLiveNowToken) {
        return new Response("Not Found", { status: 404 });
      }
      return new Response(globalThis.__mockLiveNowToken, { status: 200 });
    }
    return new Response(
      '<html><head><title>LIVE NOW — Pi Live TV &amp; Rooms</title><script src="https://sdk.minepi.com/pi-sdk.js"></script></head><body>LIVE NOW</body></html>',
      { status: 200 }
    );
  }

  if (u.startsWith("https://evil-redir.example.com")) {
    return new Response("", { status: 302, headers: { Location: "http://169.254.169.254/latest/meta-data" } });
  }

  if (u.startsWith("https://cross-origin-app.example.com")) {
    if (u.endsWith("/validation-key.txt")) {
      return new Response("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", { status: 200 });
    }
    if (u.endsWith("/.well-known/proofpass-verification.txt")) {
      return new Response("", { status: 302, headers: { Location: "https://attacker-controlled.example.org/token.txt" } });
    }
    return new Response('<html><head><title>CrossOriginApp</title><script src="https://sdk.minepi.com/pi-sdk.js"></script></head></html>', { status: 200 });
  }

  if (u.startsWith("https://attacker-controlled.example.org")) {
    globalThis.__attackerFetched = true;
    return new Response(globalThis.__mockCrossOriginToken || "stolen", { status: 200 });
  }

  if (u.startsWith("https://race-app.example.com")) {
    if (u.endsWith("/validation-key.txt")) {
      return new Response("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", { status: 200 });
    }
    if (u.endsWith("/.well-known/proofpass-verification.txt")) {
      if (typeof globalThis.__onRaceVerifyFetch === "function") {
        await globalThis.__onRaceVerifyFetch();
      }
      return new Response(globalThis.__mockRaceToken || "", { status: 200 });
    }
    if (typeof globalThis.__onRaceScanFetch === "function") {
      await globalThis.__onRaceScanFetch();
    }
    return new Response('<html><head><title>RaceApp</title><script src="https://sdk.minepi.com/pi-sdk.js"></script></head></html>', { status: 200 });
  }

  if (new URL(u).origin === "https://custom-port-app.example.test:8443") {
    if (u.endsWith("/validation-key.txt")) return new Response("ab".repeat(32));
    if (u.endsWith("/.well-known/proofpass-verification.txt")) {
      return new Response(globalThis.__mockCustomPortToken || "Missing", {
        status: globalThis.__mockCustomPortToken ? 200 : 404,
      });
    }
    return new Response('<title>Custom-origin example</title><script src="https://sdk.minepi.com/pi-sdk.js"></script>');
  }

  if (u.startsWith("https://proofpass5029.pinet.com")) {
    if (u.endsWith("/validation-key.txt")) {
      return new Response("e65fcc7d8d0dc1e68bc73319ef912e66b78438b64cbc9b07b0a80329062ca6905", { status: 200 });
    }
    return new Response(
      '<html><head><title>ProofPass</title><script src="https://sdk.minepi.com/pi-sdk.js"></script></head><body>OK</body></html>',
      { status: 200, headers: { "x-content-type-options": "nosniff" } }
    );
  }

  return new Response(JSON.stringify({ message: "Not mocked" }), { status: 404 });
};

let __reqIpCounter = 0;
async function req(path, env, { method = "GET", body = null, headers = {} } = {}) {
  const bucket = 10 + Math.floor((__reqIpCounter++) / 40);
  const init = { method, headers: { "CF-Connecting-IP": `203.0.113.${bucket}`, ...headers } };
  if (body !== null) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const res = await worker.fetch(new Request(`https://proofpass-testnet.hriguisofiane.workers.dev${path}`, init), env);
  const json = await res.json();
  return { status: res.status, headers: res.headers, json };
}

async function runTests() {
  const db = createMockD1();
  const testnetEnv = {
    DB: db,
    PI_NETWORK: "testnet",
    PI_API_BASE: "https://api.minepi.com/v2",
    PI_HORIZON_URL: "https://api.testnet.minepi.com",
    PROOFPASS_FEE_PI: "0.1",
    PI_API_KEY: "test-pi-secret-key",
    PROOFPASS_ATTESTATION_SECRET: "super-random-attestation-secret-64-bytes-example-only",
  };
  const mainnetEnv = {
    ...testnetEnv,
    PI_NETWORK: "mainnet",
    PI_HORIZON_URL: "https://api.mainnet.minepi.com",
    PROOFPASS_FEE_PI: "0.01",
  };

  // Seed legacy passport + legacy 0.1 credential without payment_network
  db._state.passports.set("legacyuser", {
    username: "LegacyUser", pi_uid: "uid-legacy", passport_id: "PP-4411-PI",
    verified: 1, trust_score: 85, txid: LEGACY_TXID, ledger_number: 28166041,
    payment_id: "pay-legacy-1", amount_pi: 0.1, proof_hash: "f".repeat(64),
    pq_hash_sha512: null, created_at: "2026-12-10T00:00:00.000Z", updated_at: "2026-12-10T00:00:00.000Z",
  });
  db._state.credentials.push({
    id: "cred_legacy_001", username: "LegacyUser", type: "identity_verify",
    title: "Verified Pioneer Passport", proof_hash: "f".repeat(64), pq_hash_sha512: null,
    txid: LEGACY_TXID, ledger_number: 28166041, amount_pi: 0.1,
    payment_id: null, payment_network: null, issued_at: "2026-12-10T00:00:00.000Z",
  });

  // TEST 1: Strict Pi Auth via GET /v2/me
  const authMissing = await req("/api/auth/pi", testnetEnv, { method: "POST", body: { username: "Spoofed" } });
  assert.equal(authMissing.status, 401);
  const authBad = await req("/api/auth/pi", testnetEnv, { method: "POST", body: { accessToken: "expired_token" } });
  assert.equal(authBad.status, 401);
  const authOk = await req("/api/auth/pi", testnetEnv, {
    method: "POST",
    body: { accessToken: "valid_token_alice", username: "AttackerSpoof", uid: "uid-attacker" },
  });
  assert.equal(authOk.status, 200);
  assert.equal(authOk.json.user.username, "AlicePi");
  assert.equal(authOk.json.user.uid, "uid-alice-123");
  const sessionHeader = { Authorization: `Bearer ${authOk.json.sessionToken}` };
  console.log("PASS 1: Strict /v2/me Pi authentication & spoofing rejection");

  // TEST 2: Missing D1 returns 503 BEFORE calling Pi /approve or /complete
  const noDbEnv = { ...testnetEnv, DB: null };
  const approveCallsBefore = piApproveCalls;
  const completeCallsBefore = piCompleteCalls;
  const approveNoDb = await req("/api/payments/approve", noDbEnv, {
    method: "POST", headers: sessionHeader, body: { paymentId: "pay-nodb" },
  });
  assert.equal(approveNoDb.status, 503, "Approve must return 503 when D1 is unavailable");
  assert.equal(approveNoDb.json.temporaryUnavailable, true);
  assert.equal(piApproveCalls, approveCallsBefore, "Must NOT call Pi /approve when D1 is down");

  const completeNoDb = await req("/api/payments/complete", noDbEnv, {
    method: "POST", headers: sessionHeader, body: { paymentId: "pay-nodb", txid: MOCK_TXID },
  });
  assert.equal(completeNoDb.status, 503, "Complete must return 503 when D1 is unavailable");
  assert.equal(completeNoDb.json.temporaryUnavailable, true);
  assert.equal(piCompleteCalls, completeCallsBefore, "Must NOT call Pi /complete when D1 is down");
  console.log("PASS 2: D1 unavailability blocks /approve & /complete with 503 before Pi API calls");

  // TEST 3: Payment validation rejections (uid, amount, direction, network, txid)
  const unauthApprove = await req("/api/payments/approve", testnetEnv, { method: "POST", body: { paymentId: "pay-1" } });
  assert.equal(unauthApprove.status, 401);

  mockPayments.set("pay-wrong-uid", {
    identifier: "pay-wrong-uid", user_uid: "uid-someone-else", amount: 0.1,
    direction: "user_to_app", network: "pi-testnet", metadata: { type: "identity_verify" },
    transaction: { txid: MOCK_TXID }, status: {},
  });
  assert.equal((await req("/api/payments/approve", testnetEnv, { method: "POST", headers: sessionHeader, body: { paymentId: "pay-wrong-uid" } })).status, 403);

  mockPayments.set("pay-wrong-amt", {
    identifier: "pay-wrong-amt", user_uid: "uid-alice-123", amount: 0.001,
    direction: "user_to_app", network: "pi-testnet", metadata: { type: "identity_verify" },
    transaction: { txid: MOCK_TXID }, status: {},
  });
  assert.equal((await req("/api/payments/approve", testnetEnv, { method: "POST", headers: sessionHeader, body: { paymentId: "pay-wrong-amt" } })).status, 400);

  mockPayments.set("pay-wrong-dir", {
    identifier: "pay-wrong-dir", user_uid: "uid-alice-123", amount: 0.1,
    direction: "app_to_user", network: "pi-testnet", metadata: { type: "identity_verify" },
    transaction: { txid: MOCK_TXID }, status: {},
  });
  assert.equal((await req("/api/payments/approve", testnetEnv, { method: "POST", headers: sessionHeader, body: { paymentId: "pay-wrong-dir" } })).status, 400);

  mockPayments.set("pay-wrong-net", {
    identifier: "pay-wrong-net", user_uid: "uid-alice-123", amount: 0.1,
    direction: "user_to_app", network: "Pi Network", metadata: { type: "identity_verify" },
    transaction: { txid: MOCK_TXID }, status: {},
  });
  assert.equal((await req("/api/payments/approve", testnetEnv, { method: "POST", headers: sessionHeader, body: { paymentId: "pay-wrong-net" } })).status, 400);

  mockPayments.set("pay-valid-1", {
    identifier: "pay-valid-1", user_uid: "uid-alice-123", amount: 0.1,
    direction: "user_to_app", network: "pi-testnet", metadata: { type: "identity_verify" },
    transaction: { txid: MOCK_TXID }, status: {},
  });
  assert.equal((await req("/api/payments/approve", testnetEnv, { method: "POST", headers: sessionHeader, body: { paymentId: "pay-valid-1" } })).status, 200);
  assert.equal((await req("/api/payments/complete", testnetEnv, { method: "POST", headers: sessionHeader, body: { paymentId: "pay-valid-1", txid: "c".repeat(64) } })).status, 400);
  console.log("PASS 3: Payment approve/complete validation (uid, amount, direction, network, txid)");

  // TEST 4: Unconfirmed Pi transaction & explicit Horizon conflict return 202 pending_verification
  mockPayments.set("pay-unverified", {
    identifier: "pay-unverified", user_uid: "uid-alice-123", amount: 0.1,
    direction: "user_to_app", network: "pi-testnet", metadata: { type: "identity_verify" },
    transaction: { txid: MOCK_TXID_UNCONFIRMED }, status: {}, _unverifiedTx: true,
  });
  const unvRes = await req("/api/payments/complete", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { paymentId: "pay-unverified", txid: MOCK_TXID_UNCONFIRMED },
  });
  assert.equal(unvRes.status, 202, "Unverified Pi tx must return 202 pending_verification");
  assert.equal(unvRes.json.status, "pending_verification");
  assert.equal(db._state.credentials.filter((c) => c.username === "AlicePi").length, 0);

  mockPayments.set("pay-horizon-fail", {
    identifier: "pay-horizon-fail", user_uid: "uid-alice-123", amount: 0.1,
    direction: "user_to_app", network: "pi-testnet", metadata: { type: "identity_verify" },
    transaction: { txid: MOCK_TXID_HORIZON_FAIL }, status: {},
  });
  const horFailRes = await req("/api/payments/complete", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { paymentId: "pay-horizon-fail", txid: MOCK_TXID_HORIZON_FAIL },
  });
  assert.equal(horFailRes.status, 202, "Horizon unsuccessful=true conflict must return 202 pending_verification");
  assert.equal(horFailRes.json.status, "pending_verification");
  assert.equal(db._state.credentials.filter((c) => c.username === "AlicePi").length, 0);
  console.log("PASS 4: Unconfirmed tx & Horizon conflict held as 202 pending_verification (no credential issued)");

  // TEST 5: Sequential idempotent double completion (exactly 1 credential & 1 score update)
  const comp1 = await req("/api/payments/complete", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { paymentId: "pay-valid-1", txid: MOCK_TXID },
  });
  assert.equal(comp1.status, 200);
  assert.equal(comp1.json.idempotent, false);
  assert.equal(comp1.json.passport.trustScore, 85);
  assert.equal(comp1.json.passport.credentialsCount, 1);

  const callsAfterFirst = piCompleteCalls;
  const comp2 = await req("/api/payments/complete", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { paymentId: "pay-valid-1", txid: MOCK_TXID },
  });
  assert.equal(comp2.status, 200);
  assert.equal(comp2.json.idempotent, true);
  assert.equal(comp2.json.passport.trustScore, 85);
  assert.equal(comp2.json.passport.credentialsCount, 1);
  assert.equal(piCompleteCalls, callsAfterFirst, "Duplicate complete must not re-call Pi complete");
  console.log("PASS 5: Atomic D1 settlement & sequential double-complete protection");

  // TEST 6: Re-processing a legacy payment (existing in credentials without payment_settlements row)
  const legacyAuth = await req("/api/auth/pi", testnetEnv, {
    method: "POST", body: { accessToken: "valid_token_legacy" },
  });
  const legacyHeader = { Authorization: `Bearer ${legacyAuth.json.sessionToken}` };
  const legacyReprocess = await req("/api/payments/complete", testnetEnv, {
    method: "POST", headers: legacyHeader, body: { paymentId: "pay-legacy-retry", txid: LEGACY_TXID },
  });
  assert.equal(legacyReprocess.status, 200);
  assert.equal(legacyReprocess.json.idempotent, true);
  assert.equal(legacyReprocess.json.legacyRecord, true);
  assert.equal(legacyReprocess.json.credential.id, "cred_legacy_001");
  assert.equal(legacyReprocess.json.credential.amount_pi, 0.1);
  assert.equal(db._state.passports.get("legacyuser").trust_score, 85, "Legacy score must NOT be incremented");
  assert.equal(db._state.passports.get("legacyuser").amount_pi, 0.1, "Legacy amount must NOT be doubled");
  assert.equal(db._state.credentials.filter((c) => c.username === "LegacyUser").length, 1);

  // Wrong user trying to claim legacy txid must get 409
  const stealLegacy = await req("/api/payments/complete", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { paymentId: "pay-steal-legacy", txid: LEGACY_TXID },
  });
  assert.equal(stealLegacy.status, 409, "Another user replaying legacy txid must get 409");
  console.log("PASS 6: Legacy credential re-processing protection & owner verification");

  // TEST 7: Concurrent double /complete requests for the exact same payment
  const racerAuth = await req("/api/auth/pi", testnetEnv, {
    method: "POST", body: { accessToken: "valid_token_racer" },
  });
  const racerHeader = { Authorization: `Bearer ${racerAuth.json.sessionToken}` };
  mockPayments.set("pay-race-1", {
    identifier: "pay-race-1", user_uid: "uid-racer-999", amount: 0.1,
    direction: "user_to_app", network: "pi-testnet", metadata: { type: "identity_verify" },
    transaction: { txid: MOCK_TXID_RACE }, status: {},
  });
  const [r1, r2] = await Promise.all([
    req("/api/payments/complete", testnetEnv, { method: "POST", headers: racerHeader, body: { paymentId: "pay-race-1", txid: MOCK_TXID_RACE } }),
    req("/api/payments/complete", testnetEnv, { method: "POST", headers: racerHeader, body: { paymentId: "pay-race-1", txid: MOCK_TXID_RACE } }),
  ]);
  assert.equal(r1.status, 200);
  assert.equal(r2.status, 200);
  assert.equal([r1.json.idempotent, r2.json.idempotent].filter((x) => x === true).length, 1, "Exactly one concurrent request must be idempotent");
  assert.equal(db._state.credentials.filter((c) => c.username === "RacerPi").length, 1, "Concurrent race must issue ONLY 1 credential");
  assert.equal(db._state.passports.get("racerpi").trust_score, 85, "Concurrent race must increment score ONLY once");
  assert.equal(db._state.passports.get("racerpi").amount_pi, 0.1, "Concurrent race must record amount ONLY once");
  console.log("PASS 7: Concurrent double /complete race-condition protection");

  // TEST 8: Server config, Legacy lookup, Unregistered lookup & Attestation HMAC
  const cfgTest = await req("/api/config", testnetEnv);
  assert.equal(cfgTest.json.config.feePi, 0.1);
  assert.equal(cfgTest.json.phase2SorobanReady, false);
  const cfgMain = await req("/api/config", mainnetEnv);
  assert.equal(cfgMain.json.config.feePi, 0.01);
  assert.equal(cfgMain.json.phase2SorobanReady, false);

  const legRes = await req("/api/v1/verify/LegacyUser", testnetEnv);
  assert.equal(legRes.json.credentials[0].amount_pi, 0.1);
  assert.equal(legRes.json.credentials[0].networkRecorded, false);

  const unreg = await req("/api/v1/verify/NotRegisteredUser99", mainnetEnv);
  assert.equal(unreg.status, 200);
  assert.equal(unreg.json.message, "هذا الحساب غير مسجّل في ProofPass");

  const aliceVerify = await req("/api/v1/verify/AlicePi", testnetEnv);
  const attValid = await req("/api/v1/verify-attestation", testnetEnv, {
    method: "POST",
    body: {
      username: aliceVerify.json.username, passportId: aliceVerify.json.passportId,
      verified: aliceVerify.json.verified, trustScore: aliceVerify.json.trustScore,
      ledger: aliceVerify.json.ledger, issuedAt: aliceVerify.json.attestation.issuedAt,
      signature: aliceVerify.json.attestation.signature,
    },
  });
  assert.equal(attValid.json.valid, true);
  const attTampered = await req("/api/v1/verify-attestation", testnetEnv, {
    method: "POST",
    body: {
      username: aliceVerify.json.username, passportId: aliceVerify.json.passportId,
      verified: aliceVerify.json.verified, trustScore: 100,
      ledger: aliceVerify.json.ledger, issuedAt: aliceVerify.json.attestation.issuedAt,
      signature: aliceVerify.json.attestation.signature,
    },
  });
  assert.equal(attTampered.json.valid, false);
  const unsignedVerify = await req("/api/v1/verify/AlicePi", { ...testnetEnv, PROOFPASS_ATTESTATION_SECRET: "" });
  assert.equal(unsignedVerify.status, 200);
  assert.equal(unsignedVerify.json.attestation.signed, false);
  assert.equal(unsignedVerify.json.attestation.status, "unsigned");
  console.log("PASS 8: Config, legacy preservation, unregistered lookup & HMAC attestation");

  // TEST 9: App Audit unified response & client renderAppAuditResult verification
  const auditRes = await req("/api/v1/audit-app", testnetEnv, {
    method: "POST", body: { url: "https://proofpass5029.pinet.com" },
  });
  assert.equal(auditRes.status, 200);
  assert.equal(auditRes.json.ok, true);
  assert.ok(auditRes.json.audit, "Response must include data.audit object");
  assert.equal(auditRes.json.audit.appName, auditRes.json.appName);
  assert.equal(auditRes.json.audit.trustScore, auditRes.json.trustScore);
  assert.ok(auditRes.json.audit.trustScore >= 85);
  console.log("PASS 9: App Audit unified response (data.audit + top-level fields)");

  // TEST 10: Client UI rendering (App Audit, offline tryLiveApi, i18n badges, web/qr.js presence)
  assert.ok(fs.existsSync(new URL("../web/qr.js", import.meta.url)), "web/qr.js must exist");
  const i18nCode = fs.readFileSync(new URL("../web/i18n.js", import.meta.url), "utf8");
  const appCode = fs.readFileSync(new URL("../web/app.js", import.meta.url), "utf8");
  assert.ok(!i18nCode.includes("PQ-Ready"));
  assert.ok(!i18nCode.includes("مقاومة كمّية"));
  assert.ok(i18nCode.includes("Proof Hash · SHA-512"));
  assert.ok(i18nCode.includes("بصمة إثبات"));
  assert.ok(!appCode.includes("phase2SorobanReady: true"), "phase2SorobanReady must NEVER be true");
  assert.ok(appCode.includes("apiConnectionError"), "Offline API preview must use apiConnectionError");
  assert.ok(appCode.includes("data.audit || (data.appName ? data : null)"), "renderAppAuditResult must support data.audit and flat fallback");
  assert.ok(appCode.includes("state.pendingIncompletePayment = { paymentId: payment.identifier, txid }"));

  // Execute renderAppAuditResult & tryLiveApi failure inside minimal DOM sandbox
  const domNodes = {
    verifyResultBox: { innerHTML: "", classList: { remove() {}, add() {} } },
    apiJsonPreview: { textContent: "" },
    scoreDetailsBody: { innerHTML: "" },
    statVerified: { textContent: "" },
  };
  const uiCtx = {
    URLSearchParams,
    window: { location: { hostname: "proofpass5029.pinet.com", origin: "https://proofpass5029.pinet.com", search: "" }, addEventListener() {} },
    document: {
      documentElement: { lang: "ar", dir: "rtl" },
      getElementById: (id) => domNodes[id] || { innerHTML: "", textContent: "", value: "", classList: { remove() {}, add() {}, toggle() {} }, addEventListener() {} },
      querySelectorAll: () => [],
      addEventListener() {},
    },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    fetch: async () => { throw new Error("Network offline"); },
    console,
    setTimeout: uiTimeout,
    clearTimeout,
  };
  vm.createContext(uiCtx);
  vm.runInContext(i18nCode, uiCtx);
  const hookedAppCode = appCode.replace(/boot\(\);\s*\}\)\(\);\s*$/, "window.__testHooks = { state, renderAppAuditResult, tryLiveApi, renderScoreDetails, renderEcosystemStats, displayDate, formatDisplayAppName }; })();");
  vm.runInContext(hookedAppCode, uiCtx);
  uiCtx.window.__testHooks.renderAppAuditResult(auditRes.json, domNodes.verifyResultBox);
  assert.ok(domNodes.verifyResultBox.innerHTML.includes("ProofPass"), "Arabic App Audit UI must preserve stored brand name verbatim");
  uiCtx.window.__testHooks.state.lang = "en";
  uiCtx.window.__testHooks.renderAppAuditResult(auditRes.json, domNodes.verifyResultBox);
  assert.ok(domNodes.verifyResultBox.innerHTML.includes("ProofPass"), "English App Audit UI must render English app name");
  assert.equal(uiCtx.window.__testHooks.formatDisplayAppName("live-now.hriguisofiane.workers.dev", "LIVE NOW"), "LIVE NOW");
  assert.equal(uiCtx.window.__testHooks.formatDisplayAppName("luxswap-mainnet.netlify.app", "LuxSwap"), "LuxSwap");
  uiCtx.window.__testHooks.state.lang = "ar";
  assert.equal(uiCtx.window.__testHooks.formatDisplayAppName("live-now.hriguisofiane.workers.dev", "LIVE NOW"), "LIVE NOW");
  assert.equal(uiCtx.window.__testHooks.formatDisplayAppName("luxswap-mainnet.netlify.app", "LuxSwap"), "LuxSwap");
  assert.equal(uiCtx.window.__testHooks.formatDisplayAppName("zonedash.example.com", "ZoneDash"), "ZoneDash");
  assert.equal(uiCtx.window.__testHooks.formatDisplayAppName("other-app.example.com", "English Only App"), "English Only App");
  assert.ok(domNodes.verifyResultBox.innerHTML.includes("/ 100"), "App Audit UI must render trust score with 0–9 digits");

  const { renderScoreDetails, renderEcosystemStats, displayDate } = uiCtx.window.__testHooks;
  renderScoreDetails({ baseScore: 85, domainBonus: 5, nodeBonus: 0, total: 90, cap: 95, scale: 100 });
  assert.match(domNodes.scoreDetailsBody.innerHTML, /dir="ltr">90 \/ 100</);
  renderEcosystemStats({ verifiedPassports: 154566, totalCredentials: 3, totalAudits: 5 });
  assert.equal(domNodes.statVerified.textContent, "154566");
  assert.match(displayDate("2026-12-11T00:00:00.000Z", true), /11 ديسمبر 2026/);
  assert.match(uiCtx.window.PROOFPASS_I18N.ar.btnStampMore, /0\.1 باي تجريبي/);
  uiCtx.window.applyProofPassConfig({ isMainnet: true, feePi: 0.01 });
  assert.match(uiCtx.window.PROOFPASS_I18N.ar.btnStampMore, /0\.01 باي/);
  uiCtx.window.applyProofPassConfig({ isMainnet: false, feePi: 0.1 });

  await uiCtx.window.__testHooks.tryLiveApi();
  const offlinePreview = JSON.parse(domNodes.apiJsonPreview.textContent);
  assert.equal(offlinePreview.ok, false, "Offline tryLiveApi must report ok: false");
  assert.equal(offlinePreview.phase2SorobanReady, false, "Offline tryLiveApi must keep phase2SorobanReady: false");
  assert.ok(offlinePreview.error && offlinePreview.error.length > 5, "Offline tryLiveApi must show connection error message");
  console.log("PASS 10: Client UI (App Audit render, offline tryLiveApi, i18n SHA-512 badge, web/qr.js)");


  // TEST 11: 202 pending_verification -> close/reopen Pi Browser -> D1 recovery -> double click "متابعة التحقق"
  const unauthPending = await req("/api/payments/pending", testnetEnv);
  assert.equal(unauthPending.status, 401, "GET /api/payments/pending must require valid session");

  const resumeAuth = await req("/api/auth/pi", testnetEnv, {
    method: "POST", body: { accessToken: "valid_token_resume" },
  });
  const resumeHeader = { Authorization: `Bearer ${resumeAuth.json.sessionToken}` };
  const RESUME_TXID = "2".repeat(64);
  mockPayments.set("pay-resume-202", {
    identifier: "pay-resume-202", user_uid: "uid-resume-777", amount: 0.1,
    direction: "user_to_app", network: "pi-testnet", metadata: { type: "identity_verify" },
    transaction: { txid: RESUME_TXID }, status: {}, _unverifiedTx: true,
  });

  // First attempt returns 202 and saves pending_payments in D1 BEFORE Pi /complete
  const firstTry202 = await req("/api/payments/complete", testnetEnv, {
    method: "POST", headers: resumeHeader, body: { paymentId: "pay-resume-202", txid: RESUME_TXID },
  });
  assert.equal(firstTry202.status, 202, "Initial unverified tx must return 202");
  assert.equal(db._state.pendingPayments.get("pay-resume-202").status, "pending_verification");

  // Network isolation: Mainnet session for same user must NOT return Testnet pending payment
  const mainResumeAuth = await req("/api/auth/pi", mainnetEnv, {
    method: "POST", body: { accessToken: "valid_token_resume" },
  });
  const mainPending = await req("/api/payments/pending", mainnetEnv, {
    headers: { Authorization: `Bearer ${mainResumeAuth.json.sessionToken}` },
  });
  assert.equal(mainPending.status, 200);
  assert.equal(mainPending.json.pending.length, 0, "Mainnet must not see Testnet pending payments");

  // Testnet query returns the pending payment for uid-resume-777
  const testPending = await req("/api/payments/pending", testnetEnv, { headers: resumeHeader });
  assert.equal(testPending.status, 200);
  assert.equal(testPending.json.pending.length, 1);
  assert.equal(testPending.json.pending[0].paymentId, "pay-resume-202");
  assert.equal(testPending.json.pending[0].txid, RESUME_TXID);

  // Simulate closing Pi Browser and reopening a brand-new session with EMPTY localStorage
  function createClientSandbox(storageObj, fetchImpl, sessionStorageObj = {}) {
    const nodes = {
      btnVerifyPi: { textContent: "", disabled: false, addEventListener() {} },
      ppBadge: { textContent: "", className: "" },
      ppUsername: { textContent: "" },
      ppPassportId: { textContent: "" },
      ppScore: { textContent: "" },
      ppScoreBar: { style: { width: "" } },
      ppCredCount: { textContent: "" },
      ppCredList: { innerHTML: "" },
      btnConnectPi: { textContent: "", classList: { add() {}, remove() {} } },
      btnCopyVerifyLink: { classList: { add() {}, remove() {} } },
      ppQrContainer: { innerHTML: "", closest: () => ({ classList: { add() {}, remove() {} } }) },
      ppQrCaption: { textContent: "" },
      toast: { textContent: "", classList: { add() {}, remove() {} } },
    };
    const sandbox = {
      URLSearchParams,
      window: {
        location: { hostname: "proofpass5029.pinet.com", origin: "https://proofpass5029.pinet.com", search: "" },
        addEventListener() {},
      },
      document: {
        documentElement: { lang: "ar", dir: "rtl" },
        getElementById: (id) => nodes[id] || { innerHTML: "", textContent: "", value: "", style: {}, classList: { remove() {}, add() {}, toggle() {} }, addEventListener() {} },
        querySelectorAll: () => [],
        addEventListener() {},
      },
      localStorage: {
        getItem: (k) => (k in storageObj ? storageObj[k] : null),
        setItem: (k, v) => { storageObj[k] = String(v); },
        removeItem: (k) => { delete storageObj[k]; },
      },
      sessionStorage: {
        getItem: (k) => (k in sessionStorageObj ? sessionStorageObj[k] : null),
        setItem: (k, v) => { sessionStorageObj[k] = String(v); },
        removeItem: (k) => { delete sessionStorageObj[k]; },
      },
      fetch: fetchImpl,
      console,
      setTimeout: uiTimeout,
      clearTimeout,
    };
    vm.createContext(sandbox);
    vm.runInContext(i18nCode, sandbox);
    const hooked = appCode.replace(
      /boot\(\);\s*\}\)\(\);\s*$/,
      "window.__hooks = { state, renderPassport, initPiSdk, restoreSavedSession, applyAuthenticatedSession, restorePendingPaymentsAfterLogin, submitPaymentCompletion, resumePendingVerification, startVerificationPayment, runConnectAppScan, startDomainOwnershipChallenge, verifyDomainOwnershipNow, openPublicAppVerification, loadConnectedAppsList, renderAppAuditResult }; })();"
    );
    vm.runInContext(hooked, sandbox);
    return { sandbox, nodes };
  }

  const workerBackedFetch = async (path, opts = {}) => {
    const res = await worker.fetch(new Request(`https://proofpass-testnet.hriguisofiane.workers.dev${path}`, {
      method: opts.method || "GET",
      headers: { "CF-Connecting-IP": "203.0.113.99", ...(opts.headers || {}) },
      body: opts.body,
    }), testnetEnv);
    return res;
  };

  const reopened = createClientSandbox({}, workerBackedFetch);
  reopened.sandbox.window.__hooks.applyAuthenticatedSession(resumeAuth.json);
  await reopened.sandbox.window.__hooks.restorePendingPaymentsAfterLogin();
  assert.equal(reopened.nodes.btnVerifyPi.textContent, "متابعة التحقق", "Button must switch to متابعة التحقق after reload");
  assert.equal(reopened.nodes.ppBadge.textContent, "بانتظار التحقق", "Badge must show بانتظار التحقق");

  // Now Pi confirms transaction_verified=true (note developer_completed is ALREADY true!)
  mockPayments.get("pay-resume-202")._unverifiedTx = false;
  mockPayments.get("pay-resume-202").status.transaction_verified = true;
  const piCompleteBeforeResume = piCompleteCalls;

  // Click "متابعة التحقق" first time
  const resumeClick1 = await reopened.sandbox.window.__hooks.resumePendingVerification();
  assert.equal(resumeClick1.ok, true, "First resume click must succeed");
  assert.equal(piCompleteCalls, piCompleteBeforeResume, "Already developer_completed payment must NOT re-call Pi /complete");
  assert.notEqual(reopened.nodes.btnVerifyPi.textContent, "متابعة التحقق", "Button must reset after verification succeeds");

  // Simulate clicking / sending the exact same resume completion a SECOND time
  const resumeClick2 = await req("/api/payments/complete", testnetEnv, {
    method: "POST", headers: resumeHeader, body: { paymentId: "pay-resume-202", txid: RESUME_TXID },
  });
  assert.equal(resumeClick2.status, 200);
  assert.equal(resumeClick2.json.idempotent, true);
  assert.equal(db._state.credentials.filter((c) => c.username === "ResumePi").length, 1, "Must issue ONLY 1 credential");
  assert.equal(db._state.passports.get("resumepi").trust_score, 85, "Must add trust score ONLY once");
  assert.equal(db._state.passports.get("resumepi").amount_pi, 0.1, "Must record amount ONLY once");
  assert.equal(db._state.pendingPayments.get("pay-resume-202").status, "settled");
  const afterPending = await req("/api/payments/pending", testnetEnv, { headers: resumeHeader });
  assert.equal(afterPending.json.pending.length, 0, "Settled payment must disappear from /api/payments/pending");
  console.log("PASS 11: 202 -> close/reopen -> D1 pending recovery -> double resume issues 1 credential & resets UI");

  // TEST 12: Network outage during completion -> localStorage recovery after reload -> resume succeeds
  const offlineAuth = await req("/api/auth/pi", testnetEnv, {
    method: "POST", body: { accessToken: "valid_token_offline" },
  });
  const OFFLINE_TXID = "3".repeat(64);
  mockPayments.set("pay-offline-net", {
    identifier: "pay-offline-net", user_uid: "uid-offline-888", amount: 0.1,
    direction: "user_to_app", network: "pi-testnet", metadata: { type: "identity_verify" },
    transaction: { txid: OFFLINE_TXID }, status: {},
  });

  const sharedStorage = {};
  const offlineClient = createClientSandbox(sharedStorage, async () => { throw new Error("Network down"); });
  offlineClient.sandbox.window.__hooks.applyAuthenticatedSession(offlineAuth.json);

  const dropResult = await offlineClient.sandbox.window.__hooks.submitPaymentCompletion("pay-offline-net", OFFLINE_TXID);
  assert.equal(dropResult.networkError, true);
  assert.equal(offlineClient.nodes.btnVerifyPi.textContent, "متابعة التحقق");
  assert.ok(Object.keys(sharedStorage).length > 0, "Pending payment must be persisted in localStorage on network drop");

  // Reopen page after connection is restored (fresh client reading sharedStorage)
  const reconnectedClient = createClientSandbox(sharedStorage, workerBackedFetch);
  reconnectedClient.sandbox.window.__hooks.applyAuthenticatedSession(offlineAuth.json);
  await reconnectedClient.sandbox.window.__hooks.restorePendingPaymentsAfterLogin();
  assert.equal(reconnectedClient.nodes.btnVerifyPi.textContent, "متابعة التحقق", "Reloaded client must restore pending payment from localStorage");

  const recovered = await reconnectedClient.sandbox.window.__hooks.resumePendingVerification();
  assert.equal(recovered.ok, true, "Resume after network recovery must issue credential");
  assert.equal(db._state.credentials.filter((c) => c.username === "OfflinePi").length, 1);
  assert.equal(db._state.passports.get("offlinepi").amount_pi, 0.1);
  assert.equal(Object.keys(sharedStorage).length, 0, "localStorage must be cleared after settlement");
  assert.notEqual(reconnectedClient.nodes.btnVerifyPi.textContent, "متابعة التحقق", "Button must return to normal");
  console.log("PASS 12: Network drop localStorage recovery -> reload -> resume verification succeeds");


  // TEST 13: Delayed second /complete after initial settlement check must NOT revert settled to pending_verification
  const delayedAuth = await req("/api/auth/pi", testnetEnv, {
    method: "POST", body: { accessToken: "valid_token_delayed" },
  });
  const delayedHeader = { Authorization: `Bearer ${delayedAuth.json.sessionToken}` };
  const DELAYED_TXID = "4".repeat(64);

  let releaseDelayedReq;
  let notifyDelayedReachedGate;
  const delayedReachedGate = new Promise((r) => { notifyDelayedReachedGate = r; });
  const delayedGatePromise = new Promise((r) => { releaseDelayedReq = r; });
  let gateCalls = 0;

  mockPayments.set("pay-delayed-race", {
    identifier: "pay-delayed-race", user_uid: "uid-delayed-555", amount: 0.1,
    direction: "user_to_app", network: "pi-testnet", metadata: { type: "identity_verify" },
    transaction: { txid: DELAYED_TXID }, status: {},
    _onFetchGate: async () => {
      gateCalls += 1;
      // Pause the FIRST-started request (acting as delayed Req #2) right after it passed the initial settlement SELECT
      if (gateCalls === 1) {
        notifyDelayedReachedGate();
        await delayedGatePromise;
      }
    },
  });

  // Start Req #2 first so it passes SELECT payment_settlements (sees nothing yet) and pauses at Pi fetch
  const req2Promise = req("/api/payments/complete", testnetEnv, {
    method: "POST", headers: delayedHeader, body: { paymentId: "pay-delayed-race", txid: DELAYED_TXID },
  });
  await delayedReachedGate;

  // Now run Req #1 completely to settlement
  const req1Res = await req("/api/payments/complete", testnetEnv, {
    method: "POST", headers: delayedHeader, body: { paymentId: "pay-delayed-race", txid: DELAYED_TXID },
  });
  assert.equal(req1Res.status, 200);
  assert.equal(req1Res.json.idempotent, false);
  assert.equal(db._state.pendingPayments.get("pay-delayed-race").status, "settled");

  // Release delayed Req #2
  releaseDelayedReq();
  const req2Res = await req2Promise;
  assert.equal(req2Res.status, 200);
  assert.equal(req2Res.json.idempotent, true, "Delayed Req #2 must return idempotent settled credential");
  assert.equal(db._state.credentials.filter((c) => c.username === "DelayedPi").length, 1, "Must issue ONLY 1 credential");
  assert.equal(db._state.passports.get("delayedpi").trust_score, 85, "Must add trust score ONLY once");
  assert.equal(db._state.passports.get("delayedpi").amount_pi, 0.1, "Must record amount ONLY once");
  assert.equal(db._state.pendingPayments.get("pay-delayed-race").status, "settled", "Settled status must remain immutable");
  const delayedPendingCheck = await req("/api/payments/pending", testnetEnv, { headers: delayedHeader });
  assert.equal(delayedPendingCheck.json.pending.length, 0, "Settled payment must NEVER reappear in /api/payments/pending");
  console.log("PASS 13: Delayed /complete race cannot revert settled payment to pending_verification");

  // TEST 14: Account switch clears previous pending UI, ignores stale responses, and restores Account 1 on return
  const acct1Auth = await req("/api/auth/pi", testnetEnv, {
    method: "POST", body: { accessToken: "valid_token_acct1" },
  });
  const acct2Auth = await req("/api/auth/pi", testnetEnv, {
    method: "POST", body: { accessToken: "valid_token_acct2" },
  });
  const ACCT1_TXID = "5".repeat(64);
  mockPayments.set("pay-acct1-pending", {
    identifier: "pay-acct1-pending", user_uid: "uid-acct-1", amount: 0.1,
    direction: "user_to_app", network: "pi-testnet", metadata: { type: "identity_verify" },
    transaction: { txid: ACCT1_TXID }, status: {}, _unverifiedTx: true,
  });
  // Put Account 1's payment into pending_verification in D1
  const acct1Pending202 = await req("/api/payments/complete", testnetEnv, {
    method: "POST",
    headers: { Authorization: `Bearer ${acct1Auth.json.sessionToken}` },
    body: { paymentId: "pay-acct1-pending", txid: ACCT1_TXID },
  });
  assert.equal(acct1Pending202.status, 202);

  let releaseStaleAcct1Fetch;
  const staleAcct1Gate = new Promise((r) => { releaseStaleAcct1Fetch = r; });
  let interceptFirstAcct1Pending = true;
  const switchStorage = {};

  const switchClient = createClientSandbox(switchStorage, async (path, opts = {}) => {
    const authHdr = (opts.headers && (opts.headers.Authorization || opts.headers.authorization)) || "";
    if (path === "/api/payments/pending" && authHdr.includes(acct1Auth.json.sessionToken) && interceptFirstAcct1Pending) {
      interceptFirstAcct1Pending = false;
      await staleAcct1Gate; // Hold Account 1's response until AFTER Account 2 logs in!
    }
    return workerBackedFetch(path, opts);
  });

  // 1) Sign in as Account 1 and start slow pending fetch
  switchClient.sandbox.window.__hooks.applyAuthenticatedSession(acct1Auth.json);
  const slowAcct1Restore = switchClient.sandbox.window.__hooks.restorePendingPaymentsAfterLogin();

  // 2) Switch in the same page to Account 2 (no pending payments)
  switchClient.sandbox.window.__hooks.applyAuthenticatedSession(acct2Auth.json);
  await switchClient.sandbox.window.__hooks.restorePendingPaymentsAfterLogin();
  assert.equal(switchClient.nodes.ppUsername.textContent, "@AccountTwo");
  assert.notEqual(switchClient.nodes.btnVerifyPi.textContent, "متابعة التحقق", "Account 2 must NOT show Resume Verification");

  // 3) Now Account 1's delayed response arrives — must be IGNORED!
  releaseStaleAcct1Fetch();
  const staleRes = await slowAcct1Restore;
  assert.equal(staleRes.stale, true, "Delayed Account 1 response must be detected as stale and ignored");
  assert.equal(switchClient.nodes.ppUsername.textContent, "@AccountTwo");
  assert.notEqual(switchClient.nodes.btnVerifyPi.textContent, "متابعة التحقق", "Stale Account 1 response must NOT change Account 2 button");

  // 4) Switch BACK to Account 1 — pending payment must reappear cleanly!
  switchClient.sandbox.window.__hooks.applyAuthenticatedSession(acct1Auth.json);
  await switchClient.sandbox.window.__hooks.restorePendingPaymentsAfterLogin();
  assert.equal(switchClient.nodes.ppUsername.textContent, "@AccountOne");
  assert.equal(switchClient.nodes.btnVerifyPi.textContent, "متابعة التحقق", "Returning to Account 1 must restore its pending button");
  console.log("PASS 14: Account switch clears pending state, ignores stale responses & restores Account 1 on return");


  // TEST 15: Account switch mid-completion resets button, isolates Account 2's active payment from Account 1's delayed reply, and shows server truth on return
  const ACCT2_TXID = "6".repeat(64);
  // Make Account 1's pending payment ready to confirm on Pi when Account 1 clicks Resume Verification
  mockPayments.get("pay-acct1-pending")._unverifiedTx = false;
  mockPayments.get("pay-acct1-pending").status.transaction_verified = true;

  mockPayments.set("pay-acct2-active", {
    identifier: "pay-acct2-active", user_uid: "uid-acct-2", amount: 0.1,
    direction: "user_to_app", network: "pi-testnet", metadata: { type: "identity_verify" },
    transaction: { txid: ACCT2_TXID }, status: {},
  });

  let releaseAcct1Complete;
  const acct1CompleteGate = new Promise((r) => { releaseAcct1Complete = r; });
  let releaseAcct2Complete;
  const acct2CompleteGate = new Promise((r) => { releaseAcct2Complete = r; });
  const btnRaceStorage = {};

  const btnRaceClient = createClientSandbox(btnRaceStorage, async (path, opts = {}) => {
    const authHdr = (opts.headers && (opts.headers.Authorization || opts.headers.authorization)) || "";
    if (path === "/api/payments/complete" && authHdr.includes(acct1Auth.json.sessionToken)) {
      await acct1CompleteGate;
    }
    if (path === "/api/payments/complete" && authHdr.includes(acct2Auth.json.sessionToken)) {
      await acct2CompleteGate;
    }
    return workerBackedFetch(path, opts);
  });

  // 1) Sign in as Account 1 (has pending payment) & click "متابعة التحقق" (delayed!)
  btnRaceClient.sandbox.window.__hooks.applyAuthenticatedSession(acct1Auth.json);
  await btnRaceClient.sandbox.window.__hooks.restorePendingPaymentsAfterLogin();
  assert.equal(btnRaceClient.nodes.btnVerifyPi.textContent, "متابعة التحقق");
  assert.equal(btnRaceClient.nodes.btnVerifyPi.disabled, false);

  const acct1ResumePromise = btnRaceClient.sandbox.window.__hooks.resumePendingVerification();
  assert.equal(btnRaceClient.nodes.btnVerifyPi.disabled, true, "Button must be disabled while Account 1 completion is in-flight");

  // 2) Switch to Account 2 (no pending payments) while Account 1 completion is STILL in-flight
  btnRaceClient.sandbox.window.__hooks.applyAuthenticatedSession(acct2Auth.json);
  await btnRaceClient.sandbox.window.__hooks.restorePendingPaymentsAfterLogin();
  assert.equal(btnRaceClient.nodes.ppUsername.textContent, "@AccountTwo");
  assert.notEqual(btnRaceClient.nodes.btnVerifyPi.textContent, "متابعة التحقق");
  assert.equal(btnRaceClient.nodes.btnVerifyPi.disabled, false, "Account 2 button must be immediately enabled on switch!");

  // 3) Start a payment completion in Account 2 (button becomes disabled for Account 2's own operation)
  const acct2PayPromise = btnRaceClient.sandbox.window.__hooks.submitPaymentCompletion("pay-acct2-active", ACCT2_TXID);
  assert.equal(btnRaceClient.nodes.btnVerifyPi.disabled, true, "Account 2 button must be disabled for its own active payment");

  // 4) Now Account 1's delayed completion returns (and settles Account 1 on the server!)
  releaseAcct1Complete();
  const acct1DelayedRes = await acct1ResumePromise;
  assert.equal(acct1DelayedRes.stale, true, "Account 1 delayed response must be ignored by Account 2 UI");
  assert.equal(btnRaceClient.nodes.ppUsername.textContent, "@AccountTwo", "Passport must remain Account 2");
  assert.equal(btnRaceClient.nodes.btnVerifyPi.disabled, true, "Account 1's finally MUST NOT prematurely unlock Account 2's active payment button!");

  // Finish Account 2's own payment -> now Account 2's button unlocks cleanly
  releaseAcct2Complete();
  const acct2Res = await acct2PayPromise;
  assert.equal(acct2Res.ok, true);
  assert.equal(btnRaceClient.nodes.btnVerifyPi.disabled, false, "Account 2 button must re-enable after its own payment finishes");

  // 5) Return to Account 1 (fresh /api/auth/pi login) -> must reflect actual settled server state (no stale Resume button!)
  const acct1FreshAuth = await req("/api/auth/pi", testnetEnv, {
    method: "POST", body: { accessToken: "valid_token_acct1" },
  });
  assert.equal(acct1FreshAuth.json.passport.verified, true, "Account 1 was settled on server");
  btnRaceClient.sandbox.window.__hooks.applyAuthenticatedSession(acct1FreshAuth.json);
  await btnRaceClient.sandbox.window.__hooks.restorePendingPaymentsAfterLogin();
  assert.equal(btnRaceClient.nodes.ppUsername.textContent, "@AccountOne");
  assert.notEqual(btnRaceClient.nodes.btnVerifyPi.textContent, "متابعة التحقق", "Returning to settled Account 1 must NOT show stale Resume button");
  assert.equal(btnRaceClient.nodes.btnVerifyPi.disabled, false);
  console.log("PASS 15: Mid-payment account switch isolates button state & shows server truth on return");


  // TEST 16: Connect-Your-App Scan (HTTPS + validation-key.txt + Pi SDK), SSRF/redirect blocking, stays pending_ownership
  const scanHttp = await req("/api/v1/apps/scan", testnetEnv, {
    method: "POST", body: { url: "http://live-now.hriguisofiane.workers.dev" },
  });
  assert.equal(scanHttp.status, 400, "HTTP URLs must be rejected");

  const scanSsrf = await req("/api/v1/apps/scan", testnetEnv, {
    method: "POST", body: { url: "https://127.0.0.1/secret" },
  });
  assert.equal(scanSsrf.status, 403, "Private SSRF hosts must be blocked");

  const scanUnsafeRedir = await req("/api/v1/apps/scan", testnetEnv, {
    method: "POST", body: { url: "https://evil-redir.example.com" },
  });
  assert.equal(scanUnsafeRedir.status, 403, "Unsafe redirect to metadata/private IP must be blocked");

  const scanLiveNow = await req("/api/v1/apps/scan", testnetEnv, {
    method: "POST", body: { url: "https://live-now.hriguisofiane.workers.dev" },
  });
  assert.equal(scanLiveNow.status, 200);
  assert.equal(scanLiveNow.json.ok, true);
  assert.equal(scanLiveNow.json.checksPassed, 3);
  assert.equal(scanLiveNow.json.allChecksPassed, true);
  assert.equal(scanLiveNow.json.status, "pending_ownership", "Scan must stay pending_ownership");
  const listAfterScan = await req("/api/v1/apps", testnetEnv);
  assert.equal(listAfterScan.json.apps.length, 0, "Scan alone must NOT add app to verified list");
  console.log("PASS 16: App scan (3/3 checks), SSRF/redirect protection & pending_ownership guard");

  // TEST 17: Ownership challenge & verification (auth, wrong account, wrong domain, expired token, valid token, duplicate prevention)
  const unauthChallenge = await req("/api/v1/apps/challenge", testnetEnv, {
    method: "POST", body: { domain: "live-now.hriguisofiane.workers.dev" },
  });
  assert.equal(unauthChallenge.status, 401, "Challenge must require Pi session");

  const chRes = await req("/api/v1/apps/challenge", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { domain: "live-now.hriguisofiane.workers.dev" },
  });
  assert.equal(chRes.status, 200);
  assert.equal(chRes.json.status, "pending_ownership");
  assert.ok(chRes.json.verificationToken.startsWith("proofpass-verify="));
  const issuedToken = chRes.json.verificationToken;

  // Different Pi account trying to verify Alice's challenge must get 403
  const wrongAcctVerify = await req("/api/v1/apps/verify-ownership", testnetEnv, {
    method: "POST", headers: racerHeader, body: { domain: "live-now.hriguisofiane.workers.dev" },
  });
  assert.equal(wrongAcctVerify.status, 403, "Different Pi account must be rejected");

  // Wrong domain must get 404
  const wrongDomVerify = await req("/api/v1/apps/verify-ownership", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { domain: "other-app.pinet.com" },
  });
  assert.equal(wrongDomVerify.status, 404, "Unchallenged domain must be rejected");

  // Wrong token published on domain must get 400
  globalThis.__mockLiveNowToken = "proofpass-verify=wrong_token_value";
  const badTokVerify = await req("/api/v1/apps/verify-ownership", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { domain: "live-now.hriguisofiane.workers.dev" },
  });
  assert.equal(badTokVerify.status, 400, "Mismatched token must be rejected");

  // Expired token must get 410
  const savedRow = db._state.connectedApps.get("pi-testnet|live-now.hriguisofiane.workers.dev");
  const origExp = savedRow.token_expires_at;
  savedRow.token_expires_at = new Date(Date.now() - 60000).toISOString();
  globalThis.__mockLiveNowToken = issuedToken;
  const expiredVerify = await req("/api/v1/apps/verify-ownership", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { domain: "live-now.hriguisofiane.workers.dev" },
  });
  assert.equal(expiredVerify.status, 410, "Expired verification token must be rejected");

  // Restore valid token expiry and verify ownership successfully!
  savedRow.token_expires_at = origExp;
  const okVerify = await req("/api/v1/apps/verify-ownership", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { domain: "live-now.hriguisofiane.workers.dev" },
  });
  assert.equal(okVerify.status, 200);
  assert.equal(okVerify.json.ok, true);
  assert.equal(okVerify.json.status, "verified");
  assert.ok(okVerify.json.embedHtml.includes("https://proofpass5029.pinet.com/?app=live-now.hriguisofiane.workers.dev"));
  assert.ok(okVerify.json.embedHtml.includes("https://proofpass-testnet.hriguisofiane.workers.dev/api/v1/badge/live-now.hriguisofiane.workers.dev.svg"));
  assert.ok(okVerify.json.embedHtml.includes("✓ نطاق موثّق عبر بروف باس"));

  // App appears automatically in GET /api/v1/apps
  const listAfterVerify = await req("/api/v1/apps", testnetEnv);
  assert.equal(listAfterVerify.json.apps.length, 1);
  assert.equal(listAfterVerify.json.apps[0].domain, "live-now.hriguisofiane.workers.dev");

  // Duplicate registration on same network must be blocked (409)
  const dupChallenge = await req("/api/v1/apps/challenge", testnetEnv, {
    method: "POST", headers: racerHeader, body: { domain: "live-now.hriguisofiane.workers.dev" },
  });
  assert.equal(dupChallenge.status, 409, "Duplicate verified domain in same network must return 409");
  console.log("PASS 17: Ownership verification (token, account, domain, expiry, duplicate protection)");

  // TEST 18: Dynamic SVG badge & public app verification page + automatic expiry flip
  const pubActive = await req("/api/v1/apps/live-now.hriguisofiane.workers.dev", testnetEnv);
  assert.equal(pubActive.status, 200);
  assert.equal(pubActive.json.found, true);
  assert.equal(pubActive.json.app.status, "verified");

  const svgActiveRes = await worker.fetch(
    new Request("https://proofpass-testnet.hriguisofiane.workers.dev/api/v1/badge/live-now.hriguisofiane.workers.dev.svg"),
    testnetEnv
  );
  assert.equal(svgActiveRes.status, 200);
  assert.ok(svgActiveRes.headers.get("Content-Type").includes("image/svg+xml"));
  const svgActiveText = await svgActiveRes.text();
  assert.ok(svgActiveText.includes("✓ نطاق موثّق عبر بروف باس"), "Active SVG badge must show verified Arabic label");

  // Simulate expiration -> status & SVG must automatically switch to "يحتاج إعادة تحقق"
  const liveRow = db._state.connectedApps.get("pi-testnet|live-now.hriguisofiane.workers.dev");
  const origValidUntil = liveRow.expires_at;
  liveRow.expires_at = new Date(Date.now() - 86400000).toISOString();

  const pubExpired = await req("/api/v1/apps/live-now.hriguisofiane.workers.dev", testnetEnv);
  assert.equal(pubExpired.json.app.status, "needs_reverification", "Expired app must report needs_reverification");

  const svgExpiredRes = await worker.fetch(
    new Request("https://proofpass-testnet.hriguisofiane.workers.dev/api/v1/badge/live-now.hriguisofiane.workers.dev.svg"),
    testnetEnv
  );
  const svgExpiredText = await svgExpiredRes.text();
  assert.ok(svgExpiredText.includes("يحتاج إعادة تحقق"), "Expired SVG badge must show يحتاج إعادة تحقق");
  liveRow.expires_at = origValidUntil; // restore
  console.log("PASS 18: Dynamic SVG badge & public verification page (active & expired status)");

  // TEST 19: Client UI (Scan -> Connected Badge Copy -> Public App Verification Page)
  const uiNodes = {
    connectAppUrlInput: { value: "https://live-now.hriguisofiane.workers.dev" },
    connectScanResult: { innerHTML: "", classList: { add() {}, remove() {} } },
    connectStepOwnership: { classList: { add() {}, remove() {} } },
    connectStepDone: { classList: { add() {}, remove() {} } },
    connectedBadgePreview: { innerHTML: "" },
    connectedEmbedCode: { textContent: "" },
    connectedAppsDynamicList: { innerHTML: "", querySelectorAll: () => [] },
    publicAppVerifyCard: { classList: { add() {}, remove() {} } },
    publicAppVerifyBody: { innerHTML: "" },
    toast: { textContent: "", classList: { add() {}, remove() {} } },
  };
  const v62Sandbox = {
    URLSearchParams,
    window: { location: { hostname: "proofpass5029.pinet.com", origin: "https://proofpass5029.pinet.com", search: "" }, addEventListener() {} },
    document: {
      documentElement: { lang: "ar", dir: "rtl" },
      getElementById: (id) => uiNodes[id] || { innerHTML: "", textContent: "", value: "", style: {}, classList: { remove() {}, add() {}, toggle() {} }, addEventListener() {} },
      querySelectorAll: () => [],
      addEventListener() {},
    },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    fetch: workerBackedFetch,
    console,
    setTimeout: uiTimeout,
    clearTimeout,
  };
  vm.createContext(v62Sandbox);
  vm.runInContext(i18nCode, v62Sandbox);
  const hookedV62 = appCode.replace(
    /boot\(\);\s*\}\)\(\);\s*$/,
    "window.__v62 = { runConnectAppScan, openPublicAppVerification, loadConnectedAppsList }; })();"
  );
  vm.runInContext(hookedV62, v62Sandbox);

  await v62Sandbox.window.__v62.runConnectAppScan();
  assert.ok(uiNodes.connectScanResult.innerHTML.includes("نجحت 3 فحوصات تقنية من 3"), "UI scan result must show 3 of 3 technical checks passed");

  await v62Sandbox.window.__v62.openPublicAppVerification("live-now.hriguisofiane.workers.dev");
  assert.ok(uiNodes.publicAppVerifyBody.innerHTML.includes("live-now.hriguisofiane.workers.dev"), "Public verification UI must render domain");
  assert.ok(uiNodes.publicAppVerifyBody.innerHTML.includes("نطاق موثّق"), "Public verification UI must show verified status");

  // Expire and confirm UI shows "يحتاج إعادة تحقق"
  liveRow.expires_at = new Date(Date.now() - 86400000).toISOString();
  await v62Sandbox.window.__v62.openPublicAppVerification("live-now.hriguisofiane.workers.dev");
  assert.ok(uiNodes.publicAppVerifyBody.innerHTML.includes("يحتاج إعادة تحقق"), "Public verification UI must show expired status");
  console.log("PASS 19: Client UI (Connect App scan, public verification page & expiry rendering)");


  // TEST 20: Cross-origin redirect during ownership verification is blocked BEFORE fetching destination
  globalThis.__attackerFetched = false;
  const crossCh = await req("/api/v1/apps/challenge", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { domain: "cross-origin-app.example.com" },
  });
  assert.equal(crossCh.status, 200);
  globalThis.__mockCrossOriginToken = crossCh.json.verificationToken;

  const crossVerify = await req("/api/v1/apps/verify-ownership", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { domain: "cross-origin-app.example.com" },
  });
  assert.equal(crossVerify.status, 403, "Cross-origin redirect must be blocked with 403");
  assert.equal(crossVerify.json.crossOriginRedirect, true);
  assert.equal(globalThis.__attackerFetched, false, "Attacker redirect destination MUST NEVER be fetched!");
  console.log("PASS 20: Cross-origin redirect blocked before fetching destination");

  // TEST 21: Conditional D1 UPDATE races (token refreshed mid-fetch, token expired mid-fetch, delayed challenge after verified)
  // 21a: Token refreshed mid-fetch -> old token rejected, new token stays valid & succeeds!
  const raceCh1 = await req("/api/v1/apps/challenge", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { domain: "race-app.example.com" },
  });
  assert.equal(raceCh1.status, 200);
  const oldToken = raceCh1.json.verificationToken;
  globalThis.__mockRaceToken = oldToken;
  let newToken = null;
  globalThis.__onRaceVerifyFetch = async () => {
    globalThis.__onRaceVerifyFetch = null;
    // Simulate user refreshing the challenge token while verify-ownership is waiting on HTTP fetch
    const raceCh2 = await req("/api/v1/apps/challenge", testnetEnv, {
      method: "POST", headers: sessionHeader, body: { domain: "race-app.example.com" },
    });
    assert.equal(raceCh2.status, 200);
    newToken = raceCh2.json.verificationToken;
    assert.notEqual(newToken, oldToken);
  };
  const staleVerifyRes = await req("/api/v1/apps/verify-ownership", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { domain: "race-app.example.com" },
  });
  assert.equal(staleVerifyRes.status, 409, "Stale token refreshed mid-fetch must be rejected");
  assert.equal(staleVerifyRes.json.tokenRefreshed, true);
  assert.equal(db._state.connectedApps.get("pi-testnet|race-app.example.com").status, "pending_ownership");
  assert.equal(db._state.connectedApps.get("pi-testnet|race-app.example.com").verification_token, newToken);

  // 21b: Token expires mid-fetch -> conditional UPDATE affects 0 rows & returns 410!
  globalThis.__mockRaceToken = newToken;
  globalThis.__onRaceVerifyFetch = async () => {
    globalThis.__onRaceVerifyFetch = null;
    db._state.connectedApps.get("pi-testnet|race-app.example.com").token_expires_at = new Date(Date.now() - 5000).toISOString();
  };
  const midExpireRes = await req("/api/v1/apps/verify-ownership", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { domain: "race-app.example.com" },
  });
  assert.equal(midExpireRes.status, 410, "Token expired mid-fetch must fail conditional UPDATE with 410");
  assert.equal(midExpireRes.json.expired, true);
  assert.equal(db._state.connectedApps.get("pi-testnet|race-app.example.com").status, "pending_ownership");

  // 21c: Delayed challenge request arriving while verification completes MUST NOT revert verified app to pending_ownership
  const raceCh3 = await req("/api/v1/apps/challenge", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { domain: "race-app.example.com" },
  });
  const finalToken = raceCh3.json.verificationToken;
  globalThis.__mockRaceToken = finalToken;

  let releaseDelayedChallenge;
  const delayedChallengeGate = new Promise((r) => { releaseDelayedChallenge = r; });
  let notifyDelayedChallengeInScan;
  const delayedChallengeInScan = new Promise((r) => { notifyDelayedChallengeInScan = r; });
  globalThis.__onRaceScanFetch = async () => {
    globalThis.__onRaceScanFetch = null;
    notifyDelayedChallengeInScan();
    await delayedChallengeGate;
  };

  // Start delayed challenge (pauses during scan BEFORE writing to DB)
  const delayedChPromise = req("/api/v1/apps/challenge", testnetEnv, {
    method: "POST", headers: racerHeader, body: { domain: "race-app.example.com" },
  });
  await delayedChallengeInScan;

  // Meanwhile, owner verifies the domain!
  const finalVerifyOk = await req("/api/v1/apps/verify-ownership", testnetEnv, {
    method: "POST", headers: sessionHeader, body: { domain: "race-app.example.com" },
  });
  assert.equal(finalVerifyOk.status, 200);
  assert.equal(db._state.connectedApps.get("pi-testnet|race-app.example.com").status, "verified");

  // Release delayed challenge -> MUST get 409 and keep status === "verified"!
  releaseDelayedChallenge();
  const delayedChRes = await delayedChPromise;
  assert.equal(delayedChRes.status, 409, "Delayed challenge must NOT revert verified app");
  assert.equal(db._state.connectedApps.get("pi-testnet|race-app.example.com").status, "verified");
  console.log("PASS 21: Conditional D1 UPDATE protects refreshed/expired tokens & verified apps from delayed challenges");

  // TEST 22: Mobile clipboard copy (honest success vs rejected permission vs missing clipboard API, AR & EN)
  function createClipboardSandbox(navigatorObj, lang = "ar") {
    let hidden = true;
    let selected = false;
    const nodes = {
      manualCopyBox: { classList: { add: () => { hidden = true; }, remove: () => { hidden = false; } } },
      manualCopyField: { value: "", readOnly: false, focus() {}, select() { selected = true; }, setSelectionRange() { selected = true; } },
      manualCopyTitle: { textContent: "" },
      toast: { textContent: "", classList: { add() {}, remove() {} } },
    };
    const sb = {
      URLSearchParams,
      navigator: navigatorObj,
      window: { location: { hostname: "proofpass5029.pinet.com", origin: "https://proofpass5029.pinet.com", search: "" }, addEventListener() {} },
      document: {
        documentElement: { lang, dir: lang === "ar" ? "rtl" : "ltr" },
        getElementById: (id) => nodes[id] || { innerHTML: "", textContent: "", value: "", style: {}, classList: { remove() {}, add() {}, toggle() {} }, addEventListener() {} },
        querySelectorAll: () => [],
        addEventListener() {},
      },
      localStorage: { getItem: (k) => (k === "proofpass_lang" ? lang : null), setItem() {}, removeItem() {} },
      fetch: workerBackedFetch,
      console,
      setTimeout: uiTimeout,
      clearTimeout,
    };
    vm.createContext(sb);
    vm.runInContext(i18nCode, sb);
    const hooked = appCode.replace(/boot\(\);\s*\}\)\(\);\s*$/, "window.__clip = { copyText }; })();");
    vm.runInContext(hooked, sb);
    return { sb, nodes, isHidden: () => hidden, wasSelected: () => selected };
  }

  // 22a: Clipboard succeeds -> shows copied toast & keeps manual box hidden
  let writtenVal = null;
  const clipOk = createClipboardSandbox({ clipboard: { writeText: async (v) => { writtenVal = v; } } }, "ar");
  const rOk = await clipOk.sb.window.__clip.copyText("proofpass-verify=abc123");
  assert.equal(rOk.ok, true);
  assert.equal(writtenVal, "proofpass-verify=abc123");
  assert.equal(clipOk.isHidden(), true);
  assert.ok(clipOk.nodes.toast.textContent.includes("نسخ"), "Success toast must show after writeText resolves");

  // 22b: Clipboard permission denied (AR) -> shows manual-copy message & selectable readonly field with full badge HTML
  const clipDenyAr = createClipboardSandbox({ clipboard: { writeText: async () => { throw new Error("NotAllowedError"); } } }, "ar");
  const sampleBadge = '<a href="https://proofpass5029.pinet.com/?app=live-now.hriguisofiane.workers.dev"><img src="https://proofpass-testnet.hriguisofiane.workers.dev/api/v1/badge/live-now.hriguisofiane.workers.dev.svg" alt="✓ نطاق موثّق عبر بروف باس" height="36" /></a>';
  const rDenyAr = await clipDenyAr.sb.window.__clip.copyText(sampleBadge);
  assert.equal(rDenyAr.ok, false);
  assert.equal(rDenyAr.manual, true);
  assert.equal(clipDenyAr.isHidden(), false, "Manual copy box must become visible");
  assert.equal(clipDenyAr.nodes.manualCopyField.readOnly, true);
  assert.equal(clipDenyAr.nodes.manualCopyField.value, sampleBadge);
  assert.equal(clipDenyAr.wasSelected(), true);
  assert.ok(clipDenyAr.nodes.toast.textContent.includes("تعذّر النسخ تلقائيًا"));

  // 22c: Missing navigator.clipboard API (EN) -> shows English manual-copy fallback for verification URL
  const clipMissingEn = createClipboardSandbox({}, "en");
  const verifyLink = "https://proofpass5029.pinet.com/?app=live-now.hriguisofiane.workers.dev";
  const rMissEn = await clipMissingEn.sb.window.__clip.copyText(verifyLink);
  assert.equal(rMissEn.ok, false);
  assert.equal(rMissEn.manual, true);
  assert.equal(clipMissingEn.isHidden(), false);
  assert.equal(clipMissingEn.nodes.manualCopyField.value, verifyLink);
  assert.ok(clipMissingEn.nodes.toast.textContent.includes("Automatic copy failed"));
  console.log("PASS 22: Mobile clipboard copy (honest success, denied fallback AR & missing API fallback EN)");

  // TEST 23: Preserve the scanned HTTPS origin in the client and bind verification to it.
  const customOrigin = "https://custom-port-app.example.test:8443";
  const customHost = "custom-port-app.example.test";
  const portClient = createClientSandbox({}, workerBackedFetch);
  portClient.nodes.connectAppUrlInput = { value: customOrigin };
  const portHooks = portClient.sandbox.window.__hooks;
  portHooks.applyAuthenticatedSession(authOk.json);
  const customScan = await portHooks.runConnectAppScan();
  assert.equal(customScan.appUrl, customOrigin);
  const customChallenge = await portHooks.startDomainOwnershipChallenge();
  assert.equal(customChallenge.ok, true, JSON.stringify(customChallenge));
  assert.equal(customChallenge.verificationUrl, customOrigin + "/.well-known/proofpass-verification.txt");
  globalThis.__mockCustomPortToken = customChallenge.verificationToken;

  // A bare hostname in the verification request identifies the stored challenge.
  assert.equal(customChallenge.domain, customHost);
  const verifiedCustom = await portHooks.verifyDomainOwnershipNow();
  assert.equal(verifiedCustom.ok, true, JSON.stringify(verifiedCustom));
  assert.equal(verifiedCustom.app.appUrl, customOrigin);
  assert.equal(verifiedCustom.app.verified, true);
  console.log("PASS 23: Ownership verification uses the full HTTPS origin saved with its challenge");

  // TEST 24: Same-account Cloudflare Service Binding for live-now.hriguisofiane.workers.dev
  let svcHits = 0;
  const envWithSvc = {
    ...testnetEnv,
    LIVE_NOW_SERVICE: {
      async fetch(urlStr) {
        svcHits += 1;
        const u = String(urlStr);
        if (u === "https://live-now.hriguisofiane.workers.dev/validation-key.txt") {
          return new Response("cd".repeat(32), { status: 200 });
        }
        return new Response('<html><head><title>LIVE NOW</title><script src="https://sdk.minepi.com/pi-sdk.js"></script></head></html>', { status: 200 });
      },
    },
  };
  const svcScan = await req("/api/v1/apps/scan", envWithSvc, {
    method: "POST",
    headers: { "CF-Connecting-IP": "198.51.100.240" },
    body: { url: "https://live-now.hriguisofiane.workers.dev" },
  });
  assert.equal(svcScan.status, 200, JSON.stringify(svcScan.json));
  assert.equal(svcScan.json.checksPassed, 3);
  assert.equal(svcScan.json.appName, "LIVE NOW");
  assert.ok(svcHits >= 2, "Expected LIVE_NOW_SERVICE.fetch to handle same-account requests");
  console.log("PASS 24: Same-account LIVE_NOW_SERVICE binding passes 3/3 technical checks cleanly");

  // 25. v6.3 Dual Ownership (<meta name="proofpass-verify">) fallback + Trust Score +5 bonus + pinetHint
  {
    const metaDb = createMockD1();
    const metaEnv = { ...testnetEnv, DB: metaDb };
    let metaChallengeToken = "";
    const origFetch25 = globalThis.fetch;
    globalThis.fetch = async (url, opts) => {
      const u = String(url);
      if (u.includes("api.minepi.com/v2/me")) {
        return new Response(JSON.stringify({ uid: "uid-meta-dev", username: "MetaDevPi" }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (u.includes("demoapp.pinet.com")) {
        return new Response("<html><head><title>PiNet Wrapper</title></head></html>", { status: 200 });
      }
      if (u === "https://meta-only.example.com/validation-key.txt") {
        return new Response("ab".repeat(32), { status: 200 });
      }
      if (u === "https://meta-only.example.com/.well-known/proofpass-verification.txt") {
        return new Response("Not Found", { status: 404 });
      }
      if (u === "https://meta-only.example.com" || u === "https://meta-only.example.com/") {
        const metaLine = metaChallengeToken ? `<meta content="${metaChallengeToken}" name="proofpass-verify" />` : "";
        return new Response(`<html><head><title>Meta App</title>${metaLine}<script src="https://sdk.minepi.com/pi-sdk.js"></script></head></html>`, { status: 200, headers: { "Content-Type": "text/html" } });
      }
      return origFetch25(url, opts);
    };
    try {
      const pinetScan = await req("/api/v1/apps/scan", metaEnv, {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.241" },
        body: { url: "https://demoapp.pinet.com" },
      });
      assert.equal(pinetScan.status, 200);
      assert.equal(pinetScan.json.pinetHint, true);

      const authRes = await req("/api/auth/pi", metaEnv, {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.242" },
        body: { accessToken: "tok_meta_dev", user: { uid: "uid-meta-dev", username: "MetaDevPi" } },
      });
      assert.equal(authRes.status, 200, JSON.stringify(authRes.json));
      const bearer = authRes.json.sessionToken;

      const chRes = await req("/api/v1/apps/challenge", metaEnv, {
        method: "POST",
        headers: { Authorization: `Bearer ${bearer}`, "CF-Connecting-IP": "198.51.100.242" },
        body: { url: "https://meta-only.example.com" },
      });
      assert.equal(chRes.status, 200, JSON.stringify(chRes.json));
      metaChallengeToken = chRes.json.verificationToken;
      assert.ok(chRes.json.verificationMetaTag.includes(metaChallengeToken), "Challenge must return verificationMetaTag");

      const verRes = await req("/api/v1/apps/verify-ownership", metaEnv, {
        method: "POST",
        headers: { Authorization: `Bearer ${bearer}`, "CF-Connecting-IP": "198.51.100.242" },
        body: { domain: "meta-only.example.com" },
      });
      assert.equal(verRes.status, 200, JSON.stringify(verRes.json));
      assert.equal(verRes.json.verifiedVia, "meta");
      assert.equal(verRes.json.status, "verified");
      const passport = await req("/api/v1/verify/MetaDevPi", metaEnv);
      assert.equal(passport.json.trustScore, 40);
    } finally {
      globalThis.fetch = origFetch25;
    }
  }
  console.log("PASS 25: v6.3 <meta name='proofpass-verify'> fallback & pinetHint work cleanly");

  // 26. v6.3 Cross-origin redirect block on <meta> fallback + UI hooks verification
  {
    const redirDb = createMockD1();
    const redirEnv = { ...testnetEnv, DB: redirDb };
    const origFetch26 = globalThis.fetch;
    globalThis.fetch = async (url, opts) => {
      const u = String(url);
      if (u.includes("api.minepi.com/v2/me")) {
        return new Response(JSON.stringify({ uid: "uid-redir-dev", username: "RedirDevPi" }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (u === "https://redir-meta.example.com/validation-key.txt") {
        return new Response("ef".repeat(32), { status: 200 });
      }
      if (u === "https://redir-meta.example.com") {
        return new Response('<html><head><title>Redir App</title><script src="https://sdk.minepi.com/pi-sdk.js"></script></head></html>', { status: 200 });
      }
      if (u === "https://redir-meta.example.com/.well-known/proofpass-verification.txt") {
        return new Response("Not Found", { status: 404 });
      }
      if (u === "https://redir-meta.example.com/") {
        return new Response("", { status: 302, headers: { Location: "https://evil.example.org/" } });
      }
      return origFetch26(url, opts);
    };
    try {
      const authRes = await req("/api/auth/pi", redirEnv, {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.243" },
        body: { accessToken: "tok_redir_dev", user: { uid: "uid-redir-dev", username: "RedirDevPi" } },
      });
      const bearer = authRes.json.sessionToken;
      const chRes = await req("/api/v1/apps/challenge", redirEnv, {
        method: "POST",
        headers: { Authorization: `Bearer ${bearer}`, "CF-Connecting-IP": "198.51.100.243" },
        body: { url: "https://redir-meta.example.com" },
      });
      assert.equal(chRes.status, 200);
      const verRes = await req("/api/v1/apps/verify-ownership", redirEnv, {
        method: "POST",
        headers: { Authorization: `Bearer ${bearer}`, "CF-Connecting-IP": "198.51.100.243" },
        body: { domain: "redir-meta.example.com" },
      });
      assert.equal(verRes.status, 403, `Expected 403 on cross-origin meta redirect, got ${verRes.status}`);
      assert.equal(verRes.json.crossOriginRedirect, true);
    } finally {
      globalThis.fetch = origFetch26;
    }

    const htmlSrc = fs.readFileSync("web/index.html", "utf8");
    const appSrc = fs.readFileSync("web/app.js", "utf8");
    assert.ok(htmlSrc.includes('id="btnSharePassport"'), "Missing #btnSharePassport");
    assert.ok(htmlSrc.includes('id="ownershipMetaTagBox"'), "Missing #ownershipMetaTagBox");
    assert.ok(htmlSrc.includes('id="btnCopyOwnershipMeta"'), "Missing #btnCopyOwnershipMeta");
    assert.ok(htmlSrc.includes('class="legal-footer"'), "Missing .legal-footer");
    assert.ok(!htmlSrc.includes('data-static-app-key="luxswap"'), "Hardcoded static LuxSwap connected card must be removed");
    assert.ok(!htmlSrc.includes('data-static-app-key="live-now"'), "Hardcoded static LIVE NOW connected card must be removed");
    assert.ok(htmlSrc.includes('<code class="guide-code guide-code-path" dir="ltr">/.well-known/proofpass-verification.txt</code>'), "Guide must show full LTR path");
    assert.ok(htmlSrc.includes('class="score-action-cta"'), "Score actions must use compact CTA layout under +5");
    assert.ok(htmlSrc.includes('class="nav-icon-passport"') && htmlSrc.includes('class="nav-icon-verify"') && htmlSrc.includes('class="nav-icon-ecosystem"'), "Bottom nav must include upgraded SVG icons");
    assert.ok(htmlSrc.includes('data-i18n-placeholder="placeholderConnectUrl"'), "Missing localized app URL placeholder hook");
    assert.ok(appSrc.includes('params.get("connect")'), "Missing ?connect=1 deep-link");
    assert.ok(appSrc.includes('autoSwitchApp') && appSrc.includes('autoSwitchChain'), "Missing auto-detect verify mode");
  }
  console.log("PASS 26: v6.3 cross-origin redirect blocked on <meta> fallback & all UI hooks verified");

  // 27. v6.6.1 LuxSwap pending / verified / expired consistency across /api/v1/apps, /api/v1/apps/mine, and /api/v1/apps/:domain
  {
    const luxDb = createMockD1();
    const luxEnv = { ...testnetEnv, DB: luxDb };
    const luxDomain = "luxswap-mainnet.netlify.app";
    const luxUrl = `https://${luxDomain}`;
    const origFetch27 = globalThis.fetch;
    let luxTok = "";
    globalThis.fetch = async (url, opts) => {
      const u = String(url);
      if (u.includes("api.minepi.com/v2/me")) {
        return new Response(JSON.stringify({ uid: "uid-lux-27", username: "Pepe08087" }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (u === `${luxUrl}/validation-key.txt`) {
        return new Response("ab".repeat(32), { status: 200 });
      }
      if (u === luxUrl || u === `${luxUrl}/`) {
        return new Response('<html><head><title>LuxSwap</title><script src="https://sdk.minepi.com/pi-sdk.js"></script></head></html>', { status: 200, headers: { "Content-Type": "text/html" } });
      }
      if (u === `${luxUrl}/.well-known/proofpass-verification.txt`) {
        return new Response(luxTok || "none", { status: 200, headers: { "Content-Type": "text/plain" } });
      }
      return origFetch27(url, opts);
    };
    try {
      const authRes = await req("/api/auth/pi", luxEnv, {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.244" },
        body: { accessToken: "tok_lux_27" },
      });
      assert.equal(authRes.status, 200);
      const bearer = authRes.json.sessionToken;

      // Pending state
      const chRes = await req("/api/v1/apps/challenge", luxEnv, {
        method: "POST",
        headers: { Authorization: `Bearer ${bearer}`, "CF-Connecting-IP": "198.51.100.244" },
        body: { url: luxUrl },
      });
      assert.equal(chRes.status, 200, JSON.stringify(chRes.json));
      luxTok = chRes.json.verificationToken;

      const listPending = await req("/api/v1/apps", luxEnv, { headers: { "CF-Connecting-IP": "198.51.100.244" } });
      assert.equal(listPending.json.apps.some((a) => a.domain === luxDomain), false, "Pending LuxSwap must NOT appear in connected apps list");
      const pubPending = await req(`/api/v1/apps/${luxDomain}`, luxEnv, { headers: { "CF-Connecting-IP": "198.51.100.244" } });
      assert.equal(pubPending.json.app.status, "pending_ownership");
      const minePending = await req("/api/v1/apps/mine", luxEnv, { headers: { Authorization: `Bearer ${bearer}`, "CF-Connecting-IP": "198.51.100.244" } });
      assert.equal(minePending.json.apps.find((a) => a.domain === luxDomain)?.status, "pending_ownership");

      // Verified (active) state
      const verRes = await req("/api/v1/apps/verify-ownership", luxEnv, {
        method: "POST",
        headers: { Authorization: `Bearer ${bearer}`, "CF-Connecting-IP": "198.51.100.244" },
        body: { domain: luxDomain },
      });
      assert.equal(verRes.status, 200, JSON.stringify(verRes.json));
      const listVerified = await req("/api/v1/apps", luxEnv, { headers: { "CF-Connecting-IP": "198.51.100.244" } });
      assert.equal(listVerified.json.apps.some((a) => a.domain === luxDomain && a.status === "verified"), true, "Verified LuxSwap must appear in connected apps list");
      const pubVerified = await req(`/api/v1/apps/${luxDomain}`, luxEnv, { headers: { "CF-Connecting-IP": "198.51.100.244" } });
      assert.equal(pubVerified.json.app.status, "verified");

      // Expired state
      for (const row of luxDb._state.connectedApps.values()) {
        if (row.domain === luxDomain) row.expires_at = new Date(Date.now() - 86400_000).toISOString();
      }
      const listExpired = await req("/api/v1/apps", luxEnv, { headers: { "CF-Connecting-IP": "198.51.100.244" } });
      assert.equal(listExpired.json.apps.some((a) => a.domain === luxDomain), false, "Expired LuxSwap must NOT appear in connected apps list");
      const pubExpired = await req(`/api/v1/apps/${luxDomain}`, luxEnv, { headers: { "CF-Connecting-IP": "198.51.100.244" } });
      assert.equal(pubExpired.json.app.status, "needs_reverification");
      const mineExpired = await req("/api/v1/apps/mine", luxEnv, { headers: { Authorization: `Bearer ${bearer}`, "CF-Connecting-IP": "198.51.100.244" } });
      assert.equal(mineExpired.json.apps.find((a) => a.domain === luxDomain)?.status, "needs_reverification");
    } finally {
      globalThis.fetch = origFetch27;
    }
  }
  console.log("PASS 27: LuxSwap pending, verified & expired states stay consistent across public list, My Apps & verification page");

  // 28. v6.6.3 Restored browser session auto-authenticates Pi SDK before Pi.createPayment (and isolates Arabic @username)
  {
    const ssStorage = {
      "proofpass_session_v1:pi-testnet": JSON.stringify({
        sessionToken: acct2Auth.json.sessionToken,
        piUid: "uid-acct-2",
        savedAt: Date.now(),
      }),
    };
    const callOrder = [];
    let authCalls = 0;
    let createCalls = 0;
    let sdkAuthed = false;
    let lastCallbacks = null;

    const restoreClient = createClientSandbox({}, workerBackedFetch, ssStorage);
    restoreClient.sandbox.window.Pi = {
      init() {},
      async authenticate(scopes, onIncomplete) {
        assert.deepEqual(Array.from(scopes), ["username", "payments"]);
        assert.equal(typeof onIncomplete, "function");
        authCalls += 1;
        sdkAuthed = true;
        callOrder.push("authenticate");
        return { accessToken: "valid_token_acct2" };
      },
      createPayment(paymentData, callbacks) {
        if (!sdkAuthed) {
          throw new Error("Cannot create a payment without calling the authenticate method first");
        }
        createCalls += 1;
        callOrder.push("createPayment");
        lastCallbacks = callbacks;
      },
    };

    await restoreClient.sandbox.window.__hooks.initPiSdk();
    const restored = await restoreClient.sandbox.window.__hooks.restoreSavedSession();
    assert.equal(restored, true, "Saved sessionStorage token must restore passport");
    assert.equal(restoreClient.sandbox.window.__hooks.state.authenticated, true);
    assert.equal(restoreClient.sandbox.window.__hooks.state.piSdkAuthed, false, "Restored session has not yet called Pi.authenticate");
    assert.ok(
      restoreClient.nodes.toast.textContent.includes("\u2066@AccountTwo\u2069"),
      `Arabic restored-session toast must isolate @username LTR, got: ${restoreClient.nodes.toast.textContent}`
    );

    await restoreClient.sandbox.window.__hooks.startVerificationPayment();
    assert.equal(authCalls, 1, "Must call Pi.authenticate once before first createPayment after restore");
    assert.equal(createCalls, 1, "Must proceed to Pi.createPayment immediately after Pi.authenticate");
    assert.deepEqual(callOrder, ["authenticate", "createPayment"]);
    assert.equal(restoreClient.sandbox.window.__hooks.state.piSdkAuthed, true);

    // Cancel first payment and trigger a second payment in the same page load -> must NOT re-authenticate
    lastCallbacks.onCancel("pay-cancel-28");
    await restoreClient.sandbox.window.__hooks.startVerificationPayment();
    assert.equal(authCalls, 1, "Must NOT re-call Pi.authenticate when already authenticated in this page load");
    assert.equal(createCalls, 2, "Second payment click must call Pi.createPayment directly");
  }
  console.log("PASS 28: Restored session auto-authenticates Pi SDK before Pi.createPayment & isolates Arabic @username");

  // 29. v6.6.4 Stale restoreSavedSession for Account A (delayed 200 OK and delayed 401) must NEVER overwrite Account B
  {
    // 29a: Delayed 200 OK for Account A arrives AFTER Account B signs in
    let releaseA200;
    const gateA200 = new Promise((r) => { releaseA200 = r; });
    const ss29a = {
      "proofpass_session_v1:pi-testnet": JSON.stringify({
        sessionToken: acct1Auth.json.sessionToken,
        piUid: "uid-acct-1",
        savedAt: Date.now(),
      }),
    };
    const client29a = createClientSandbox({}, async (path, opts = {}) => {
      const authHdr = (opts.headers && (opts.headers.Authorization || opts.headers.authorization)) || "";
      if (path === "/api/v1/me/passport" && authHdr.includes(acct1Auth.json.sessionToken)) {
        await gateA200;
      }
      return workerBackedFetch(path, opts);
    }, ss29a);

    const pendingRestoreA = client29a.sandbox.window.__hooks.restoreSavedSession();
    // User logs in as Account B before Account A's restore responds
    client29a.sandbox.window.__hooks.applyAuthenticatedSession(acct2Auth.json);
    client29a.nodes.toast.textContent = "B_TOAST_INTACT";

    // Now release delayed 200 OK for Account A
    releaseA200();
    const restoreResultA = await pendingRestoreA;
    assert.equal(restoreResultA, false, "Stale 200 restore for A must be ignored");
    assert.equal(client29a.sandbox.window.__hooks.state.passport.username, "AccountTwo", "Passport must stay Account B");
    assert.equal(client29a.sandbox.window.__hooks.state.sessionToken, acct2Auth.json.sessionToken, "Session token must stay Account B");
    assert.equal(client29a.sandbox.window.__hooks.state.piUid, "uid-acct-2", "piUid must stay Account B");
    assert.equal(JSON.parse(ss29a["proofpass_session_v1:pi-testnet"]).sessionToken, acct2Auth.json.sessionToken, "sessionStorage must stay Account B");
    assert.equal(client29a.nodes.toast.textContent, "B_TOAST_INTACT", "Stale restore must not overwrite UI toast");

    // 29b: Delayed 401 for Account A arrives AFTER Account B signs in -> must NOT clear Account B's saved session
    let releaseA401;
    const gateA401 = new Promise((r) => { releaseA401 = r; });
    const ss29b = {
      "proofpass_session_v1:pi-testnet": JSON.stringify({
        sessionToken: "expired_token_A",
        piUid: "uid-acct-1",
        savedAt: Date.now(),
      }),
    };
    const client29b = createClientSandbox({}, async (path, opts = {}) => {
      const authHdr = (opts.headers && (opts.headers.Authorization || opts.headers.authorization)) || "";
      if (path === "/api/v1/me/passport" && authHdr.includes("expired_token_A")) {
        await gateA401;
        return new Response(JSON.stringify({ ok: false, error: "Unauthorized" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      return workerBackedFetch(path, opts);
    }, ss29b);

    const pendingRestoreA401 = client29b.sandbox.window.__hooks.restoreSavedSession();
    client29b.sandbox.window.__hooks.applyAuthenticatedSession(acct2Auth.json);
    releaseA401();
    const resA401 = await pendingRestoreA401;
    assert.equal(resA401, false, "Stale 401 restore for A must be ignored");
    assert.equal(client29b.sandbox.window.__hooks.state.passport.username, "AccountTwo", "Passport must stay Account B after stale 401");
    assert.ok(ss29b["proofpass_session_v1:pi-testnet"], "Stale 401 for A must NEVER clear Account B from sessionStorage");
    assert.equal(JSON.parse(ss29b["proofpass_session_v1:pi-testnet"]).sessionToken, acct2Auth.json.sessionToken);
  }
  console.log("PASS 29: Stale restoreSavedSession for Account A (both 200 OK & 401) never overwrites or clears Account B");

  // 30. v6.6.4 Expired current session clears storage, and restored pending payment resumes without new payment or duplicate stamp
  {
    // 30a: Expired current session (401) with no newer login clears sessionStorage and stays unauthenticated
    const ssExpired = {
      "proofpass_session_v1:pi-testnet": JSON.stringify({
        sessionToken: "expired_only_session",
        piUid: "uid-expired",
        savedAt: Date.now(),
      }),
    };
    const expiredClient = createClientSandbox({}, async (path) => {
      if (path === "/api/v1/me/passport") {
        return new Response(JSON.stringify({ ok: false, error: "Session expired" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      return workerBackedFetch(path);
    }, ssExpired);
    const expiredOk = await expiredClient.sandbox.window.__hooks.restoreSavedSession();
    assert.equal(expiredOk, false);
    assert.equal(expiredClient.sandbox.window.__hooks.state.authenticated, false);
    assert.equal(ssExpired["proofpass_session_v1:pi-testnet"], undefined, "Expired current session must be cleared from sessionStorage");

    // 30b: Restored session with a pending payment in D1 blocks duplicate createPayment & resumes to issue exactly 1 stamp
    const PEND30_TXID = "9".repeat(64);
    mockPayments.set("pay-acct2-pending-30", {
      identifier: "pay-acct2-pending-30", user_uid: "uid-acct-2", amount: 0.1,
      direction: "user_to_app", network: "pi-testnet", metadata: { type: "identity_verify" },
      transaction: { txid: PEND30_TXID }, status: {}, _unverifiedTx: true,
    });
    const seed30 = await req("/api/payments/complete", testnetEnv, {
      method: "POST",
      headers: { Authorization: `Bearer ${acct2Auth.json.sessionToken}` },
      body: { paymentId: "pay-acct2-pending-30", txid: PEND30_TXID },
    });
    assert.equal(seed30.status, 202, "Seeded pending payment must be held as 202 pending_verification");
    const credsBefore30 = db._state.credentials.filter((c) => c.username === "AccountTwo").length;

    const ssPending = {
      "proofpass_session_v1:pi-testnet": JSON.stringify({
        sessionToken: acct2Auth.json.sessionToken,
        piUid: "uid-acct-2",
        savedAt: Date.now(),
      }),
    };
    let createPaymentCalled = 0;
    const pendingClient = createClientSandbox({}, workerBackedFetch, ssPending);
    pendingClient.sandbox.window.Pi = {
      init() {},
      async authenticate() {
        return { accessToken: "valid_token_acct2" };
      },
      createPayment() {
        createPaymentCalled += 1;
      },
    };
    await pendingClient.sandbox.window.__hooks.initPiSdk();
    const restoredPending = await pendingClient.sandbox.window.__hooks.restoreSavedSession();
    assert.equal(restoredPending, true);
    assert.equal(pendingClient.sandbox.window.__hooks.state.pendingVerificationPayment?.paymentId, "pay-acct2-pending-30");

    // Clicking startVerificationPayment must NOT create a duplicate Pi payment while pending exists
    await pendingClient.sandbox.window.__hooks.startVerificationPayment();
    assert.equal(createPaymentCalled, 0, "Must NOT create a new Pi payment when a pending payment is active");

    // Now confirm tx on Horizon and resume -> must issue exactly 1 credential (no duplicate even if resumed twice)
    mockPayments.get("pay-acct2-pending-30")._unverifiedTx = false;
    mockPayments.get("pay-acct2-pending-30").status.transaction_verified = true;
    await pendingClient.sandbox.window.__hooks.resumePendingVerification();
    await pendingClient.sandbox.window.__hooks.resumePendingVerification();
    const credsAfter30 = db._state.credentials.filter((c) => c.username === "AccountTwo").length;
    assert.equal(credsAfter30, credsBefore30 + 1, "Resuming pending payment must issue exactly 1 stamp with no duplicates");
    assert.equal(pendingClient.sandbox.window.__hooks.state.pendingVerificationPayment, null, "Pending state cleared after settlement");
  }
  console.log("PASS 30: Expired session clears storage cleanly & restored pending payment blocks duplicate createPayment");


  // TEST 31 (v6.6.7): Sub-path URL scanning, same-origin JS bundle Pi SDK detection, cross-origin script blocking, and pinetHint UI
  {
    const origFetch31 = globalThis.fetch;
    let crossOriginScriptFetched = false;
    globalThis.fetch = async (url, opts) => {
      const u = String(url);
      if (u === "https://mobileworld.onlypi.me/app") {
        return new Response(
          '<!doctype html><html><head><title>Mobile World</title></head><body><div id="root"></div><script src="/assets/app.bundle.js"></script></body></html>',
          { status: 200, headers: { "Content-Type": "text/html" } }
        );
      }
      if (u === "https://mobileworld.onlypi.me/assets/app.bundle.js") {
        return new Response(
          'window.addEventListener("load",()=>{ window.Pi.init({ version: "2.0" }); });',
          { status: 200, headers: { "Content-Type": "application/javascript" } }
        );
      }
      if (u === "https://mobileworld.onlypi.me/validation-key.txt") {
        return new Response("ab".repeat(32), { status: 200, headers: { "Content-Type": "text/plain" } });
      }
      if (u === "https://cross-script.example.com" || u === "https://cross-script.example.com/") {
        return new Response(
          '<html><head><title>Cross Script</title><script src="https://evil-cdn.other.com/fake-pi.js"></script></head></html>',
          { status: 200, headers: { "Content-Type": "text/html" } }
        );
      }
      if (u === "https://evil-cdn.other.com/fake-pi.js") {
        crossOriginScriptFetched = true;
        return new Response('Pi.init({ version: "2.0" });', { status: 200 });
      }
      if (u === "https://cross-script.example.com/validation-key.txt") {
        return new Response("Not Found", { status: 404 });
      }
      if (u === "https://mobileworld9290.pinet.com" || u === "https://mobileworld9290.pinet.com/") {
        return new Response('<html><head><title>PiNet</title></head><body>wrapper</body></html>', { status: 200 });
      }
      if (u === "https://mobileworld9290.pinet.com/validation-key.txt") {
        return new Response("Not Found", { status: 404 });
      }
      return origFetch31(url, opts);
    };
    try {
      const subAudit = await req("/api/v1/audit-app", testnetEnv, {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.251" },
        body: { url: "https://mobileworld.onlypi.me/app" },
      });
      assert.equal(subAudit.status, 200, JSON.stringify(subAudit.json));
      assert.equal(subAudit.json.piSdkOk, true, "Must detect Pi.init in same-origin JS bundle on sub-path");
      assert.equal(subAudit.json.validationKeyOk, true, "Must still check validation-key.txt at origin root");
      assert.equal(subAudit.json.trustScore, 100);
      assert.equal(subAudit.json.pinetHint, false);

      const subScan = await req("/api/v1/apps/scan", testnetEnv, {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.252" },
        body: { url: "https://mobileworld.onlypi.me/app" },
      });
      assert.equal(subScan.status, 200, JSON.stringify(subScan.json));
      assert.equal(subScan.json.piSdkOk, true, "apps/scan must detect Pi SDK in same-origin JS bundle on sub-path");
      assert.equal(subScan.json.validationKeyOk, true);
      assert.equal(subScan.json.checksPassed, 3);
      assert.equal(subScan.json.allChecksPassed, true);

      const crossAudit = await req("/api/v1/audit-app", testnetEnv, {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.253" },
        body: { url: "https://cross-script.example.com" },
      });
      assert.equal(crossAudit.status, 200);
      assert.equal(crossOriginScriptFetched, false, "Must NEVER fetch cross-origin script URLs");
      assert.equal(crossAudit.json.piSdkOk, false);

      const pinetAudit = await req("/api/v1/audit-app", testnetEnv, {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.254" },
        body: { url: "https://mobileworld9290.pinet.com" },
      });
      assert.equal(pinetAudit.status, 200);
      assert.equal(pinetAudit.json.pinetHint, true, "Non-registry *.pinet.com failing checks must set pinetHint: true");
      assert.equal(pinetAudit.json.trustScore, 45);

      // Verify renderAppAuditResult renders pill-warn + pinet-hint-box + colored marks
      const area31 = { innerHTML: "" };
      const ui31 = createClientSandbox({}, workerBackedFetch);
      ui31.sandbox.window.__hooks.renderAppAuditResult(pinetAudit.json, area31);
      assert.ok(area31.innerHTML.includes("pill-warn"), "Score < 75 must render amber pill-warn");
      assert.ok(area31.innerHTML.includes("pinet-hint-box"), "pinetHint must render warning box in Verify tab");
      assert.ok(area31.innerHTML.includes("audit-mark-ok") && area31.innerHTML.includes("audit-mark-pinet"));

      const area31Ok = { innerHTML: "" };
      ui31.sandbox.window.__hooks.renderAppAuditResult(subAudit.json, area31Ok);
      assert.ok(area31Ok.innerHTML.includes("pill-net"), "Score 100 must render emerald pill-net");
      assert.ok(!area31Ok.innerHTML.includes("pinet-hint-box"), "Non-pinet passing app must not render pinet-hint-box");
    } finally {
      globalThis.fetch = origFetch31;
    }
  }
  console.log("PASS 31: Sub-path & same-origin JS bundle Pi SDK detection, cross-origin script blocking & pinetHint UI");


  // TEST 32 (v6.6.11): PiNet wrapper limited-scan UI + verified developer PiNet domain linking & anti-spoofing
  {
    // 32a: Unlinked *.pinet.com returns pinetWrapperLimited=true & visitor-friendly UI (no scary red ✕)
    const origFetch32 = globalThis.fetch;
    globalThis.fetch = async (url, opts) => {
      const u = String(url);
      if (u === "https://mobileworld9290.pinet.com" || u === "https://mobileworld9290.pinet.com/") {
        return new Response("<html><head><title>PiNet</title></head><body>wrapper</body></html>", { status: 200 });
      }
      if (u === "https://mobileworld9290.pinet.com/validation-key.txt") {
        return new Response("Not Found", { status: 404 });
      }
      return origFetch32(url, opts);
    };
    try {
      const unlinkedPinet = await req("/api/v1/audit-app", testnetEnv, {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.255" },
        body: { url: "https://mobileworld9290.pinet.com" },
      });
      assert.equal(unlinkedPinet.status, 200);
      assert.equal(unlinkedPinet.json.pinetWrapperLimited, true);
      assert.equal(unlinkedPinet.json.linkedDomain, null);

      const area32a = { innerHTML: "" };
      const ui32 = createClientSandbox({}, workerBackedFetch);
      ui32.sandbox.window.__hooks.renderAppAuditResult(unlinkedPinet.json, area32a);
      assert.ok(area32a.innerHTML.includes("بوابة PiNet"), "Unlinked *.pinet.com must show PiNet Gateway pill");
      assert.ok(area32a.innerHTML.includes("audit-mark-pinet"), "Unlinked *.pinet.com must show amber hidden label");
      assert.ok(!area32a.innerHTML.includes("audit-mark-fail"), "Unlinked *.pinet.com must not show harsh red fail marks");

      // 32b: Verified owner links mobileworld9290.pinet.com to their verified app (mobileworld.onlypi.me)
      db._state.connectedApps.set("pi-testnet|mobileworld.onlypi.me", {
        id: "app-mw-32",
        domain: "mobileworld.onlypi.me",
        network: "pi-testnet",
        app_name: "Mobile World",
        app_url: "https://mobileworld.onlypi.me",
        owner_username: "AccountOne",
        owner_pi_uid: "uid-acct-1",
        status: "verified",
        verified_at: new Date().toISOString(),
        expires_at: new Date(Date.now() + 86400000).toISOString(),
        https_ok: 1, validation_key_ok: 1, pi_sdk_ok: 1, checks_passed: 3, trust_score: 100,
        pinet_domain: null,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      });
      const linkBad = await req("/api/v1/apps/pinet-link", testnetEnv, {
        method: "POST",
        headers: { Authorization: `Bearer ${acct1Auth.json.sessionToken}` },
        body: { domain: "mobileworld.onlypi.me", pinetUrl: "https://not-pinet.example.com" },
      });
      assert.equal(linkBad.status, 400, "Non-pinet.com URL must be rejected");

      const linkOk = await req("/api/v1/apps/pinet-link", testnetEnv, {
        method: "POST",
        headers: { Authorization: `Bearer ${acct1Auth.json.sessionToken}` },
        body: { domain: "mobileworld.onlypi.me", pinetUrl: "https://mobileworld9290.pinet.com" },
      });
      assert.equal(linkOk.status, 200, JSON.stringify(linkOk.json));
      assert.equal(linkOk.json.pinetDomain, "mobileworld9290.pinet.com");
      assert.equal(linkOk.json.app.pinetDomain, "mobileworld9290.pinet.com");

      // 32c: Scanning mobileworld9290.pinet.com now resolves automatically to the linked verified app (100/100)!
      const linkedAudit = await req("/api/v1/audit-app", testnetEnv, {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.250" },
        body: { url: "https://mobileworld9290.pinet.com" },
      });
      assert.equal(linkedAudit.status, 200);
      assert.equal(linkedAudit.json.pinetWrapperLimited, false);
      assert.equal(linkedAudit.json.linkedDomain, "mobileworld.onlypi.me");
      assert.equal(linkedAudit.json.linkedOwner, "AccountOne");
      assert.equal(linkedAudit.json.pinetSelfDeclared, true);
      assert.equal(linkedAudit.json.trustScore, 100);

      const area32c = { innerHTML: "" };
      ui32.sandbox.window.__hooks.renderAppAuditResult(linkedAudit.json, area32c);
      assert.ok(area32c.innerHTML.includes("pill-net"), "Linked verified *.pinet.com must show emerald pill-net");
      assert.ok(area32c.innerHTML.includes("mobileworld.onlypi.me"), "Must display linked verified origin domain");
      assert.ok(area32c.innerHTML.includes("@AccountOne"), "Must display linked verified owner username");
      assert.ok(area32c.innerHTML.includes("pinet-declared-note"), "Must display self-declared transparency note");
      assert.ok(!area32c.innerHTML.includes("pinet-hint-box"), "Linked verified *.pinet.com must not show limited-scan warning");

      // 32d: Another verified app cannot steal/spoof an already-linked PiNet URL (409 Conflict)
      db._state.connectedApps.set("pi-testnet|other-verified.example.com", {
        id: "app-other-32",
        domain: "other-verified.example.com",
        network: "pi-testnet",
        app_name: "Other App",
        app_url: "https://other-verified.example.com",
        owner_username: "AccountTwo",
        owner_pi_uid: "uid-acct-2",
        status: "verified",
        verified_at: new Date().toISOString(),
        expires_at: new Date(Date.now() + 86400000).toISOString(),
        https_ok: 1, validation_key_ok: 1, pi_sdk_ok: 1, checks_passed: 3, trust_score: 100,
        pinet_domain: null,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      });
      const linkSpoof = await req("/api/v1/apps/pinet-link", testnetEnv, {
        method: "POST",
        headers: { Authorization: `Bearer ${acct2Auth.json.sessionToken}` },
        body: { domain: "other-verified.example.com", pinetUrl: "https://mobileworld9290.pinet.com" },
      });
      assert.equal(linkSpoof.status, 409, "Must reject duplicate PiNet URL already linked to another verified app");
    } finally {
      globalThis.fetch = origFetch32;
    }
  }
  console.log("PASS 32: PiNet wrapper limited-scan UI, verified PiNet URL linking & anti-spoofing");

  console.log("\nALL 32 SECURITY, OWNERSHIP & UI TEST SUITES PASSED!");
}

runTests().catch((err) => {
  console.error("TEST FAILED:", err);
  process.exit(1);
});

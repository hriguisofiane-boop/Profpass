import { webcrypto } from "node:crypto";
if (!globalThis.crypto) globalThis.crypto = webcrypto;
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import worker from "../worker/index.js";

// Lightweight transactional in-memory D1 mock supporting ProofPass SQL queries & UNIQUE constraints
function createMockD1() {
  const state = {
    passports: new Map(), // key: lower(username)
    credentials: [],      // array of rows
    settlements: new Map(), // key: payment_id
    settlementTxids: new Set(),
    audits: new Map(),
    pendingPayments: new Map(),
  };

  function execOne(sql, args, s) {
    const q = sql.replace(/\s+/g, " ").trim();

    if (/^CREATE TABLE|^ALTER TABLE/i.test(q)) return { success: true };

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
      const [pi_uid, trust_score, txid, ledger_number, payment_id, amount_pi, proof_hash, pq_hash_sha512, updated_at, username] = args;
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

async function req(path, env, { method = "GET", body = null, headers = {} } = {}) {
  const init = { method, headers: { "CF-Connecting-IP": "203.0.113.10", ...headers } };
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
    direction: "user_to_app", network: "Pi Testnet", metadata: { type: "identity_verify" },
    transaction: { txid: MOCK_TXID }, status: {},
  });
  assert.equal((await req("/api/payments/approve", testnetEnv, { method: "POST", headers: sessionHeader, body: { paymentId: "pay-wrong-uid" } })).status, 403);

  mockPayments.set("pay-wrong-amt", {
    identifier: "pay-wrong-amt", user_uid: "uid-alice-123", amount: 0.001,
    direction: "user_to_app", network: "Pi Testnet", metadata: { type: "identity_verify" },
    transaction: { txid: MOCK_TXID }, status: {},
  });
  assert.equal((await req("/api/payments/approve", testnetEnv, { method: "POST", headers: sessionHeader, body: { paymentId: "pay-wrong-amt" } })).status, 400);

  mockPayments.set("pay-wrong-dir", {
    identifier: "pay-wrong-dir", user_uid: "uid-alice-123", amount: 0.1,
    direction: "app_to_user", network: "Pi Testnet", metadata: { type: "identity_verify" },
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
    direction: "user_to_app", network: "Pi Testnet", metadata: { type: "identity_verify" },
    transaction: { txid: MOCK_TXID }, status: {},
  });
  assert.equal((await req("/api/payments/approve", testnetEnv, { method: "POST", headers: sessionHeader, body: { paymentId: "pay-valid-1" } })).status, 200);
  assert.equal((await req("/api/payments/complete", testnetEnv, { method: "POST", headers: sessionHeader, body: { paymentId: "pay-valid-1", txid: "c".repeat(64) } })).status, 400);
  console.log("PASS 3: Payment approve/complete validation (uid, amount, direction, network, txid)");

  // TEST 4: Unconfirmed Pi transaction & explicit Horizon conflict return 202 pending_verification
  mockPayments.set("pay-unverified", {
    identifier: "pay-unverified", user_uid: "uid-alice-123", amount: 0.1,
    direction: "user_to_app", network: "Pi Testnet", metadata: { type: "identity_verify" },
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
    direction: "user_to_app", network: "Pi Testnet", metadata: { type: "identity_verify" },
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
    direction: "user_to_app", network: "Pi Testnet", metadata: { type: "identity_verify" },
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

  const accumulatedPi = 0.1 + 0.1 + 0.1;
  db._state.passports.set("precisionpioneer", {
    ...db._state.passports.get("legacyuser"),
    username: "PrecisionPioneer",
    passport_id: "PP-2468-PI",
    amount_pi: accumulatedPi,
  });
  const precision = await req("/api/v1/verify/PrecisionPioneer", mainnetEnv, {
    headers: { "CF-Connecting-IP": "203.0.113.11" },
  });
  assert.equal(precision.status, 200);
  assert.equal(precision.json.amountPi, 0.3);
  assert.equal(db._state.passports.get("precisionpioneer").amount_pi, accumulatedPi);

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
  console.log("PASS 8: Config, amount precision, legacy preservation, unregistered lookup & HMAC attestation");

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
  assert.ok(i18nCode.includes("بصمة إثبات · SHA-512"));
  assert.ok(!appCode.includes("phase2SorobanReady: true"), "phase2SorobanReady must NEVER be true");
  assert.ok(appCode.includes("apiConnectionError"), "Offline API preview must use apiConnectionError");
  assert.ok(appCode.includes("data.audit || (data.appName ? data : null)"), "renderAppAuditResult must support data.audit and flat fallback");
  assert.ok(appCode.includes("state.pendingIncompletePayment = { paymentId: payment.identifier, txid }"));

  // Execute renderAppAuditResult & tryLiveApi failure inside minimal DOM sandbox
  const domNodes = {
    verifyResultBox: { innerHTML: "", classList: { remove() {}, add() {} } },
    apiJsonPreview: { textContent: "" },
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
    setTimeout,
    clearTimeout,
  };
  vm.createContext(uiCtx);
  vm.runInContext(i18nCode, uiCtx);
  const hookedAppCode = appCode.replace(/boot\(\);\s*\}\)\(\);\s*$/, "window.__testHooks = { renderAppAuditResult, tryLiveApi }; })();");
  vm.runInContext(hookedAppCode, uiCtx);
  uiCtx.window.__testHooks.renderAppAuditResult(auditRes.json, domNodes.verifyResultBox);
  assert.ok(domNodes.verifyResultBox.innerHTML.includes("ProofPass"), "App Audit UI must render app name");
  assert.ok(domNodes.verifyResultBox.innerHTML.includes("/ 100"), "App Audit UI must render trust score");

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
    direction: "user_to_app", network: "Pi Testnet", metadata: { type: "identity_verify" },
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
  function createClientSandbox(storageObj, fetchImpl) {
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
      fetch: fetchImpl,
      console,
      setTimeout,
      clearTimeout,
    };
    vm.createContext(sandbox);
    vm.runInContext(i18nCode, sandbox);
    const hooked = appCode.replace(
      /boot\(\);\s*\}\)\(\);\s*$/,
      "window.__hooks = { state, renderPassport, applyAuthenticatedSession, restorePendingPaymentsAfterLogin, submitPaymentCompletion, resumePendingVerification, startVerificationPayment }; })();"
    );
    vm.runInContext(hooked, sandbox);
    return { sandbox, nodes };
  }

  const workerBackedFetch = async (path, opts = {}) => {
    const res = await worker.fetch(new Request(`https://proofpass-testnet.hriguisofiane.workers.dev${path}`, {
      method: opts.method || "GET",
      headers: { "CF-Connecting-IP": "203.0.113.10", ...(opts.headers || {}) },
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
    direction: "user_to_app", network: "Pi Testnet", metadata: { type: "identity_verify" },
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
    direction: "user_to_app", network: "Pi Testnet", metadata: { type: "identity_verify" },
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
    direction: "user_to_app", network: "Pi Testnet", metadata: { type: "identity_verify" },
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
    direction: "user_to_app", network: "Pi Testnet", metadata: { type: "identity_verify" },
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

  console.log("\nALL 15 V6 SECURITY, RESUME & SESSION-ISOLATION TEST SUITES PASSED!");
}

runTests().catch((err) => {
  console.error("TEST FAILED:", err);
  process.exit(1);
});

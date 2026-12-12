import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import worker from "../worker/index.js";

const sqlite = new DatabaseSync(":memory:");
const DB = {
  prepare(sql) {
    const statement = (args = []) => ({
      bind: (...params) => statement(params),
      async first() { return sqlite.prepare(sql).get(...args) ?? null; },
      async all() { return { results: sqlite.prepare(sql).all(...args) }; },
      async run() { return { meta: sqlite.prepare(sql).run(...args) }; },
    });
    return statement();
  },
  async batch(statements) {
    sqlite.exec("BEGIN");
    try {
      const pending = statements.map((stmt) => stmt.run());
      const results = await Promise.all(pending);
      sqlite.exec("COMMIT");
      return results;
    } catch (error) {
      sqlite.exec("ROLLBACK");
      throw error;
    }
  },
};

const env = {
  DB,
  PI_NETWORK: "testnet",
  PI_API_KEY: "local-test-key",
  PROOFPASS_ATTESTATION_SECRET: "local-test-attestation-secret",
};
const net = "pi-testnet";
const owner = { uid: "owner-uid", username: "OwnerPi" };
const peer = { uid: "peer-uid", username: "PeerPi" };
const now = new Date().toISOString();
const expired = new Date(Date.now() - 60_000).toISOString();
const active = new Date(Date.now() + 86_400_000).toISOString();
const accounts = new Map([["owner", owner], ["peer", peer]]);
const payments = new Map();
const apps = new Map();
const sdk = '<script src="https://sdk.minepi.com/pi-sdk.js"></script>';
const verificationFile = "/.well-known/proofpass-verification.txt";
const listedNode = "GADAUFUCSACYLEUEM2GHQ7YPHQHF75QL36RVZXW54YIXYM7V5JR2MC4O";
const unlistedNode = "GBUNHVEBRHOFI2SKWSVE3QLNWLFV4BP35GBMS37UPRORL53XCDJUJHER";
let rankingRequests = 0;
let rankingMaintenance = false;
const originalFetch = globalThis.fetch;

function home(head = "", body = "") {
  return `<!DOCTYPE html><html><head><title>Demo app</title>${sdk}${head}</head><body>${body}</body></html>`;
}

function makeApp(domain) {
  const app = { domain, html: home(), proof: null, contentType: "text/html" };
  apps.set(domain, app);
  return app;
}

globalThis.fetch = async (input, options = {}) => {
  const url = new URL(input);
  if (url.origin === "https://socialchain.app") {
    assert.equal(url.pathname, "/block_explorer/mainnet_node_ranking_by_public_key");
    assert.equal(options.redirect, "error");
    rankingRequests += 1;
    const key = url.searchParams.get("public_key");
    if (rankingMaintenance) return Response.json({ error: "Temporary failure" }, { status: 503 });
    return key === listedNode
      ? Response.json({ public_key: key, ranking: 2, last_active_date: now })
      : Response.json({ error: "Public key not found in ranking" }, { status: 404 });
  }
  if (url.origin === "https://api.minepi.com" && url.pathname === "/v2/me") {
    const user = accounts.get(options.headers.Authorization.replace(/^Bearer /, ""));
    return user ? Response.json(user) : new Response(null, { status: 401 });
  }
  if (url.origin === "https://api.minepi.com" && url.pathname.startsWith("/v2/payments/")) {
    const [, , , id] = url.pathname.split("/");
    return payments.has(id) ? Response.json(payments.get(id)) : new Response(null, { status: 404 });
  }
  if (url.hostname === "api.testnet.minepi.com" && url.pathname.startsWith("/transactions/")) {
    return Response.json({ successful: true, ledger: 4321, hash: url.pathname.split("/").at(-1) });
  }
  const app = apps.get(url.hostname);
  if (!app) return new Response(null, { status: 404 });
  if (url.pathname === "/validation-key.txt") return new Response("ab".repeat(32));
  if (url.pathname === verificationFile) {
    return app.proof ? new Response(`${app.proof}\n`) : new Response("Missing", { status: 404 });
  }
  return new Response(app.html, { headers: { "Content-Type": app.contentType } });
};

let count = 0;
async function req(path, { token, body, runtime = env } = {}) {
  const headers = { "CF-Connecting-IP": `192.0.2.${1 + Math.floor(count++ / 40)}` };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await worker.fetch(new Request(`https://test.example${path}`, {
    method: body ? "POST" : "GET", headers, body: body ? JSON.stringify(body) : undefined,
  }), runtime);
  return { status: res.status, headers: res.headers, data: await res.json() };
}

async function challenge(app, token, renew = false, url = `https://${app.domain}`) {
  return req("/api/v1/apps/challenge", { token, body: { url, renew } });
}

async function verify(app, token) {
  return req("/api/v1/apps/verify-ownership", { token, body: { domain: app.domain } });
}

function tx(index) {
  return index.toString(16).padStart(64, "0");
}

function seedCredential(id, txid, network, user = owner, date = now) {
  sqlite.prepare(`INSERT INTO credentials (
    id, username, type, title, proof_hash, txid, amount_pi, payment_id, payment_network, issued_at
  ) VALUES (?, ?, 'identity_verify', 'Historical stamp', ?, ?, 0.1, ?, ?, ?)`)
    .run(id, user.username, "b".repeat(64), txid, `payment-${id}`, network, date);
}

try {
  const signIn = await req("/api/auth/pi", { body: { accessToken: "owner" } });
  assert.equal(signIn.status, 200);
  assert.equal(signIn.data.passport.trustScore, 35);
  const token = signIn.data.sessionToken;
  const { data: { sessionToken: peerToken } } = await req("/api/auth/pi", { body: { accessToken: "peer" } });

  const one = makeApp("one.example.test");
  const two = makeApp("two.example.test");
  for (const app of [one, two]) {
    const issued = await challenge(app, token);
    assert.equal(issued.status, 200);
    app.proof = issued.data.verificationToken;
    const verified = await verify(app, token);
    assert.equal(verified.status, 200, JSON.stringify(verified.data));
    assert.equal(verified.data.verifiedVia, "well-known");
    const response = await req(`/api/v1/verify/${owner.username}`);
    assert.equal(response.data.trustScore, 40);
    assert.equal(response.data.trustScoreDetails.domainBonus, 5);
    assert.equal(response.data.verified, false);
    assert.equal(response.headers.get("Cache-Control"), "no-store");
  }
  assert.equal(sqlite.prepare("SELECT trust_score FROM passports WHERE pi_uid = ?").get(owner.uid).trust_score, 35);
  const signed = (await req(`/api/v1/verify/${owner.username}`)).data;
  const signedRequest = { ...signed, issuedAt: signed.attestation.issuedAt, signature: signed.attestation.signature };
  assert.equal((await req("/api/v1/verify-attestation", { body: signedRequest })).data.valid, true);
  assert.equal((await req("/api/v1/verify-attestation", { body: { ...signedRequest, trustScore: 45 } })).data.valid, false);
  assert.equal((await req("/api/v1/me/passport", { token })).data.passport.trustScore, 40);
  assert.equal((await req("/api/v1/me/passport", { token: peerToken })).data.passport.trustScore, 35);
  assert.equal((await req("/api/v1/me/passport")).status, 401);
  console.log("PASS 27: One current-network ownership bonus, no payment requirement, private passport and signed public score");

  assert.equal((await req("/api/v1/apps/mine")).status, 401);
  const mine = await req("/api/v1/apps/mine", { token });
  assert.deepEqual(mine.data.apps.map((app) => app.domain).sort(), [one.domain, two.domain]);
  assert.equal(mine.headers.get("Cache-Control"), "no-store");
  assert.deepEqual((await req("/api/v1/apps/mine", { token: peerToken })).data.apps, []);
  assert.equal((await req("/api/v1/apps/mine", { token, runtime: { ...env, PI_NETWORK: "mainnet" } })).status, 401);
  assert.equal((await challenge(one, peerToken, true)).status, 404);
  sqlite.prepare("UPDATE connected_apps SET expires_at = ? WHERE domain = ?").run(active, one.domain);
  const issuedRenewal = await challenge(one, token, true);
  assert.equal(issuedRenewal.status, 200);
  const pendingRenewal = await req(`/api/v1/apps/${one.domain}`);
  assert.equal(pendingRenewal.data.app.expiresAt, active);
  assert.equal(pendingRenewal.data.app.verified, true);
  assert.equal((await req("/api/v1/apps/mine", { token })).data.apps.find((app) => app.domain === one.domain).challengePending, true);
  assert.equal((await verify(one, peerToken)).status, 403);
  assert.equal((await verify(one, token)).status, 400);
  assert.equal((await req(`/api/v1/apps/${one.domain}`)).data.app.expiresAt, active);
  one.proof = issuedRenewal.data.verificationToken;
  const renewed = await verify(one, token);
  assert.equal(renewed.status, 200);
  assert.equal(renewed.data.app.id, pendingRenewal.data.app.id);
  assert.equal(renewed.data.badgeUrl, pendingRenewal.data.app.badgeUrl);
  assert.equal(renewed.data.verifyPageUrl, pendingRenewal.data.app.verifyPageUrl);
  assert.ok(renewed.data.app.expiresAt > active);
  const reuse = await verify(one, token);
  assert.equal(reuse.status, 409);
  console.log("PASS 28: Private app list, owner-only renewal, stable badge, and continued validity during renewal");

  sqlite.prepare("UPDATE connected_apps SET expires_at = ? WHERE domain = ?").run(expired, two.domain);
  assert.equal((await req(`/api/v1/verify/${owner.username}`)).data.trustScore, 40);
  sqlite.prepare("UPDATE connected_apps SET expires_at = ? WHERE domain = ?").run(expired, one.domain);
  sqlite.prepare("UPDATE connected_apps SET network = ?, expires_at = ? WHERE domain = ?").run("pi-mainnet", active, two.domain);
  assert.equal((await req(`/api/v1/verify/${owner.username}`)).data.trustScore, 35);
  assert.equal((await req("/api/v1/apps/mine", { token })).data.apps[0].status, "needs_reverification");
  const afterExpiry = await challenge(one, token, true);
  assert.equal(afterExpiry.status, 200);
  one.proof = afterExpiry.data.verificationToken;
  assert.equal((await verify(one, token)).status, 200);
  assert.equal((await req(`/api/v1/verify/${owner.username}`)).data.trustScore, 40);
  console.log("PASS 29: Multiple expiries, network isolation, and restoring the single bonus after renewal");

  const appWithMeta = makeApp("meta.example.test");
  const metaChallenge = await challenge(appWithMeta, peerToken);
  const meta = metaChallenge.data.verificationMetaTag;
  for (const html of [
    home(`<!-- ${meta} -->`), home(`<script>const tag = ${JSON.stringify(meta)};</script>`),
    home("", meta), home(`<template>${meta}</template>`), home(`<noscript>${meta}</noscript>`),
    home(meta.replace('name=', 'data-name=')), home(meta.replace('content=', 'data-content=')),
    home(meta.replace('proofpass-verify=', 'proofpass-verify=other')), `<html><body><head>${meta}</head></body></html>`,
    home().replace("</head>", `</head>${meta}`), home(`${" ".repeat(1_048_576)}${meta}`),
  ]) {
    appWithMeta.html = html;
    const invalid = await verify(appWithMeta, peerToken);
    assert.equal(invalid.status, 400);
  }
  appWithMeta.html = home(meta);
  appWithMeta.contentType = "text/plain";
  assert.equal((await verify(appWithMeta, peerToken)).status, 400);
  appWithMeta.contentType = "text/html; charset=utf-8";
  const validMeta = await verify(appWithMeta, peerToken);
  assert.equal(validMeta.status, 200, JSON.stringify(validMeta.data));
  assert.equal(validMeta.data.verifiedVia, "meta");
  console.log("PASS 30: Real HTML head meta accepted and non-head or non-HTML proof rejected");

  sqlite.prepare("UPDATE passports SET verified = 1, trust_score = 100, amount_pi = 0.1 WHERE pi_uid = ?").run(owner.uid);
  seedCredential("cred_legacy_stamp", tx(1), null, owner, "2025-01-01T00:00:00.000Z");
  seedCredential("cred_legacy_duplicate", tx(1), null);
  seedCredential("cred_other_network", tx(2), "pi-mainnet");
  const corrected = (await req(`/api/v1/verify/${owner.username}`)).data;
  assert.equal(corrected.trustScore, 90);
  assert.equal(corrected.trustScoreDetails.baseScore, 85);
  assert.equal(corrected.trustScoreDetails.paidStampCount, 1);
  assert.equal(corrected.trustScoreDetails.historyIncomplete, false);
  assert.equal(corrected.trustScoreDetails.cap, 95);
  assert.equal(corrected.trustScoreDetails.scale, 100);
  sqlite.prepare("UPDATE passports SET verified = 1, trust_score = 95 WHERE pi_uid = ?").run(peer.uid);
  const incomplete = (await req(`/api/v1/verify/${peer.username}`)).data;
  assert.equal(incomplete.trustScoreDetails.baseScore, 85);
  assert.equal(incomplete.trustScoreDetails.historyIncomplete, true);
  console.log("PASS 31: Historical score corrected from available payment records and ambiguous legacy scores flagged");

  for (const index of [3, 4, 5]) {
    const id = `paid-${index}`;
    const txid = tx(index);
    payments.set(id, {
      identifier: id,
      user_uid: owner.uid,
      network: net,
      amount: 0.1,
      direction: "user_to_app",
      transaction: { txid },
      metadata: { type: "credential_stamp" },
      status: { developer_completed: true, transaction_verified: true },
    });
    const completed = await req("/api/payments/complete", { token, body: { paymentId: id, txid } });
    assert.equal(completed.status, 200, JSON.stringify(completed.data));
    assert.equal(completed.data.passport.trustScore, 90);
    assert.equal(completed.data.passport.trustScoreDetails.paidStampCount, index - 1);
    assert.equal(completed.data.credential.amount_pi, 0.1);
    assert.equal(completed.data.credential.payment_network, net);
    assert.equal(sqlite.prepare("SELECT trust_score FROM passports WHERE pi_uid = ?").get(owner.uid).trust_score, 85);
    const replay = await req("/api/payments/complete", { token, body: { paymentId: id, txid } });
    assert.equal(replay.data.alreadySettled, true);
    assert.equal(replay.data.credential.id, completed.data.credential.id);
    const link = await req(`/api/v1/credentials/${completed.data.credential.id}`);
    assert.equal(link.data.credential.explorerUrl, `https://blockexplorer.minepi.com/testnet/transactions/${txid}`);
    assert.equal(link.data.credential.proof_hash, completed.data.credential.proof_hash);
  }
  console.log("PASS 32: Additional stamps issue credentials without increasing the score and retries remain idempotent on SQLite");

  for (let index = 10; index < 34; index += 1) seedCredential(`cred_archive_${index}`, tx(index), net);
  const passport = (await req("/api/v1/me/passport", { token })).data.passport;
  assert.equal(passport.credentials.length, 20);
  assert.equal(passport.credentials.some((cred) => cred.id === "cred_legacy_stamp"), false);
  const old = await req("/api/v1/credentials/cred_legacy_stamp");
  assert.equal(old.status, 200);
  assert.equal(old.data.credential.payment_network, null);
  assert.equal(old.data.credential.explorerUrl, null);
  assert.equal(old.data.credential.issued_at, "2025-01-01T00:00:00.000Z");
  assert.equal(Object.hasOwn(old.data.credential, "payment_id"), false);
  assert.equal(Object.hasOwn(old.data.credential, "pi_uid"), false);
  assert.equal((await req("/api/v1/credentials/missing-stamp")).status, 404);
  console.log("PASS 33: Published credential remains accessible outside the recent 20 and preserves unknown network data");

  const responseBeforeNode = (await req(`/api/v1/verify/${owner.username}`)).data;
  assert.equal(responseBeforeNode.trustScoreDetails.nodeBonus, 0);
  assert.equal(responseBeforeNode.trustScoreDetails.cap, 95);
  assert.equal(responseBeforeNode.trustScoreDetails.nodeBonusAvailable, 5);
  const invalid = await req(`/api/v1/nodes/lookup?key=${listedNode.slice(0, -1)}A`);
  assert.equal(invalid.status, 400);
  assert.equal(invalid.data.status, "invalid_key");
  assert.equal(rankingRequests, 0);
  const listed = await req(`/api/v1/nodes/lookup?key=${listedNode.toLowerCase()}`);
  assert.equal(listed.status, 200);
  assert.equal(listed.data.status, "listed");
  assert.equal(listed.data.rank, 2);
  assert.equal(listed.data.publicKey, listedNode);
  assert.equal(listed.data.nodeLinkStatus, "pending_integration");
  assert.equal((await req(`/api/v1/nodes/lookup?key=${unlistedNode}`)).data.status, "not_listed");
  rankingMaintenance = true;
  assert.equal((await req(`/api/v1/nodes/lookup?key=${listedNode}`)).data.status, "ranking_unavailable");
  const responseAfterNode = (await req(`/api/v1/verify/${owner.username}`)).data;
  assert.equal(responseAfterNode.trustScore, 90);
  assert.equal(responseAfterNode.trustScoreDetails.nodeBonus, 0);
  assert.equal(responseAfterNode.trustScoreDetails.nodeLinkStatus, "pending_integration");
  sqlite.prepare("UPDATE connected_apps SET expires_at = ? WHERE domain = ?").run(expired, one.domain);
  const downgraded = (await req(`/api/v1/verify/${owner.username}`)).data;
  assert.equal(downgraded.trustScore, 85);
  assert.equal(downgraded.trustScoreDetails.domainNeedsReverification, true);
  console.log("PASS 34: Ranking lookup distinguishes invalid, listed, unlisted and unavailable keys without crediting a bonus");

  // PASS 35: LuxSwap pending / verified / expired consistency across /api/v1/apps, /api/v1/apps/mine, and /api/v1/apps/:domain
  {
    const luxDomain = "luxswap-mainnet.netlify.app";
    const luxApp = makeApp(luxDomain);
    const authRes = await req("/api/auth/pi", { body: { accessToken: "owner" } });
    assert.equal(authRes.status, 200);
    const bearer = authRes.data.sessionToken;

    const ch = await req("/api/v1/apps/challenge", { token: bearer, body: { url: `https://${luxDomain}` } });
    assert.equal(ch.status, 200);
    luxApp.proof = ch.data.verificationToken;

    const listPending = await req("/api/v1/apps");
    assert.equal(listPending.data.apps.some((a) => a.domain === luxDomain), false);
    const pubPending = await req(`/api/v1/apps/${luxDomain}`);
    assert.equal(pubPending.data.app.status, "pending_ownership");
    const minePending = await req("/api/v1/apps/mine", { token: bearer });
    assert.equal(minePending.data.apps.find((a) => a.domain === luxDomain)?.status, "pending_ownership");

    const ver = await req("/api/v1/apps/verify-ownership", { token: bearer, body: { domain: luxDomain } });
    assert.equal(ver.status, 200);
    const listVerified = await req("/api/v1/apps");
    assert.equal(listVerified.data.apps.some((a) => a.domain === luxDomain && a.status === "verified"), true);
    const pubVerified = await req(`/api/v1/apps/${luxDomain}`);
    assert.equal(pubVerified.data.app.status, "verified");

    sqlite.prepare("UPDATE connected_apps SET expires_at = ? WHERE domain = ?").run(expired, luxDomain);
    const listExpired = await req("/api/v1/apps");
    assert.equal(listExpired.data.apps.some((a) => a.domain === luxDomain), false);
    const pubExpired = await req(`/api/v1/apps/${luxDomain}`);
    assert.equal(pubExpired.data.app.status, "needs_reverification");
    const mineExpired = await req("/api/v1/apps/mine", { token: bearer });
    assert.equal(mineExpired.data.apps.find((a) => a.domain === luxDomain)?.status, "needs_reverification");
  }
  console.log("PASS 35: LuxSwap pending, verified & expired states stay consistent across public list, My Apps & verification page");
} finally {
  globalThis.fetch = originalFetch;
  sqlite.close();
}

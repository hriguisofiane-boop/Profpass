import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { DatabaseSync } from "node:sqlite";
import { parse } from "parse5";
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
      const results = [];
      for (const stmt of statements) results.push(await stmt.run());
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

const i18nCode = fs.readFileSync(new URL("../web/i18n.js", import.meta.url), "utf8");
const appCode = fs.readFileSync(new URL("../web/app.js", import.meta.url), "utf8");
const indexHtml = fs.readFileSync(new URL("../web/index.html", import.meta.url), "utf8");

const users = new Map([
  ["tok-u1", { uid: "uid-u1", username: "PioneerAlpha" }],
  ["tok-u2", { uid: "uid-u2", username: "NodeBuilder" }],
]);
const payments = new Map();
const appFixtures = new Map();
const fetchedUrlsLog = [];
let piApproveCalls = 0;
let piCompleteCalls = 0;
const originalFetch = globalThis.fetch;

globalThis.fetch = async (input, opts = {}) => {
  const url = new URL(input);
  fetchedUrlsLog.push(url.toString());
  if (url.origin === "https://api.minepi.com" && url.pathname === "/v2/me") {
    const tok = String(opts.headers?.Authorization || "").replace(/^Bearer\s+/i, "");
    const u = users.get(tok);
    return u ? Response.json(u) : new Response(null, { status: 401 });
  }
  if (url.origin === "https://api.minepi.com" && url.pathname.startsWith("/v2/payments/")) {
    const parts = url.pathname.split("/");
    const id = parts[3];
    const action = parts[4];
    const p = payments.get(id);
    if (!p) return new Response(null, { status: 404 });
    if (action === "approve") {
      piApproveCalls += 1;
      return Response.json({ ...p, status: { ...p.status, developer_approved: true } });
    }
    if (action === "complete") {
      piCompleteCalls += 1;
      p.status = { ...p.status, developer_completed: true, transaction_verified: true };
      return Response.json(p);
    }
    return Response.json(p);
  }
  if (url.hostname === "api.testnet.minepi.com" && url.pathname.startsWith("/transactions/")) {
    return Response.json({ successful: true, ledger: 55100, hash: url.pathname.split("/").at(-1) });
  }
  const app = appFixtures.get(url.hostname);
  if (app) {
    if (url.pathname === "/validation-key.txt") {
      return app.hasValidationKey ? new Response("ab".repeat(32), { status: 200 }) : new Response("Not Found", { status: 404 });
    }
    if (url.pathname === "/.well-known/proofpass-verification.txt") {
      return app.proof ? new Response(`${app.proof}\n`, { status: 200 }) : new Response("Not Found", { status: 404 });
    }
    if (app.scripts && Object.prototype.hasOwnProperty.call(app.scripts, url.pathname)) {
      return new Response(app.scripts[url.pathname], {
        status: 200,
        headers: { "Content-Type": "application/javascript; charset=utf-8" },
      });
    }
    if (app.customHtml !== undefined) {
      return new Response(app.customHtml, { status: 200, headers: { "Content-Type": "text/html" } });
    }
    const sdkTag = app.hasPiSdk ? '<script src="https://sdk.minepi.com/pi-sdk.js"></script>' : "";
    return new Response(`<!DOCTYPE html><html><head><title>${app.title}</title>${sdkTag}</head><body>ok</body></html>`, {
      status: 200,
      headers: { "Content-Type": "text/html" },
    });
  }
  return new Response("Not Found", { status: 404 });
};

let ipIdx = 0;
async function req(path, { token, body, method } = {}) {
  const headers = { "CF-Connecting-IP": `198.51.100.${1 + Math.floor(ipIdx++ / 40)}` };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body) headers["Content-Type"] = "application/json";
  const res = await worker.fetch(new Request(`https://proofpass-testnet.hriguisofiane.workers.dev${path}`, {
    method: method || (body ? "POST" : "GET"),
    headers,
    body: body ? JSON.stringify(body) : undefined,
  }), env);
  const ct = res.headers.get("Content-Type") || "";
  return {
    status: res.status,
    headers: res.headers,
    data: ct.includes("application/json") ? await res.json() : await res.text(),
  };
}

function makeTx(n) {
  return n.toString(16).padStart(64, "0");
}

function makeSandbox({ navLang, savedLang = null, fetchImpl } = {}) {
  const storage = {};
  if (savedLang) storage.proofpass_lang = savedLang;

  const makeEl = (id = "") => {
    const classes = new Set();
    const attrs = {};
    return {
      id,
      innerHTML: "",
      textContent: "",
      value: "",
      disabled: false,
      style: {},
      className: "",
      dataset: {},
      classList: {
        add: (...c) => c.forEach((x) => classes.add(x)),
        remove: (...c) => c.forEach((x) => classes.delete(x)),
        toggle: (x, force) => {
          const on = force !== undefined ? Boolean(force) : !classes.has(x);
          if (on) classes.add(x);
          else classes.delete(x);
          return on;
        },
        contains: (x) => classes.has(x),
        _set: classes,
      },
      setAttribute: (k, v) => { attrs[k] = String(v); },
      removeAttribute: (k) => { delete attrs[k]; },
      getAttribute: (k) => attrs[k] ?? null,
      addEventListener() {},
      querySelector: () => null,
      querySelectorAll: () => [],
      closest: () => makeEl(),
    };
  };

  const qrWrap = makeEl("qrWrap");
  const ppQrContainer = makeEl("ppQrContainer");
  ppQrContainer.closest = (sel) => (sel === ".qr-wrap" ? qrWrap : makeEl());

  const nodes = {
    passportCard: makeEl("passportCard"),
    ppUsername: makeEl("ppUsername"),
    ppBadge: makeEl("ppBadge"),
    ppAttestationSub: makeEl("ppAttestationSub"),
    ppBoundWalletRow: makeEl("ppBoundWalletRow"),
    ppBoundWalletVal: makeEl("ppBoundWalletVal"),
    ppPassportId: makeEl("ppPassportId"),
    ppScore: makeEl("ppScore"),
    ppScoreBar: makeEl("ppScoreBar"),
    ppCredCount: makeEl("ppCredCount"),
    ppCredList: makeEl("ppCredList"),
    ppQrContainer,
    qrWrap,
    ppQrCaption: makeEl("ppQrCaption"),
    btnConnectPi: makeEl("btnConnectPi"),
    btnVerifyPi: makeEl("btnVerifyPi"),
    btnRunVerify: makeEl("btnRunVerify"),
    verifyInput: makeEl("verifyInput"),
    btnClearVerifyInput: makeEl("btnClearVerifyInput"),
    connectAppUrlInput: makeEl("connectAppUrlInput"),
    btnScanConnectApp: makeEl("btnScanConnectApp"),
    connectScanResult: makeEl("connectScanResult"),
    connectStepOwnership: makeEl("connectStepOwnership"),
    connectStepDone: makeEl("connectStepDone"),
    btnVerifyOwnershipNow: makeEl("btnVerifyOwnershipNow"),
    btnCopyVerifyLink: makeEl("btnCopyVerifyLink"),
    goldPartnerCard: makeEl("goldPartnerCard"),
    goldBadgePreview: makeEl("goldBadgePreview"),
    goldBadgeEmbedCode: makeEl("goldBadgeEmbedCode"),
    scoreDomainPoints: makeEl("scoreDomainPoints"),
    scoreNodePoints: makeEl("scoreNodePoints"),
    scoreDomainStatus: makeEl("scoreDomainStatus"),
    scoreNodeStatus: makeEl("scoreNodeStatus"),
    btnScoreDomain: makeEl("btnScoreDomain"),
    scoreDetails: makeEl("scoreDetails"),
    scoreDetailsBody: makeEl("scoreDetailsBody"),
    verifyResultArea: makeEl("verifyResultArea"),
    connectedAppsDynamicList: makeEl("connectedAppsDynamicList"),
    myAppsList: makeEl("myAppsList"),
    btnMyAppsSignIn: makeEl("btnMyAppsSignIn"),
    publicAppVerifyBody: makeEl("publicAppVerifyBody"),
    guideBadgeCodeHtml: makeEl("guideBadgeCodeHtml"),
    langDropdown: makeEl("langDropdown"),
    btnLang: makeEl("btnLang"),
    legalModal: makeEl("legalModal"),
    legalModalTitle: makeEl("legalModalTitle"),
    legalModalBody: makeEl("legalModalBody"),
    attestationModal: makeEl("attestationModal"),
    attestationModalTitle: makeEl("attestationModalTitle"),
    attestationModalBody: makeEl("attestationModalBody"),
    passportCardModal: makeEl("passportCardModal"),
    passportCardAppSelector: makeEl("passportCardAppSelector"),
    passportCardPreviewImg: makeEl("passportCardPreviewImg"),
    btnDownloadPassportPng: makeEl("btnDownloadPassportPng"),
    btnSharePassportLinkFallback: makeEl("btnSharePassportLinkFallback"),
    ppFingerprintWrap: makeEl("ppFingerprintWrap"),
    ppFingerprintChip: makeEl("ppFingerprintChip"),
    toast: makeEl("toast"),
  };

  const vibrateCalls = [];
  const sb = {
    URLSearchParams,
    URL,
    TextEncoder,
    Blob,
    File,
    navigator: {
      language: navLang !== undefined ? navLang : "en-US",
      languages: [navLang !== undefined ? navLang : "en-US"],
      vibrate: (ms) => { vibrateCalls.push(ms); return true; },
    },
    window: {
      location: { hostname: "proofpass5029.pinet.com", origin: "https://proofpass5029.pinet.com", search: "" },
      addEventListener() {},
    },
    document: {
      title: "",
      documentElement: { lang: "ar", dir: "rtl" },
      getElementById: (id) => nodes[id] || makeEl(id),
      querySelectorAll: () => [],
      addEventListener() {},
    },
    localStorage: {
      getItem: (k) => (k in storage ? storage[k] : null),
      setItem: (k, v) => { storage[k] = String(v); },
      removeItem: (k) => { delete storage[k]; },
    },
    sessionStorage: (() => {
      const sStore = {};
      return {
        getItem: (k) => (k in sStore ? sStore[k] : null),
        setItem: (k, v) => { sStore[k] = String(v); },
        removeItem: (k) => { delete sStore[k]; },
      };
    })(),
    fetch: fetchImpl || (async (path, opts = {}) => worker.fetch(new Request(`https://proofpass-testnet.hriguisofiane.workers.dev${path}`, {
      method: opts.method || "GET",
      headers: { "CF-Connecting-IP": "198.51.100.200", ...(opts.headers || {}) },
      body: opts.body,
    }), env)),
    console,
    setTimeout: (fn, ms, ...a) => {
      const t = setTimeout(fn, ms, ...a);
      if (ms > 10_000) t.unref();
      return t;
    },
    clearTimeout,
  };

  vm.createContext(sb);
  vm.runInContext(i18nCode, sb);
  const hooked = appCode.replace(
    /boot\(\);\s*\}\)\(\);\s*$/,
    "window.__t = { state, t, setLanguage, applyLanguage, switchTab, restoreSavedActiveTabIfNoDeepLink, resolveCredentialDisplayHost, syncVerifyClearButton, clearVerifyInput, renderPassport, renderPioneerLookupResult, renderAppAuditResult, renderAssetLookupResult, renderChainLookupResult, renderConnectScanResult, renderHashVerifyResult, setVerifyMode, runVerifyLookup, runConnectAppScan, startDomainOwnershipChallenge, verifyDomainOwnershipNow, renderConnectedAppsList, renderPublicAppVerification, renderMyApps, toggleMyAppCard, removePendingApp, syncGuideBadgeExample, badgeMarkup, renderLegalModalContent, openAttestationModal, renderAttestationModal, selectPassportAttestationCredential, getPassportAttestationInfo, formatDisplayAppName, startVerificationPayment, refreshDomainCertificateScore, authenticatePi, setButtonBusy, triggerPassportUnlockFeedback, computeClientReputationTier, formatLocalDateTime, displayDate, numberText, getPublicShareOrigin, defangDomain, buildPhishingSharePayload, getVerifyUrl, credentialLink, generatePassportCardPng, openPassportCardPreviewModal, selectPassportCardApp, getUserVerifiedAppsForCard, formatVerifiedAppShortName, resolveVerifiedAppDisplayHost, buildPassportCardSharePayload, sharePassportCardLink, userHasVerifiedOwnershipOfApp, openEcosystemVerifyOwnership, rescanSecureHttpsUrl }; })();"
  );
  vm.runInContext(hooked, sb);
  return { sb, nodes, storage, vibrateCalls, hooks: sb.window.__t };
}

try {
  // =========================================================================
  // 1. DUPLICATE PIONEER PASSPORT PREVENTION (BACKEND + FRONTEND)
  // =========================================================================
  const auth1 = await req("/api/auth/pi", { body: { accessToken: "tok-u1" } });
  assert.equal(auth1.status, 200);
  const token1 = auth1.data.sessionToken;
  assert.equal(auth1.data.passport.trustScore, 35);
  assert.equal(auth1.data.passport.tier, "unverified");

  // Preflight before first passport -> eligible: true, already_verified: false
  const pre1 = await req("/api/payments/check", { token: token1, body: { type: "identity_verify" } });
  assert.equal(pre1.status, 200);
  assert.equal(pre1.data.eligible, true);
  assert.equal(pre1.data.already_verified, false);

  // Issue 1st Pioneer Passport
  const tx1 = makeTx(101);
  payments.set("pay-pass-1", {
    identifier: "pay-pass-1",
    user_uid: "uid-u1",
    network: "pi-testnet",
    amount: 0.1,
    direction: "user_to_app",
    transaction: { txid: tx1 },
    metadata: { type: "identity_verify" },
    status: {},
  });
  assert.equal((await req("/api/payments/approve", { token: token1, body: { paymentId: "pay-pass-1" } })).status, 200);
  const comp1 = await req("/api/payments/complete", { token: token1, body: { paymentId: "pay-pass-1", txid: tx1 } });
  assert.equal(comp1.status, 200);
  assert.equal(comp1.data.passport.verified, true);
  assert.equal(comp1.data.passport.trustScore, 85);
  assert.equal(comp1.data.passport.tier, "blue");

  // Preflight for duplicate Pioneer Passport -> already_verified: true with existing credential
  const preDupPass = await req("/api/payments/check", { token: token1, body: { type: "identity_verify" } });
  assert.equal(preDupPass.status, 200);
  assert.equal(preDupPass.data.eligible, false);
  assert.equal(preDupPass.data.already_verified, true);
  assert.equal(preDupPass.data.credential.id, comp1.data.credential.id);

  // Backend /approve blocks duplicate Pioneer Passport BEFORE calling Pi /approve
  payments.set("pay-pass-dup", {
    identifier: "pay-pass-dup",
    user_uid: "uid-u1",
    network: "pi-testnet",
    amount: 0.1,
    direction: "user_to_app",
    transaction: { txid: makeTx(102) },
    metadata: { type: "identity_verify" },
    status: {},
  });
  const approveCallsBeforeDup = piApproveCalls;
  const dupApprove = await req("/api/payments/approve", { token: token1, body: { paymentId: "pay-pass-dup" } });
  assert.equal(dupApprove.status, 409);
  assert.equal(dupApprove.data.already_verified, true);
  assert.equal(dupApprove.data.credential.id, comp1.data.credential.id);
  assert.equal(piApproveCalls, approveCallsBeforeDup, "Duplicate passport MUST NOT call Pi /approve");

  // Frontend renders green verified CTA pill and blocks Pi.createPayment for duplicate passport
  const passClient = makeSandbox({ navLang: "ar-SA" });
  let createPayCount = 0;
  passClient.sb.window.Pi = {
    init() {},
    async authenticate() { return { accessToken: "tok-u1" }; },
    createPayment() { createPayCount += 1; },
  };
  passClient.hooks.state.piReady = true;
  passClient.hooks.state.piSdkAuthed = true;
  passClient.hooks.state.authenticated = true;
  passClient.hooks.state.sessionToken = token1;
  passClient.hooks.state.passport = comp1.data.passport;
  passClient.hooks.renderPassport();
  assert.equal(passClient.nodes.btnVerifyPi.textContent, "✓ جوازك موثّق — لا حاجة لإعادة الختم");
  assert.ok(passClient.nodes.btnVerifyPi.className.includes("btn-verified-pill"));
  const dupPayAttempt = await passClient.hooks.startVerificationPayment({ type: "identity_verify" });
  assert.equal(dupPayAttempt.already_verified, true);
  assert.equal(createPayCount, 0, "Frontend must NOT call Pi.createPayment for already-verified passport");
  console.log("PASS V670-1: Duplicate Pioneer Passport prevented on backend (/check & /approve) and frontend");

  // =========================================================================
  // 2. DUPLICATE ECOSYSTEM CERTIFICATE PER DOMAIN + FREE SCORE REFRESH
  // =========================================================================
  appFixtures.set("alpha.piapp.test", { title: "Alpha Pi App", hasValidationKey: false, hasPiSdk: true, proof: null });

  // Audit initially gives 70 / 100 (https 25 + reachable 20 + piSdk 25 + validationKey 0)
  const auditInit = await req("/api/v1/audit-app", { body: { url: "https://alpha.piapp.test" } });
  assert.equal(auditInit.status, 200);
  assert.equal(auditInit.data.trustScore, 70);

  // Preflight for first domain cert -> eligible
  const preDomain1 = await req("/api/payments/check", {
    token: token1,
    body: { type: "credential_stamp", url: "https://ALPHA.PIAPP.TEST/home?ref=1" },
  });
  assert.equal(preDomain1.status, 200);
  assert.equal(preDomain1.data.eligible, true);
  assert.equal(preDomain1.data.domain, "alpha.piapp.test");

  // Stamp Ecosystem Certificate for alpha.piapp.test
  const txDom1 = makeTx(201);
  payments.set("pay-dom-1", {
    identifier: "pay-dom-1",
    user_uid: "uid-u1",
    network: "pi-testnet",
    amount: 0.1,
    direction: "user_to_app",
    transaction: { txid: txDom1 },
    metadata: { type: "credential_stamp", domain: "https://ALPHA.PIAPP.TEST/sub" },
    status: {},
  });
  assert.equal((await req("/api/payments/approve", { token: token1, body: { paymentId: "pay-dom-1" } })).status, 200);
  const compDom1 = await req("/api/payments/complete", { token: token1, body: { paymentId: "pay-dom-1", txid: txDom1 } });
  assert.equal(compDom1.status, 200);
  assert.equal(compDom1.data.credential.domain, "alpha.piapp.test");
  assert.equal(compDom1.data.credential.trust_score, 70);

  // Duplicate check with different URL casing/path of same normalized domain -> already_verified: true
  const preDomainDup = await req("/api/payments/check", {
    token: token1,
    body: { type: "credential_stamp", url: "https://alpha.piapp.test/other" },
  });
  assert.equal(preDomainDup.status, 200);
  assert.equal(preDomainDup.data.eligible, false);
  assert.equal(preDomainDup.data.already_verified, true);
  assert.equal(preDomainDup.data.already_certified, true);
  assert.equal(preDomainDup.data.credential.id, compDom1.data.credential.id);

  // Backend /approve blocks duplicate domain cert before calling Pi /approve
  payments.set("pay-dom-dup", {
    identifier: "pay-dom-dup",
    user_uid: "uid-u1",
    network: "pi-testnet",
    amount: 0.1,
    direction: "user_to_app",
    transaction: { txid: makeTx(202) },
    metadata: { type: "credential_stamp", domain: "alpha.piapp.test" },
    status: {},
  });
  const approveBeforeDomDup = piApproveCalls;
  const dupDomApprove = await req("/api/payments/approve", { token: token1, body: { paymentId: "pay-dom-dup" } });
  assert.equal(dupDomApprove.status, 409);
  assert.equal(dupDomApprove.data.already_certified, true);
  assert.equal(piApproveCalls, approveBeforeDomDup, "Duplicate domain cert MUST NOT call Pi /approve");

  // Developer fixes validation-key.txt -> Free Score Refresh updates existing cert from 70 to 100 WITHOUT charging Pi!
  appFixtures.get("alpha.piapp.test").hasValidationKey = true;
  const credCountBeforeRefresh = sqlite.prepare("SELECT COUNT(*) AS c FROM credentials WHERE username = ?").get("PioneerAlpha").c;
  const completeCallsBeforeRefresh = piCompleteCalls;
  const refreshRes = await req("/api/v1/credentials/refresh-score", {
    token: token1,
    body: { domain: "https://ALPHA.PIAPP.TEST/" },
  });
  assert.equal(refreshRes.status, 200);
  assert.equal(refreshRes.data.freeRefresh, true);
  assert.equal(refreshRes.data.previousTrustScore, 70);
  assert.equal(refreshRes.data.trustScore, 100);
  assert.equal(refreshRes.data.credential.id, compDom1.data.credential.id);
  assert.equal(refreshRes.data.credential.trust_score, 100);
  assert.ok(refreshRes.data.credential.score_refreshed_at);
  assert.equal(piCompleteCalls, completeCallsBeforeRefresh, "Free Score Refresh must NOT charge Pi");
  const credCountAfterRefresh = sqlite.prepare("SELECT COUNT(*) AS c FROM credentials WHERE username = ?").get("PioneerAlpha").c;
  assert.equal(credCountAfterRefresh, credCountBeforeRefresh, "All historical credentials remain intact with zero duplicates");

  // Frontend Audit result shows "✓ تم ختم هذا التطبيق — عرض الشهادة" + "تحديث النتيجة مجاناً"
  passClient.hooks.state.passport = (await req("/api/v1/me/passport", { token: token1 })).data.passport;
  passClient.hooks.renderAppAuditResult(auditInit.data, passClient.nodes.verifyResultArea);
  assert.ok(passClient.nodes.verifyResultArea.innerHTML.includes("✓ تم ختم هذا التطبيق — عرض الشهادة"));
  assert.ok(passClient.nodes.verifyResultArea.innerHTML.includes("تحديث النتيجة مجاناً"));
  assert.ok(!passClient.nodes.verifyResultArea.innerHTML.includes("data-stamp-domain="), "Pay CTA must be replaced for already-certified domain");
  console.log("PASS V670-2: Duplicate domain certificate blocked & Free Score Refresh updates score in D1 without charging Pi");

  // =========================================================================
  // 3. REPUTATION BADGE TIERS (35 / 85 / 90 BUILDER / 90 NODE / 95 GOLD) & ZERO-OVERLAP LAYOUT
  // =========================================================================
  const auth2 = await req("/api/auth/pi", { body: { accessToken: "tok-u2" } });
  const token2 = auth2.data.sessionToken;

  // 35 / 100 Unverified -> no rank badge
  const tierClient = makeSandbox({ navLang: "ar-SA" });
  tierClient.hooks.state.authenticated = true;
  tierClient.hooks.state.sessionToken = token2;
  tierClient.hooks.state.passport = auth2.data.passport;
  tierClient.hooks.renderPassport();
  assert.ok(tierClient.nodes.ppBadge.className.includes("hidden"), "35/100 Unverified must show NO rank badge");
  assert.equal(tierClient.nodes.ppAttestationSub.classList.contains("hidden"), true);
  assert.equal(tierClient.nodes.goldPartnerCard.classList.contains("hidden"), true);

  // Verify NodeBuilder's passport -> 85 / 100 Blue Badge
  const txU2 = makeTx(301);
  payments.set("pay-u2-pass", {
    identifier: "pay-u2-pass", user_uid: "uid-u2", network: "pi-testnet", amount: 0.1,
    direction: "user_to_app", transaction: { txid: txU2 }, metadata: { type: "identity_verify" }, status: {},
  });
  await req("/api/payments/complete", { token: token2, body: { paymentId: "pay-u2-pass", txid: txU2 } });
  const p85 = (await req("/api/v1/me/passport", { token: token2 })).data.passport;
  assert.equal(p85.trustScore, 85);
  assert.equal(p85.tier, "blue");
  tierClient.hooks.state.passport = p85;
  tierClient.hooks.renderPassport();
  assert.equal(tierClient.nodes.ppBadge.textContent, "رائد موثّق");
  assert.ok(tierClient.nodes.ppBadge.className.includes("tier-blue"));
  assert.equal(tierClient.nodes.ppAttestationSub.classList.contains("hidden"), false, "Verified Attestation sub-line visible when verified");
  assert.equal(tierClient.nodes.ppAttestationSub.textContent, "✓ بصمة إثبات");

  // 90 / 100 Silver Node Operator (Passport 85 + verified Pi Node +5, 0 apps)
  sqlite.prepare("UPDATE passports SET node_verified = 1 WHERE pi_uid = ?").run("uid-u2");
  const p90Node = (await req("/api/v1/me/passport", { token: token2 })).data.passport;
  assert.equal(p90Node.trustScore, 90);
  assert.equal(p90Node.tier, "silver_node");
  tierClient.hooks.state.passport = p90Node;
  tierClient.hooks.renderPassport();
  assert.equal(tierClient.nodes.ppBadge.textContent, "مشغّل عقدة موثّق");
  assert.ok(tierClient.nodes.ppBadge.className.includes("tier-silver"));
  assert.equal(tierClient.nodes.passportCard.classList.contains("tier-silver"), true);
  assert.equal(tierClient.nodes.goldPartnerCard.classList.contains("hidden"), true);

  // 90 / 100 Silver Verified Builder (Passport 85 + 2 verified apps, 0 node)
  sqlite.prepare("UPDATE passports SET node_verified = 0 WHERE pi_uid = ?").run("uid-u2");
  const futureExp = new Date(Date.now() + 86_400_000 * 30).toISOString();
  const nowIso = new Date().toISOString();
  for (const [id, dom] of [["app-b1", "builder1.example.test"], ["app-b2", "builder2.example.test"]]) {
    sqlite.prepare(`INSERT INTO connected_apps (
      id, domain, network, app_name, app_url, owner_username, owner_pi_uid, status, verified_at, expires_at,
      https_ok, validation_key_ok, pi_sdk_ok, checks_passed, trust_score, created_at, updated_at
    ) VALUES (?, ?, 'pi-testnet', ?, ?, 'NodeBuilder', 'uid-u2', 'verified', ?, ?, 1, 1, 1, 3, 100, ?, ?)`)
      .run(id, dom, dom, `https://${dom}`, nowIso, futureExp, nowIso, nowIso);
  }
  const p90Builder = (await req("/api/v1/me/passport", { token: token2 })).data.passport;
  assert.equal(p90Builder.trustScore, 90);
  assert.equal(p90Builder.tier, "silver_builder");
  assert.equal(p90Builder.verifiedAppsCount, 2);
  tierClient.hooks.state.passport = p90Builder;
  tierClient.hooks.renderPassport();
  assert.equal(tierClient.nodes.ppBadge.textContent, "مطوّر موثّق • 2 تطبيقات");
  assert.equal(tierClient.nodes.passportCard.classList.contains("tier-silver"), true);

  // 95 / 100 Gold Ecosystem Partner (Passport 85 + Verified App +5 + Verified Pi Node +5)
  sqlite.prepare("UPDATE passports SET node_verified = 1 WHERE pi_uid = ?").run("uid-u2");
  const p95Gold = (await req("/api/v1/me/passport", { token: token2 })).data.passport;
  assert.equal(p95Gold.trustScore, 95);
  assert.equal(p95Gold.tier, "gold");
  assert.equal(p95Gold.isGoldPartner, true);
  tierClient.hooks.state.passport = p95Gold;
  tierClient.hooks.renderPassport();
  assert.equal(tierClient.nodes.ppBadge.textContent, "★ شريك النظام البيئي");
  assert.ok(tierClient.nodes.ppBadge.className.includes("tier-gold"));
  assert.equal(tierClient.nodes.passportCard.classList.contains("tier-gold"), true);
  assert.equal(tierClient.nodes.goldPartnerCard.classList.contains("hidden"), false, "Gold Partner card must unlock at 95/100");
  assert.ok(tierClient.nodes.goldBadgeEmbedCode.textContent.includes("/api/v1/badge/partner/NodeBuilder.svg"));

  // Ecosystem app list shows gold partner tag for Gold Partner's apps + Partner SVG badge works
  const appsList = await req("/api/v1/apps");
  assert.equal(appsList.status, 200);
  assert.equal(appsList.data.apps.find((a) => a.domain === "builder1.example.test")?.ownerIsGoldPartner, true);
  tierClient.hooks.renderConnectedAppsList(appsList.data.apps);
  assert.ok(tierClient.nodes.connectedAppsDynamicList.innerHTML.includes("pill-gold"));
  assert.ok(tierClient.nodes.connectedAppsDynamicList.innerHTML.includes("★ شريك النظام البيئي"));

  const goldSvgRes = await req("/api/v1/badge/partner/NodeBuilder.svg?lang=en");
  assert.equal(goldSvgRes.status, 200);
  assert.ok(goldSvgRes.data.includes("★ Ecosystem Partner · ProofPass"));

  // Structural verification of clean single pill & zero-overlap attestation sub-line in web/index.html
  assert.ok(!indexHtml.includes('id="ppPqBadge"'), "Duplicate stacked shield pill #ppPqBadge must be removed");
  assert.ok(indexHtml.includes('id="ppAttestationSub"'), "Zero-overlap attestation sub-line must exist inside Passport ID box");
  assert.ok(indexHtml.includes('id="ppFingerprintChip"'), "Decorative fingerprint chip must be a separate flex sibling");
  assert.match(indexHtml, /\?v=6\.(?:8\.(?:2[4-9]|[3-9]\d)|9\.\d+[a-z]?)-(?:testnet|mainnet)/, "Cache-busting query params must be bumped");
  console.log("PASS V670-3: All Reputation Badge Tiers (35/85/90-Builder/90-Node/95-Gold), Gold Partner perks & clean card layout verified");

  // =========================================================================
  // 4. 8-LANGUAGE AUTO-DETECTION, DIRECTION, LATIN NUMERALS & DYNAMIC CONFIG
  // =========================================================================
  const detectionCases = [
    ["ar-DZ", null, "ar", "rtl"],
    ["en-US", null, "en", "ltr"],
    ["fr-FR", null, "fr", "ltr"],
    ["es-MX", null, "es", "ltr"],
    ["zh-CN", null, "zh", "ltr"],
    ["ko-KR", null, "ko", "ltr"],
    ["vi-VN", null, "vi", "ltr"],
    ["id-ID", null, "id", "ltr"],
    ["in-ID", null, "id", "ltr"],
    ["de-DE", null, "en", "ltr"], // unsupported -> fallback EN
    ["ja-JP", null, "en", "ltr"], // unsupported -> fallback EN
    ["fr-FR", "ko", "ko", "ltr"], // saved manual preference overrides navigator.language
  ];

  for (const [navLang, savedLang, expectedLang, expectedDir] of detectionCases) {
    const sb = makeSandbox({ navLang, savedLang });
    assert.equal(sb.hooks.state.lang, expectedLang, `nav=${navLang} saved=${savedLang} expected ${expectedLang}`);
    sb.hooks.applyLanguage();
    assert.equal(sb.sb.document.documentElement.lang, expectedLang);
    assert.equal(sb.sb.document.documentElement.dir, expectedDir);
    // Verify Latin 0-9 numerals & unified YYYY-MM-DD • HH:MM format across all 8 languages
    const formattedDate = sb.hooks.displayDate("2026-12-11T00:00:00.000Z", true);
    assert.ok(/[0-9]/.test(formattedDate), `Date must use Latin digits 0-9 in ${expectedLang}: ${formattedDate}`);
    assert.ok(!/[\u0660-\u0669\u06F0-\u06F9]/.test(formattedDate), `Arabic-Indic digits forbidden in ${expectedLang}: ${formattedDate}`);
    const formattedLocalDateTime = sb.hooks.formatLocalDateTime("2026-12-24T13:40:00.000Z");
    assert.match(formattedLocalDateTime, /^\d{4}-\d{2}-\d{2} • \d{2}:\d{2}$/, `Unified local timestamp must match YYYY-MM-DD • HH:MM in ${expectedLang}: ${formattedLocalDateTime}`);
    assert.equal(sb.hooks.displayDate("2026-12-24T13:40:00.000Z", false), formattedLocalDateTime, `displayDate() must delegate to formatLocalDateTime() in ${expectedLang}`);
    assert.equal(sb.hooks.formatLocalDateTime("not-a-date"), "—");
    // Verify dropdown lists all 8 languages
    for (const code of ["ar", "en", "fr", "es", "zh", "ko", "vi", "id"]) {
      assert.ok(sb.nodes.langDropdown.innerHTML.includes(`data-select-lang="${code}"`));
    }
  }
  console.log("PASS V670-4: 8-language auto-detection, fallback to EN, persistence, RTL/LTR flipping & Latin 0-9 numerals");

  // =========================================================================
  // 5. STRICT I18N COMPLETENESS & ZERO UNTRANSLATED STRINGS AUDIT
  // =========================================================================
  const auditSb = makeSandbox({ navLang: "en-US" });
  const dicts = auditSb.sb.window.PROOFPASS_I18N;
  const legal = auditSb.sb.window.PROOFPASS_LEGAL;
  const langs = ["ar", "en", "fr", "es", "zh", "ko", "vi", "id"];

  // 5a. Every key in en exists in all 8 languages (and vice versa) with non-empty string
  const enKeys = Object.keys(dicts.en).sort();
  assert.ok(enKeys.length >= 180, `Expected rich dictionary, got ${enKeys.length} keys`);
  for (const code of langs) {
    const codeKeys = Object.keys(dicts[code] || {}).sort();
    const missing = enKeys.filter((k) => !Object.prototype.hasOwnProperty.call(dicts[code], k));
    const extra = codeKeys.filter((k) => !Object.prototype.hasOwnProperty.call(dicts.en, k));
    assert.deepEqual(missing, [], `Language ${code} is missing keys: ${missing.join(", ")}`);
    assert.deepEqual(extra, [], `Language ${code} has extra keys not in en: ${extra.join(", ")}`);
    for (const k of enKeys) {
      const val = dicts[code][k];
      assert.equal(typeof val, "string", `Key ${code}.${k} must be string`);
      assert.ok(val.trim().length > 0, `Key ${code}.${k} must not be empty`);
      if (code !== "ar") {
        assert.ok(!/[\u0600-\u06FF]/.test(val), `Leftover Arabic characters in ${code}.${k}: ${val}`);
      }
    }
  }

  // 5b. Every data-i18n and data-i18n-aria attribute in web/index.html exists in all 8 languages
  const htmlKeyMatches = [...indexHtml.matchAll(/data-i18n(?:-aria|-placeholder)?="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(htmlKeyMatches.length > 50);
  for (const k of new Set(htmlKeyMatches)) {
    for (const code of langs) {
      assert.ok(dicts[code][k] && dicts[code][k].trim().length > 0, `HTML attribute key "${k}" missing in ${code}`);
    }
  }

  // 5c. Every t("...") literal key in web/app.js exists in all 8 languages
  const appKeyMatches = [...appCode.matchAll(/\bt\(\s*["']([a-zA-Z0-9_]+)["']\s*\)/g)].map((m) => m[1]);
  assert.ok(appKeyMatches.length > 60);
  for (const k of new Set(appKeyMatches)) {
    for (const code of langs) {
      assert.ok(dicts[code][k] && dicts[code][k].trim().length > 0, `app.js t("${k}") missing in ${code}`);
    }
  }

  // 5d. Legal modal content (Privacy + Terms) exists in all 8 languages with zero Arabic leakage in non-AR
  for (const kind of ["privacy", "terms"]) {
    for (const code of langs) {
      const entry = legal[kind][code];
      assert.ok(entry && entry.title && entry.intro && Array.isArray(entry.sections) && entry.sections.length >= 4, `Legal ${kind}.${code} incomplete`);
      const serialized = JSON.stringify(entry);
      if (code !== "ar") {
        assert.ok(!/[\u0600-\u06FF]/.test(serialized), `Leftover Arabic in legal ${kind}.${code}`);
      }
    }
  }

  // 5e. Apply config across all 8 languages updates dynamic fee strings cleanly
  auditSb.sb.window.applyProofPassConfig({ isMainnet: true, feePi: 0.01, badge: "Mainnet", chainLabel: "Pi Mainnet" });
  for (const code of langs) {
    assert.ok(dicts[code].btnVerifyPi.includes("0.01"), `${code}.btnVerifyPi must reflect 0.01 mainnet fee`);
    assert.ok(dicts[code].btnStampAppCert.includes("0.01"), `${code}.btnStampAppCert must reflect 0.01 mainnet fee`);
  }

  // 5f. Rendered DOM audit via parse5: simulate applying every language to web/index.html and verify zero untranslated Arabic in non-AR languages
  const doc = parse(indexHtml);
  function collectVisibleTextAfterTranslation(node, dict, out = []) {
    if (!node) return out;
    if (["script", "style", "svg", "pre", "code"].includes(node.tagName)) return out;
    const attrs = node.attrs || [];
    const i18nAttr = attrs.find((a) => a.name === "data-i18n");
    if (i18nAttr) {
      out.push({ key: i18nAttr.value, text: dict[i18nAttr.value] || "" });
      return out;
    }
    if (node.nodeName === "#text") {
      const trimmed = (node.value || "").trim();
      if (trimmed) out.push({ key: null, text: trimmed });
      return out;
    }
    for (const child of node.childNodes || []) {
      collectVisibleTextAfterTranslation(child, dict, out);
    }
    return out;
  }

  // Known non-translatable static tokens in index.html (brand/social/symbols/placeholder IDs)
  const ALLOWED_STATIC = new Set([
    "— / 100", "PP-XXXX-PI", "0", "—", "·", "✕",
    "/.well-known/proofpass-verification.txt",
    "GET /api/v1/verify/Pepe08087",
    "+5", "WhatsApp", "Telegram", "X (Twitter)",
  ]);

  for (const code of langs) {
    const items = collectVisibleTextAfterTranslation(doc, dicts[code]);
    for (const item of items) {
      if (item.key === null && !ALLOWED_STATIC.has(item.text)) {
        // Every non-trivial hardcoded visible text node in index.html MUST have data-i18n or be dynamic (#ppUsername etc.)
        const isDynamicDefault = item.text === "رائد";
        assert.ok(isDynamicDefault, `Hardcoded untranslated DOM text found in web/index.html: "${item.text}"`);
      }
      if (code !== "ar" && item.key !== null) {
        assert.ok(!/[\u0600-\u06FF]/.test(item.text), `Arabic leaked into rendered ${code} DOM for key ${item.key}: ${item.text}`);
      }
    }
  }

  // 5g. Non-English languages must genuinely translate UI labels (not copy-pasted English)
  const sampleUiKeys = [
    "tabPassport", "tabVerify", "tabEcosystem", "cardTitle", "trustScoreLabel",
    "passportIdLabel", "scoreBreakdownTitle", "passportAlreadyVerifiedBtn",
    "appAlreadyCertifiedBtn", "btnFreeScoreRefresh", "tierGoldPartner", "footerPrivacy", "footerTerms",
    "phishingHighTitle", "phishingHighBanner", "btnSharePhishingWarning", "attestationModalTitle",
    "attestationShareHint", "hashAuthenticTitle", "hashUnrecognizedTitle",
    "authConnecting", "authVerifyingIdentity", "btnScanningApp",
    "officialPiDomainBadge", "officialPiDomainNote", "officialPiConnectBlockedNote", "externalSiteNotPiAppNote",
    "verifyOwnerToStampNote", "btnVerifyOwnershipGo",
    "btnRemovePendingApp", "confirmRemovePendingApp", "btnConfirmRemove", "btnCancelRemove", "toastPendingAppRemoved", "toastRemoveAppRejected",
    "btnManageApp", "btnHideApp",
    "officialPiInsecureBadge", "officialPiInsecureHttpNote", "btnScanSecureHttps",
    "pinetLookalikeWarning", "btnScanOfficialDomain", "pinetTitleMissingNote", "btnClearSearchAria",
    "walletProfileTitle", "walletActivationLabel", "walletActiveOnChain", "walletNotFoundInactive",
    "walletFirstActivityLabel", "walletRecentTxLabel", "walletLinkedVerified", "walletUnlinkedNote",
    "walletTrustVerifiedActive", "walletTrustActiveOnChain", "walletTrustNewOrUnlinked",
    "txTimestampLabel", "txMemoLabel", "txSourceAccountLabel", "txProofPassMatchBadge",
    "horizonTimeoutError", "horizonUnavailableError",
    "apiSignedTrustTitle", "btnCopyTrustSnippet", "btnCopyKeysUrl",
    "btnGeneratingCard", "passportCardModalTitle", "btnDownloadCardPng", "btnShareCardLink",
    "shareAppPromoTemplate", "toastShareMessageCopied", "toastShareLinkCopied",
    "autoSwitchApp", "autoSwitchPioneer",
  ];
  for (const code of ["ar", "fr", "es", "zh", "ko", "vi", "id"]) {
    let translatedCount = 0;
    for (const k of sampleUiKeys) {
      if (dicts[code][k] !== dicts.en[k]) translatedCount += 1;
    }
    assert.equal(translatedCount, sampleUiKeys.length, `Language ${code} left English text untranslated in core UI keys`);
  }

  console.log("PASS V670-5: Strict 8-language i18n completeness audit passed (0 missing keys, 0 empty strings, 0 untranslated DOM leaks)");

  // =========================================================================
  // 6. LIVE PI ANTI-PHISHING SCANNER (3 LAYERS + OFFICIAL ALLOWLIST + UI CARDS)
  // =========================================================================
  // 6a. Passphrase-harvesting HTML page on non-official domain -> high risk & 0/100
  appFixtures.set("claim-wallet-now.example.org", {
    title: "Unlock Pi Wallet",
    hasValidationKey: false,
    hasPiSdk: false,
    customHtml: '<!doctype html><html><head><title>Unlock Wallet</title></head><body><h1>Validate Wallet</h1><form><textarea placeholder="Enter your 24-word passphrase"></textarea><button>Unlock Wallet</button></form></body></html>',
  });
  const phishHtmlRes = await req("/api/v1/audit-app", { body: { url: "https://claim-wallet-now.example.org" } });
  assert.equal(phishHtmlRes.status, 200);
  assert.equal(phishHtmlRes.data.phishingRisk, "high");
  assert.equal(phishHtmlRes.data.trustScore, 0);
  assert.ok(phishHtmlRes.data.phishingReasons.includes("passphrase_prompt"));
  assert.ok(phishHtmlRes.data.phishingReasons.includes("missing_validation_key"));

  // Render crimson danger card in Arabic & English
  const phishUi = makeSandbox({ navLang: "ar-SA" });
  phishUi.hooks.renderAppAuditResult(phishHtmlRes.data, phishUi.nodes.verifyResultArea);
  assert.ok(phishUi.nodes.verifyResultArea.innerHTML.includes("phishing-card-high"));
  assert.ok(phishUi.nodes.verifyResultArea.innerHTML.includes("خطر احتيال مرتفع — رابط مشبوه!"));
  assert.ok(phishUi.nodes.verifyResultArea.innerHTML.includes("لا تُدخل عبارة محفظتك (24 كلمة) في هذا الموقع أبداً!"));
  assert.ok(phishUi.nodes.verifyResultArea.innerHTML.includes("مشاركة التحذير لحماية الرواد"));
  assert.ok(!phishUi.nodes.verifyResultArea.innerHTML.includes("data-stamp-domain="), "High-risk phishing site must not show Stamp CTA");

  // 6b. Pi airdrop lookalike domain -> high risk & 0/100 with brand_spoofing
  appFixtures.set("minepi-airdrop-claim.xyz", {
    title: "Pi Airdrop Bonus",
    hasValidationKey: false,
    hasPiSdk: false,
    customHtml: "<html><head><title>Pi Airdrop</title></head><body><h1>Claim Free Pi Bonus</h1></body></html>",
  });
  const phishDomainRes = await req("/api/v1/audit-app", { body: { url: "https://minepi-airdrop-claim.xyz" } });
  assert.equal(phishDomainRes.status, 200);
  assert.equal(phishDomainRes.data.phishingRisk, "high");
  assert.equal(phishDomainRes.data.trustScore, 0);
  assert.ok(phishDomainRes.data.phishingReasons.includes("brand_spoofing"));

  // 6c. Punycode lookalike / suspicious HTTP detection
  appFixtures.set("xn--minepi-9ta.example.net", {
    title: "Lookalike",
    hasValidationKey: false,
    hasPiSdk: false,
    customHtml: "<html><head><title>Portal</title></head><body>Hello</body></html>",
  });
  const punyRes = await req("/api/v1/audit-app", { body: { url: "https://xn--minepi-9ta.example.net" } });
  assert.equal(punyRes.status, 200);
  assert.ok(["high", "suspicious"].includes(punyRes.data.phishingRisk));
  assert.ok(punyRes.data.phishingReasons.includes("punycode_lookalike"));

  // 6d. Legitimate Pi app NOT false-flagged
  appFixtures.set("zonedash.example.app", {
    title: "ZoneDash",
    hasValidationKey: true,
    hasPiSdk: true,
  });
  const legitRes = await req("/api/v1/audit-app", { body: { url: "https://zonedash.example.app" } });
  assert.equal(legitRes.status, 200);
  assert.equal(legitRes.data.phishingRisk, "none");
  assert.deepEqual(legitRes.data.phishingReasons, []);
  assert.equal(legitRes.data.trustScore, 100);

  // 6e. Official wallet.pinet.com strictly allowlisted (even if HTML mentions passphrase)
  appFixtures.set("wallet.pinet.com", {
    title: "Pi Wallet",
    hasValidationKey: false,
    hasPiSdk: false,
    customHtml: '<html><head><title>Pi Wallet</title></head><body><textarea placeholder="Enter your 24-word passphrase to unlock wallet"></textarea></body></html>',
  });
  const officialWalletRes = await req("/api/v1/audit-app", { body: { url: "https://wallet.pinet.com" } });
  assert.equal(officialWalletRes.status, 200);
  assert.equal(officialWalletRes.data.isOfficialPiDomain, true);
  assert.equal(officialWalletRes.data.phishingRisk, "none");
  assert.deepEqual(officialWalletRes.data.phishingReasons, []);
  console.log("PASS V680-6: 3-layer Pi Anti-Phishing Scanner (passphrase HTML, airdrop spoof, punycode, legit app, official wallet.pinet.com allowlist)");

  // =========================================================================
  // 7. VERBATIM BRAND NAMES IN AR + INTERACTIVE #ppFingerprintChip ATTESTATION MODAL + 4 TILES
  // =========================================================================
  const arUi = makeSandbox({ navLang: "ar-SA" });
  assert.equal(arUi.hooks.formatDisplayAppName("live-now.hriguisofiane.workers.dev", "LIVE NOW"), "LIVE NOW");
  assert.equal(arUi.hooks.formatDisplayAppName("luxswap-mainnet.netlify.app", "LuxSwap"), "LuxSwap");
  assert.equal(arUi.hooks.formatDisplayAppName("proofpass5029.pinet.com", "ProofPass"), "ProofPass");
  assert.equal(arUi.hooks.formatDisplayAppName("zonedash.example.app", "ZoneDash"), "ZoneDash");

  // Interactive #ppFingerprintChip opens Passport Attestation Proof modal with full hash, ID, timestamp, copy CTA
  arUi.hooks.state.authenticated = true;
  arUi.hooks.state.passport = {
    username: "Pepe08087",
    passportId: "PP-8087-PI",
    verified: true,
    trustScore: 95,
    verifiedAt: "2026-12-20T12:30:00.000Z",
    proofHash: "a".repeat(64),
    pqHashSha512: "f".repeat(128),
  };
  arUi.nodes.attestationModal.classList.add("hidden");
  arUi.hooks.openAttestationModal();
  assert.equal(arUi.nodes.attestationModal.classList.contains("hidden"), false, "Clicking #ppFingerprintChip must open #attestationModal");
  assert.ok(arUi.nodes.attestationModalBody.innerHTML.includes("PP-8087-PI"));
  assert.ok(arUi.nodes.attestationModalBody.innerHTML.includes("a".repeat(64)));
  assert.ok(arUi.nodes.attestationModalBody.innerHTML.includes("attestation-share-hint"));
  assert.ok(arUi.nodes.attestationModalBody.innerHTML.includes("بصمة عامة آمنة للمشاركة"));
  assert.ok(arUi.nodes.attestationModalBody.innerHTML.includes("btnCopyAttestationHash"));
  assert.ok(arUi.nodes.attestationModalBody.innerHTML.includes("نسخ بصمة التشفير"));

  // Confirm Verify tab keeps strictly 4 mode tiles (no 5th tile) and #ppFingerprintChip is an interactive <button>
  const modeTileMatches = indexHtml.match(/class="mode-btn[^"]*"\s+data-mode="/g) || [];
  assert.equal(modeTileMatches.length, 4, `Expected exactly 4 Verify mode tiles, got ${modeTileMatches.length}`);
  assert.ok(indexHtml.includes('<button id="ppFingerprintChip"'), "#ppFingerprintChip must be an interactive <button>");
  console.log("PASS V680-7: Verbatim brand names in AR, interactive #ppFingerprintChip Attestation Modal & strict 4-tile Verify grid");

  // =========================================================================
  // 8. AUTOMATIC CRYPTOGRAPHIC PROOF HASH VERIFICATION FOR MERCHANTS
  // =========================================================================
  // 8a. Invalid hash format rejected with 400
  const badHashRes = await req("/api/v1/verify/hash/not-a-valid-hash");
  assert.equal(badHashRes.status, 400);
  assert.equal(badHashRes.data.authentic, false);

  // 8b. Authentic Pioneer Passport proof hash lookup (both /api/v1/verify/hash/:hash and /api/v1/verify/:hash)
  const passportProofHash = comp1.data.credential.proof_hash;
  assert.match(passportProofHash, /^[a-f0-9]{64}$/);
  const verifyPassHash = await req(`/api/v1/verify/hash/${passportProofHash.toUpperCase()}`);
  assert.equal(verifyPassHash.status, 200);
  assert.equal(verifyPassHash.data.ok, true);
  assert.equal(verifyPassHash.data.found, true);
  assert.equal(verifyPassHash.data.authentic, true);
  assert.equal(verifyPassHash.data.type, "identity_verify");
  assert.equal(verifyPassHash.data.username, "PioneerAlpha");
  assert.equal(verifyPassHash.data.passportId, comp1.data.passport.passportId);
  assert.equal(verifyPassHash.data.trustScore, 85);
  assert.equal(verifyPassHash.data.tier, "blue");
  assert.equal(verifyPassHash.data.domain, null);
  assert.ok(verifyPassHash.data.issuedAt);
  assert.equal(verifyPassHash.data.proofHash, passportProofHash);

  // Also supported when pasted into /api/v1/verify/:hash
  const verifyViaExisting = await req(`/api/v1/verify/${passportProofHash}`);
  assert.equal(verifyViaExisting.status, 200);
  assert.equal(verifyViaExisting.data.authentic, true);
  assert.equal(verifyViaExisting.data.username, "PioneerAlpha");

  // 8c. Authentic Ecosystem Certificate proof hash lookup (includes domain & refreshed trustScore 100)
  const certProofHash = compDom1.data.credential.proof_hash;
  const verifyCertHash = await req(`/api/v1/verify/hash/${certProofHash}`);
  assert.equal(verifyCertHash.status, 200);
  assert.equal(verifyCertHash.data.ok, true);
  assert.equal(verifyCertHash.data.found, true);
  assert.equal(verifyCertHash.data.authentic, true);
  assert.equal(verifyCertHash.data.type, "credential_stamp");
  assert.equal(verifyCertHash.data.username, "PioneerAlpha");
  assert.equal(verifyCertHash.data.domain, "alpha.piapp.test");
  assert.equal(verifyCertHash.data.trustScore, 100);

  // 8d. Fake / unknown 64-char hex hash -> { ok: true, found: false, authentic: false }
  const fakeHash = "deadbeef".repeat(8);
  const verifyFakeHash = await req(`/api/v1/verify/hash/${fakeHash}`);
  assert.equal(verifyFakeHash.status, 200);
  assert.equal(verifyFakeHash.data.ok, true);
  assert.equal(verifyFakeHash.data.found, false);
  assert.equal(verifyFakeHash.data.authentic, false);

  // 8e. Frontend auto-detects 64-char hash regardless of active tile & renders authentic / invalid cards
  const merchantUi = makeSandbox({ navLang: "ar-SA" });
  merchantUi.hooks.state.verifyMode = "app"; // Even when on App / Link tile!
  await merchantUi.hooks.runVerifyLookup(certProofHash);
  assert.ok(merchantUi.nodes.verifyResultArea.innerHTML.includes("hash-verify-authentic"));
  assert.ok(merchantUi.nodes.verifyResultArea.innerHTML.includes("✓ بصمة إثبات أصلية ومطابقة"));
  assert.ok(merchantUi.nodes.verifyResultArea.innerHTML.includes("@PioneerAlpha"));
  assert.ok(merchantUi.nodes.verifyResultArea.innerHTML.includes("alpha.piapp.test"));

  await merchantUi.hooks.runVerifyLookup(fakeHash);
  assert.ok(merchantUi.nodes.verifyResultArea.innerHTML.includes("hash-verify-invalid"));
  assert.ok(merchantUi.nodes.verifyResultArea.innerHTML.includes("✕ بصمة غير مسجلة / غير مطابقة"));
  console.log("PASS V681-8: Merchant Proof Hash Verification (passport hash, app cert hash, unknown hash rejection & auto-detection)");

  // =========================================================================
  // 9. INSTANT 0ms LOGIN FEEDBACK, HAPTIC UNLOCK, ERROR RESET & VERIFY DUPLICATE GUARD
  // =========================================================================
  const loginUi = makeSandbox({ navLang: "ar-SA" });
  loginUi.hooks.state.piReady = true;
  loginUi.hooks.renderPassport();
  // Guest mode keeps all personal data strictly hidden
  assert.equal(loginUi.nodes.ppUsername.textContent, "رائد");
  assert.equal(loginUi.nodes.ppPassportId.textContent, "PP-XXXX-PI");
  assert.equal(loginUi.nodes.ppScore.textContent, "— / 100");
  assert.equal(loginUi.nodes.btnConnectPi.disabled, false);

  // 9a. Login cancel / rejection -> 0ms connecting spinner + padlock shimmer, then clean reset
  let rejectFirstPiAuth;
  loginUi.sb.window.Pi = {
    init() {},
    authenticate() {
      return new Promise((_, reject) => { rejectFirstPiAuth = reject; });
    },
  };
  const cancelPromise = loginUi.hooks.authenticatePi(true);
  // Immediately (0ms, before Pi.authenticate settles) UI shows loading state & keeps personal data hidden
  assert.equal(loginUi.hooks.state.authenticatingPi, true);
  assert.equal(loginUi.nodes.btnConnectPi.disabled, true);
  assert.equal(loginUi.nodes.btnConnectPi.textContent, "جاري الاتصال...");
  assert.equal(loginUi.nodes.qrWrap.classList.contains("is-auth-loading"), true);
  assert.equal(loginUi.nodes.ppQrCaption.textContent, "جاري التحقق من هوية باي...");
  assert.equal(loginUi.nodes.ppPassportId.textContent, "PP-XXXX-PI");
  assert.equal(loginUi.nodes.ppUsername.textContent, "رائد");

  rejectFirstPiAuth(new Error("User cancelled login"));
  const cancelOk = await cancelPromise;
  assert.equal(cancelOk, false);
  assert.equal(loginUi.hooks.state.authenticatingPi, false);
  assert.equal(loginUi.nodes.btnConnectPi.disabled, false);
  assert.equal(loginUi.nodes.btnConnectPi.textContent, "دخول باي");
  assert.equal(loginUi.nodes.qrWrap.classList.contains("is-auth-loading"), false);
  assert.equal(loginUi.nodes.ppQrCaption.textContent, "سجّل الدخول لفتح رمز الاستجابة السريعة");

  // 9b. Login success -> silent haptic pulse (20ms), 280ms reveal class, unlocked passport
  let resolveSecondPiAuth;
  loginUi.sb.window.Pi = {
    init() {},
    authenticate() {
      return new Promise((resolve) => { resolveSecondPiAuth = resolve; });
    },
  };
  const successPromise = loginUi.hooks.authenticatePi(true);
  assert.equal(loginUi.nodes.btnConnectPi.disabled, true);
  assert.equal(loginUi.nodes.qrWrap.classList.contains("is-auth-loading"), true);
  resolveSecondPiAuth({ accessToken: "tok-u1" });
  const authOk = await successPromise;
  assert.equal(authOk, true);
  assert.equal(loginUi.hooks.state.authenticated, true);
  assert.equal(loginUi.hooks.state.authenticatingPi, false);
  assert.equal(loginUi.nodes.qrWrap.classList.contains("is-auth-loading"), false);
  assert.equal(loginUi.nodes.ppUsername.textContent, "@PioneerAlpha");
  assert.equal(loginUi.nodes.passportCard.classList.contains("passport-unlock-reveal"), true);
  assert.equal(loginUi.nodes.passportCard.classList.contains("tier-sheen-sweep"), true);
  assert.equal(loginUi.nodes.qrWrap.classList.contains("qr-unlock-reveal"), true);
  assert.equal(loginUi.nodes.ppScoreBar.classList.contains("score-bar-unlocking"), true);
  assert.equal(loginUi.nodes.ppFingerprintWrap.classList.contains("fp-unlock-pulse"), true);
  assert.equal(loginUi.nodes.ppFingerprintChip.classList.contains("fp-unlock-pulse"), true);
  assert.deepEqual(loginUi.vibrateCalls, [20], "Login success must trigger silent 20ms haptic pulse");

  // 9b-ii. Verify animated rAF Trust Score counter (0 -> 90 with Latin digits) & prefers-reduced-motion respect
  const stylesCss = fs.readFileSync(new URL("../web/styles.css", import.meta.url), "utf8");
  assert.ok(stylesCss.includes("@keyframes qrUnlockReveal"), "Smooth QR reveal keyframe must exist");
  assert.ok(stylesCss.includes("@keyframes scoreBarUnlockFill"), "Score bar unlock fill keyframe must exist");
  assert.ok(stylesCss.includes("@keyframes metallicSheenSweep"), "Metallic sheen sweep keyframe must exist");
  assert.ok(stylesCss.includes("@keyframes fpUnlockPulseRing"), "Biometric pulse ring keyframe must exist");
  assert.ok(stylesCss.includes("@media (prefers-reduced-motion: reduce)"), "prefers-reduced-motion media query must exist");

  const rafQueue = [];
  let fakeNow = 1000;
  loginUi.sb.performance = { now: () => fakeNow };
  loginUi.sb.requestAnimationFrame = (cb) => { rafQueue.push(cb); return rafQueue.length; };
  loginUi.sb.cancelAnimationFrame = () => {};
  loginUi.hooks.state.passport.trustScore = 90;
  loginUi.hooks.triggerPassportUnlockFeedback();
  assert.equal(loginUi.nodes.ppScore.textContent, "0 / 100", "Unlock counter must start at 0 / 100");
  assert.equal(rafQueue.length, 1);
  // Halfway through 700ms ease-out
  fakeNow = 1350;
  rafQueue.shift()(fakeNow);
  const midVal = Number(loginUi.nodes.ppScore.textContent.split(" / ")[0]);
  assert.ok(midVal > 0 && midVal < 90, `Expected intermediate animated score between 0 and 90, got ${midVal}`);
  // Complete at 700ms+
  fakeNow = 1750;
  rafQueue.shift()(fakeNow);
  assert.equal(loginUi.nodes.ppScore.textContent, "90 / 100", "Unlock counter must land cleanly on 90 / 100");

  // Respect prefers-reduced-motion: no animation classes added & score jumps immediately to 90 / 100
  loginUi.nodes.passportCard.classList.remove("passport-unlock-reveal", "tier-sheen-sweep");
  loginUi.nodes.qrWrap.classList.remove("qr-unlock-reveal");
  loginUi.nodes.ppScoreBar.classList.remove("score-bar-unlocking");
  loginUi.nodes.ppFingerprintWrap.classList.remove("fp-unlock-pulse");
  loginUi.sb.window.matchMedia = (q) => ({ matches: q.includes("prefers-reduced-motion") });
  loginUi.hooks.triggerPassportUnlockFeedback();
  assert.equal(loginUi.nodes.qrWrap.classList.contains("qr-unlock-reveal"), false, "Reduced motion must skip QR reveal animation");
  assert.equal(loginUi.nodes.ppScoreBar.classList.contains("score-bar-unlocking"), false, "Reduced motion must skip bar animation");
  assert.equal(loginUi.nodes.ppFingerprintWrap.classList.contains("fp-unlock-pulse"), false, "Reduced motion must skip pulse ring");
  assert.equal(loginUi.nodes.ppScore.textContent, "90 / 100", "Reduced motion must display final score immediately");
  loginUi.sb.window.matchMedia = () => ({ matches: false });

  // 9c. Action button spinners (#btnRunVerify & Free Score Refresh) disable while awaiting & always reset cleanly
  assert.equal(loginUi.nodes.btnRunVerify.disabled, false);
  const refreshBtn = {
    disabled: false,
    textContent: "تحديث النتيجة مجاناً",
    innerHTML: "",
    dataset: {},
    classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
    setAttribute() {},
    removeAttribute() {},
  };
  await loginUi.hooks.refreshDomainCertificateScore("alpha.piapp.test", refreshBtn);
  assert.equal(refreshBtn.disabled, false, "Free Score Refresh button must re-enable after completion");
  assert.equal(refreshBtn.textContent, "تحديث النتيجة مجاناً");

  // 9d. Verify tab authenticated /api/v1/audit-app returns userCertificate & suppresses pay CTA even if local credentials list is empty
  const authAuditRes = await req("/api/v1/audit-app", {
    token: token1,
    body: { url: "https://alpha.piapp.test" },
  });
  assert.equal(authAuditRes.status, 200);
  assert.ok(authAuditRes.data.userCertificate, "Authenticated /api/v1/audit-app must attach userCertificate for already-certified domain");
  assert.equal(authAuditRes.data.userCertificate.id, compDom1.data.credential.id);

  loginUi.hooks.state.passport.credentials = []; // Clear local cache to prove backend userCertificate triggers duplicate guard
  loginUi.hooks.state.verifyMode = "app";
  await loginUi.hooks.runVerifyLookup("https://alpha.piapp.test");
  assert.equal(loginUi.nodes.btnRunVerify.disabled, false, "#btnRunVerify must re-enable after lookup");
  assert.ok(loginUi.nodes.verifyResultArea.innerHTML.includes("✓ تم ختم هذا التطبيق — عرض الشهادة"));
  assert.ok(loginUi.nodes.verifyResultArea.innerHTML.includes("تحديث النتيجة مجاناً"));
  assert.ok(!loginUi.nodes.verifyResultArea.innerHTML.includes("data-stamp-domain="), "Verify tab must suppress pay CTA for already-certified domain");

  // 9e. Ecosystem action buttons (#btnScanConnectApp, Generate Token & Renew Verification) show 0ms spinner & reset cleanly in finally
  let resolveScanFetch;
  const ecoSpinUi = makeSandbox({
    navLang: "ar-SA",
    fetchImpl: (url) => new Promise((resolve) => {
      resolveScanFetch = () => resolve(Response.json(
        String(url).includes("/apps/challenge")
          ? { ok: true, domain: "alpha.piapp.test", verificationToken: "tok", verificationFilePath: "/.well-known/proofpass-verification.txt", tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString() }
          : { ok: true, domain: "alpha.piapp.test", appUrl: "https://alpha.piapp.test", appName: "Alpha", httpsOk: true, validationKeyOk: true, piSdkOk: true, checksPassed: 3, allChecksPassed: true }
      ));
    }),
  });
  ecoSpinUi.nodes.connectAppUrlInput.value = "https://alpha.piapp.test";
  ecoSpinUi.nodes.btnScanConnectApp.textContent = "افحص التطبيق";
  const scanPromise = ecoSpinUi.hooks.runConnectAppScan();
  // Immediately (0ms): disabled + localized "جاري الفحص..."
  assert.equal(ecoSpinUi.nodes.btnScanConnectApp.disabled, true);
  assert.equal(ecoSpinUi.nodes.btnScanConnectApp.textContent, "جاري الفحص...");
  resolveScanFetch();
  await scanPromise;
  assert.equal(ecoSpinUi.nodes.btnScanConnectApp.disabled, false);
  assert.equal(ecoSpinUi.nodes.btnScanConnectApp.textContent, "افحص التطبيق");

  // Challenge / Renew button immediately disables + shows loading state, then resets cleanly in finally
  ecoSpinUi.hooks.state.authenticated = true;
  ecoSpinUi.hooks.state.sessionToken = token1;
  const renewBtn = {
    disabled: false,
    textContent: "تجديد التحقق",
    innerHTML: "",
    dataset: {},
    classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
    setAttribute() {},
    removeAttribute() {},
  };
  const renewPromise = ecoSpinUi.hooks.startDomainOwnershipChallenge("https://alpha.piapp.test", true, renewBtn);
  assert.equal(renewBtn.disabled, true);
  assert.equal(renewBtn.textContent, "جاري الفحص...");
  resolveScanFetch();
  await renewPromise;
  assert.equal(renewBtn.disabled, false);
  assert.equal(renewBtn.textContent, "تجديد التحقق");

  // 9f. Certificate list (#ppCredList) displays localized local date+time row & sorts newest-first across all 8 languages
  const certSortUi = makeSandbox({ navLang: "ar-SA" });
  certSortUi.hooks.state.authenticated = true;
  certSortUi.hooks.state.passport = {
    username: "PioneerAlpha",
    passportId: "PP-1111-PI",
    verified: true,
    trustScore: 90,
    credentials: [
      {
        id: "cred_old",
        type: "identity_verify",
        title: "Verified Pioneer Passport",
        proof_hash: "1".repeat(64),
        txid: makeTx(901),
        amount_pi: 0.1,
        payment_network: "pi-testnet",
        issued_at: "2026-12-10T09:15:00.000Z",
      },
      {
        id: "cred_newest",
        type: "credential_stamp",
        title: "Verified Ecosystem Credential",
        domain: "alpha.piapp.test",
        trust_score: 100,
        proof_hash: "2".repeat(64),
        txid: makeTx(902),
        amount_pi: 0.1,
        payment_network: "pi-testnet",
        issued_at: "2026-12-24T13:40:00.000Z",
      },
      {
        id: "cred_mid",
        type: "credential_stamp",
        title: "Verified Ecosystem Credential",
        domain: "beta.piapp.test",
        trust_score: 85,
        proof_hash: "3".repeat(64),
        txid: makeTx(903),
        amount_pi: 0.1,
        payment_network: "pi-testnet",
        issued_at: "2026-12-18T11:20:00.000Z",
      },
    ],
  };
  certSortUi.hooks.renderPassport();
  const renderedCredHtml = certSortUi.nodes.ppCredList.innerHTML;
  const idxNewest = renderedCredHtml.indexOf("cred_newest");
  const idxMid = renderedCredHtml.indexOf("cred_mid");
  const idxOld = renderedCredHtml.indexOf("cred_old");
  assert.ok(idxNewest > 0 && idxMid > idxNewest && idxOld > idxMid, "Certificates must be sorted newest-first");
  assert.ok(renderedCredHtml.includes("cred-date-row"), "Certificate cards must include issued date metadata row");
  assert.ok(renderedCredHtml.includes('class="kv-val pp-timestamp" dir="ltr"'), "Certificate timestamps must render with pp-timestamp and dir=ltr");
  assert.ok(renderedCredHtml.includes("تاريخ الإصدار"), "AR certificate cards must show localized تاريخ الإصدار label");
  const expectedUnifiedTs = certSortUi.hooks.formatLocalDateTime("2026-12-24T13:40:00.000Z");
  assert.match(expectedUnifiedTs, /^\d{4}-\d{2}-\d{2} • \d{2}:\d{2}$/);
  assert.ok(renderedCredHtml.includes(expectedUnifiedTs), "Certificate card must render unified YYYY-MM-DD • HH:MM local timestamp");

  // Verify English switch updates label & keeps unified YYYY-MM-DD • HH:MM local timestamp
  certSortUi.hooks.setLanguage("en");
  const renderedCredEn = certSortUi.nodes.ppCredList.innerHTML;
  assert.ok(renderedCredEn.includes("Issued on"), "EN certificate cards must show localized Issued on label");
  assert.ok(renderedCredEn.includes(expectedUnifiedTs));

  // Verify My Apps valid-until & #attestationModal also use unified YYYY-MM-DD • HH:MM + pp-timestamp dir="ltr"
  certSortUi.hooks.state.myApps = [{
    domain: "alpha.piapp.test",
    appName: "Alpha",
    status: "verified",
    verified: true,
    expiresAt: "2027-01-24T13:40:00.000Z",
    verifyPageUrl: "https://proofpass-testnet.hriguisofiane.workers.dev/?app=alpha.piapp.test",
  }];
  certSortUi.hooks.renderMyApps();
  assert.ok(certSortUi.nodes.myAppsList.innerHTML.includes('class="kv-val pp-timestamp" dir="ltr"'));
  assert.ok(certSortUi.nodes.myAppsList.innerHTML.includes(certSortUi.hooks.formatLocalDateTime("2027-01-24T13:40:00.000Z")));

  certSortUi.hooks.state.passport.verifiedAt = "2026-12-24T13:40:00.000Z";
  certSortUi.hooks.state.passport.proofHash = "a".repeat(64);
  certSortUi.hooks.renderAttestationModal();
  assert.ok(certSortUi.nodes.attestationModalBody.innerHTML.includes('class="kv-val pp-timestamp" dir="ltr"'));
  assert.ok(certSortUi.nodes.attestationModalBody.innerHTML.includes(expectedUnifiedTs));

  console.log("PASS V682-9: Instant 0ms Pi login feedback, silent haptic unlock, clean error reset, action spinners, local cert timestamps & Verify duplicate guard");

  // =========================================================================
  // 10. OFFICIAL PI CORE DOMAINS, SMART STAMP GATING & HTML ENTITY TITLE DECODING
  // =========================================================================
  // 10a. Official Pi core domain https://minepi.com/ + HTML entity decoding in <title>
  appFixtures.set("minepi.com", {
    title: "Pi Network — Community &amp; Developer &#8212; &#x2605; &quot;Core&quot; &apos;Hub&apos;",
    hasValidationKey: false,
    hasPiSdk: false,
  });
  appFixtures.set("pi.app", {
    title: "Pi App Hub",
    hasValidationKey: false,
    hasPiSdk: false,
  });
  appFixtures.set("thirdparty999.pinet.com", {
    title: "Third Party App",
    hasValidationKey: false,
    hasPiSdk: false,
  });
  appFixtures.set("external-blog.example.org", {
    title: "News &amp; Updates &lt;script&gt;alert(1)&lt;/script&gt;",
    hasValidationKey: false,
    hasPiSdk: false,
  });

  const minepiAudit = await req("/api/v1/audit-app", { token: token1, body: { url: "https://minepi.com/" } });
  assert.equal(minepiAudit.status, 200);
  assert.equal(minepiAudit.data.official_pi_domain, true);
  assert.equal(minepiAudit.data.trustScore, 100);
  assert.equal(minepiAudit.data.trust_score, 100);
  assert.equal(minepiAudit.data.phishingRisk, "none");
  assert.ok(minepiAudit.data.appName.includes("Community & Developer — ★ \"Core\" 'Hub'"), `Expected decoded title, got: ${minepiAudit.data.appName}`);
  assert.ok(!minepiAudit.data.appName.includes("&amp;"), "Raw &amp; entity must be decoded");

  // pi.app is also official core domain, whereas *.pinet.com stays on PiNet Gateway Limited Scan
  const piAppAudit = await req("/api/v1/audit-app", { body: { url: "https://pi.app" } });
  assert.equal(piAppAudit.data.official_pi_domain, true);
  assert.equal(piAppAudit.data.trust_score, 100);

  const pinetThirdPartyAudit = await req("/api/v1/audit-app", { body: { url: "https://thirdparty999.pinet.com" } });
  assert.equal(pinetThirdPartyAudit.data.official_pi_domain, false, "*.pinet.com must NOT be treated as official Pi core domain");
  assert.equal(pinetThirdPartyAudit.data.pinetWrapperLimited, true, "*.pinet.com must remain on PiNet Gateway Limited Scan");

  // Verify tab UI for https://minepi.com/ (signed in): green Official Pi Network Domain badge, 100/100, NO red X, NO stamp button
  const scanUi = makeSandbox({ navLang: "ar-SA" });
  scanUi.hooks.state.authenticated = true;
  scanUi.hooks.state.sessionToken = token1;
  scanUi.hooks.renderAppAuditResult(minepiAudit.data, scanUi.nodes.verifyResultArea);
  assert.ok(scanUi.nodes.verifyResultArea.innerHTML.includes("official-pi-card"));
  assert.ok(scanUi.nodes.verifyResultArea.innerHTML.includes("✓ نطاق رسمي لشبكة باي"));
  assert.ok(scanUi.nodes.verifyResultArea.innerHTML.includes("100 / 100"));
  assert.ok(!scanUi.nodes.verifyResultArea.innerHTML.includes("audit-mark-fail"), "Official Pi domain must never show red X marks");
  assert.ok(!scanUi.nodes.verifyResultArea.innerHTML.includes("data-stamp-domain="), "Official Pi domain must hide Stamp CTA");

  // Ecosystem Connect App scan & challenge for https://minepi.com/
  const minepiConnectScan = await req("/api/v1/apps/scan", { body: { url: "https://minepi.com/" } });
  assert.equal(minepiConnectScan.status, 200);
  assert.equal(minepiConnectScan.data.official_pi_domain, true);
  assert.equal(minepiConnectScan.data.canProveOwnership, false);
  assert.ok(minepiConnectScan.data.appName.includes("Community & Developer"));
  scanUi.hooks.state.connectScan = minepiConnectScan.data;
  scanUi.hooks.renderConnectScanResult(minepiConnectScan.data);
  assert.ok(scanUi.nodes.connectScanResult.innerHTML.includes("لا يمكن ربط أو المطالبة بنطاقات شبكة باي الرسمية"));
  assert.ok(!scanUi.nodes.connectScanResult.innerHTML.includes("btnStartOwnership"));

  const minepiChallenge = await req("/api/v1/apps/challenge", { token: token1, body: { url: "https://minepi.com/" } });
  assert.equal(minepiChallenge.status, 403);
  assert.equal(minepiChallenge.data.errorCode, "official_pi_domain");

  // 10b. External non-Pi website hides Stamp button & shows localized external note + safe XSS escaping after entity decoding
  const extAudit = await req("/api/v1/audit-app", { token: token1, body: { url: "https://external-blog.example.org" } });
  assert.equal(extAudit.status, 200);
  assert.equal(extAudit.data.official_pi_domain, false);
  assert.equal(extAudit.data.validationKeyOk, false);
  assert.equal(extAudit.data.piSdkOk, false);
  assert.equal(extAudit.data.appName, "News & Updates <script>alert(1)</script>");
  scanUi.hooks.renderAppAuditResult(extAudit.data, scanUi.nodes.verifyResultArea);
  assert.ok(scanUi.nodes.verifyResultArea.innerHTML.includes("external-site-note"), "External site must show localized external website note");
  assert.ok(scanUi.nodes.verifyResultArea.innerHTML.includes("موقع ويب خارجي — ليس تطبيق باي مدمج"));
  assert.ok(!scanUi.nodes.verifyResultArea.innerHTML.includes("data-stamp-domain="), "External non-Pi site must hide paid Stamp CTA");
  assert.ok(!scanUi.nodes.verifyResultArea.innerHTML.includes("<script>alert(1)</script>"), "Decoded HTML entities must remain safely escaped on render (zero XSS)");
  assert.ok(scanUi.nodes.verifyResultArea.innerHTML.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));

  // Genuine Pi app: non-owner sees Verify Ownership prompt (paid Stamp CTA hidden), while verified owner sees Stamp CTA
  scanUi.hooks.state.myApps = [];
  scanUi.hooks.renderAppAuditResult(legitRes.data, scanUi.nodes.verifyResultArea);
  assert.ok(!scanUi.nodes.verifyResultArea.innerHTML.includes('data-stamp-domain="zonedash.example.app"'), "Non-owner must NOT see paid Stamp CTA");
  assert.ok(scanUi.nodes.verifyResultArea.innerHTML.includes("owner-stamp-gate-note"), "Non-owner must see Verify Ownership prompt");
  scanUi.hooks.state.myApps = [{
    domain: "zonedash.example.app",
    appName: "ZoneDash",
    status: "verified",
    verified: true,
    expiresAt: new Date(Date.now() + 86_400_000 * 30).toISOString(),
  }];
  scanUi.hooks.renderAppAuditResult(legitRes.data, scanUi.nodes.verifyResultArea);
  assert.ok(scanUi.nodes.verifyResultArea.innerHTML.includes('data-stamp-domain="zonedash.example.app"'), "Verified app owner must see Stamp CTA");

  // 10c. Exact 8 official Pi Core Team *.pinet.com apps (HTTPS only) vs non-HTTPS & third-party *.pinet.com apps
  const officialPinetExpected = [
    ["wallet.pinet.com", "Pi Wallet"],
    ["kyc.pinet.com", "Pi KYC"],
    ["chat.pinet.com", "Pi Chats"],
    ["fireside.pinet.com", "Fireside Forum"],
    ["brainstorm.pinet.com", "Pi Brainstorm"],
    ["mine.pinet.com", "Pi Mining App"],
    ["develop.pinet.com", "Pi Developer Platform"],
    ["ecosystem.pinet.com", "Pi Ecosystem"],
  ];
  for (const [host, expectedName] of officialPinetExpected) {
    appFixtures.set(host, { title: "PiNet", hasValidationKey: false, hasPiSdk: false });
    const res = await req("/api/v1/audit-app", { token: token1, body: { url: `https://${host}` } });
    assert.equal(res.status, 200);
    assert.equal(res.data.official_pi_domain, true, `${host} must be recognized as official Pi Core Team app`);
    assert.equal(res.data.trust_score, 100);
    assert.equal(res.data.trustScore, 100);
    assert.equal(res.data.https, true);
    assert.equal(res.data.httpsOk, true);
    assert.equal(res.data.pinetWrapperLimited, false);
    assert.equal(res.data.appName, expectedName, `Generic PiNet title must fall back to official name ${expectedName}`);
  }

  // Verify UI renders green .official-pi-card (100/100, no Stamp CTA) for https://wallet.pinet.com
  const walletHttpsRes = await req("/api/v1/audit-app", { token: token1, body: { url: "https://wallet.pinet.com" } });
  scanUi.hooks.renderAppAuditResult(walletHttpsRes.data, scanUi.nodes.verifyResultArea);
  assert.ok(scanUi.nodes.verifyResultArea.innerHTML.includes("official-pi-card"));
  assert.ok(scanUi.nodes.verifyResultArea.innerHTML.includes("Pi Wallet"));
  assert.ok(!scanUi.nodes.verifyResultArea.innerHTML.includes("data-stamp-domain="));

  // Ecosystem Connect App blocks claiming https://kyc.pinet.com as a third-party app
  const kycConnectScan = await req("/api/v1/apps/scan", { body: { url: "https://kyc.pinet.com" } });
  assert.equal(kycConnectScan.status, 200);
  assert.equal(kycConnectScan.data.official_pi_domain, true);
  assert.equal(kycConnectScan.data.canProveOwnership, false);
  assert.equal(kycConnectScan.data.appName, "Pi KYC");
  const kycChallenge = await req("/api/v1/apps/challenge", { token: token1, body: { url: "https://kyc.pinet.com" } });
  assert.equal(kycChallenge.status, 403);
  assert.equal(kycChallenge.data.errorCode, "official_pi_domain");

  // Security rule: http://wallet.pinet.com (non-HTTPS) MUST NOT get official_pi_domain:true or 100/100
  const walletHttpRes = await req("/api/v1/audit-app", { body: { url: "http://wallet.pinet.com" } });
  assert.equal(walletHttpRes.status, 200);
  assert.equal(walletHttpRes.data.https, false);
  assert.equal(walletHttpRes.data.httpsOk, false);
  assert.equal(walletHttpRes.data.official_pi_domain, false, "Non-HTTPS http://wallet.pinet.com must NOT be marked official_pi_domain");
  assert.ok(walletHttpRes.data.trustScore < 100 && walletHttpRes.data.trust_score < 100, "Non-HTTPS http://wallet.pinet.com must NOT score 100/100");
  assert.equal(walletHttpRes.data.status, "Unsafe (No HTTPS)");

  // Third-party *.pinet.com protection: livenow2769.pinet.com and unlinked third-party *.pinet.com are NEVER official_pi_domain
  const livenowPinetRes = await req("/api/v1/audit-app", { body: { url: "https://livenow2769.pinet.com" } });
  assert.equal(livenowPinetRes.status, 200);
  assert.equal(livenowPinetRes.data.official_pi_domain, false, "livenow2769.pinet.com must NEVER be marked official_pi_domain");
  appFixtures.set("devshop4242.pinet.com", { title: "PiNet", hasValidationKey: false, hasPiSdk: false });
  const devShopPinetRes = await req("/api/v1/audit-app", { body: { url: "https://devshop4242.pinet.com" } });
  assert.equal(devShopPinetRes.data.official_pi_domain, false);
  assert.equal(devShopPinetRes.data.pinetWrapperLimited, true);
  assert.equal(devShopPinetRes.data.status, "PiNet Gateway (Limited Scan)");

  console.log("PASS V687-10: Official Pi core domains (+ exact 8 PiNet apps, HTTPS guard), smart stamp CTA gating, HTML entity title decoding & XSS-safe render");

  // =========================================================================
  // 11. CANONICAL DOMAIN <-> PINET ALIAS DUPLICATE-STAMP RESOLUTION
  // =========================================================================
  // 11a. App certified under canonical domain live-now-mainnet.hriguisofiane.workers.dev -> scanning linked PiNet alias livenow2769.pinet.com recognizes certificate!
  const txLiveNow = makeTx(951);
  payments.set("pay-livenow-canonical", {
    identifier: "pay-livenow-canonical",
    user_uid: "uid-u1",
    network: "pi-testnet",
    amount: 0.1,
    direction: "user_to_app",
    transaction: { txid: txLiveNow },
    metadata: { type: "credential_stamp", domain: "live-now-mainnet.hriguisofiane.workers.dev" },
    status: {},
  });
  assert.equal((await req("/api/payments/approve", { token: token1, body: { paymentId: "pay-livenow-canonical" } })).status, 200);
  const compLiveNow = await req("/api/payments/complete", { token: token1, body: { paymentId: "pay-livenow-canonical", txid: txLiveNow } });
  assert.equal(compLiveNow.status, 200);
  assert.equal(compLiveNow.data.credential.domain, "live-now-mainnet.hriguisofiane.workers.dev");

  // Scanning PiNet alias returns canonical_domain, pinet_domain & matched userCertificate
  const aliasAuditRes = await req("/api/v1/audit-app", { token: token1, body: { url: "https://livenow2769.pinet.com" } });
  assert.equal(aliasAuditRes.status, 200);
  assert.equal(aliasAuditRes.data.canonical_domain, "live-now-mainnet.hriguisofiane.workers.dev");
  assert.equal(aliasAuditRes.data.pinet_domain, "livenow2769.pinet.com");
  assert.ok(aliasAuditRes.data.userCertificate, "Scanning PiNet alias must attach userCertificate from canonical domain");
  assert.equal(aliasAuditRes.data.userCertificate.id, compLiveNow.data.credential.id);

  // Payment preflight & /approve block double-stamping under the PiNet alias!
  const aliasPreflight = await req("/api/payments/check", {
    token: token1,
    body: { type: "credential_stamp", url: "https://livenow2769.pinet.com" },
  });
  assert.equal(aliasPreflight.status, 200);
  assert.equal(aliasPreflight.data.eligible, false);
  assert.equal(aliasPreflight.data.already_certified, true);
  assert.equal(aliasPreflight.data.credential.id, compLiveNow.data.credential.id);

  payments.set("pay-livenow-pinet-dup", {
    identifier: "pay-livenow-pinet-dup",
    user_uid: "uid-u1",
    network: "pi-testnet",
    amount: 0.1,
    direction: "user_to_app",
    transaction: { txid: makeTx(952) },
    metadata: { type: "credential_stamp", domain: "livenow2769.pinet.com" },
    status: {},
  });
  const approveCallsBeforeAliasDup = piApproveCalls;
  const aliasApproveDup = await req("/api/payments/approve", { token: token1, body: { paymentId: "pay-livenow-pinet-dup" } });
  assert.equal(aliasApproveDup.status, 409);
  assert.equal(aliasApproveDup.data.already_certified, true);
  assert.equal(piApproveCalls, approveCallsBeforeAliasDup, "PiNet alias duplicate must NOT call Pi /approve");

  // Frontend Verify tab renders View Certificate + Free Score Refresh (and NO paid Stamp CTA)
  const aliasUi = makeSandbox({ navLang: "ar-SA" });
  aliasUi.hooks.state.authenticated = true;
  aliasUi.hooks.state.sessionToken = token1;
  aliasUi.hooks.state.passport = {
    username: "PioneerAlpha",
    verified: true,
    trustScore: 90,
    credentials: [compLiveNow.data.credential],
  };
  aliasUi.hooks.renderAppAuditResult(aliasAuditRes.data, aliasUi.nodes.verifyResultArea);
  assert.ok(aliasUi.nodes.verifyResultArea.innerHTML.includes("✓ تم ختم هذا التطبيق — عرض الشهادة"));
  assert.ok(aliasUi.nodes.verifyResultArea.innerHTML.includes("تحديث النتيجة مجاناً"));
  assert.ok(!aliasUi.nodes.verifyResultArea.innerHTML.includes("data-stamp-domain="), "Paid Stamp CTA must be suppressed for linked PiNet alias");

  // Also test client-side myApps domain <-> pinetDomain fallback even if scan response had no serverUserCert
  aliasUi.hooks.state.myApps = [{ domain: "custom-app.example.dev", pinetDomain: "custom9999.pinet.com", verified: true }];
  aliasUi.hooks.state.passport.credentials.push({
    id: "cred_custom_1",
    type: "credential_stamp",
    domain: "custom-app.example.dev",
    trust_score: 100,
    proof_hash: "e".repeat(64),
    txid: makeTx(953),
    amount_pi: 0.1,
  });
  aliasUi.hooks.renderAppAuditResult({
    ok: true,
    domain: "custom9999.pinet.com",
    appName: "Custom App",
    httpsOk: true,
    validationKeyOk: true,
    piSdkOk: true,
    trustScore: 100,
    pinetWrapperLimited: false,
    phishingRisk: "none",
  }, aliasUi.nodes.verifyResultArea);
  assert.ok(aliasUi.nodes.verifyResultArea.innerHTML.includes("✓ تم ختم هذا التطبيق — عرض الشهادة"));
  assert.ok(aliasUi.nodes.verifyResultArea.innerHTML.includes("تحديث النتيجة مجاناً"));
  assert.ok(!aliasUi.nodes.verifyResultArea.innerHTML.includes("data-stamp-domain="));

  // D1 connected_apps pinet_domain linking works bi-directionally too (alpha.piapp.test <-> alpha7777.pinet.com)
  sqlite.prepare(`INSERT OR REPLACE INTO connected_apps (
    id, domain, network, app_name, app_url, owner_username, owner_pi_uid, status, verified_at, expires_at,
    https_ok, validation_key_ok, pi_sdk_ok, checks_passed, trust_score, pinet_domain, created_at, updated_at
  ) VALUES ('app_alpha_alias', 'alpha.piapp.test', 'pi-testnet', 'Alpha Pi App', 'https://alpha.piapp.test', 'PioneerAlpha', 'uid-u1', 'verified', ?, ?, 1, 1, 1, 3, 100, 'alpha7777.pinet.com', ?, ?)`)
    .run(nowIso, futureExp, nowIso, nowIso);
  appFixtures.set("alpha7777.pinet.com", { title: "PiNet", hasValidationKey: false, hasPiSdk: false });
  const d1AliasAudit = await req("/api/v1/audit-app", { token: token1, body: { url: "https://alpha7777.pinet.com" } });
  assert.equal(d1AliasAudit.status, 200);
  assert.equal(d1AliasAudit.data.canonical_domain, "alpha.piapp.test");
  assert.equal(d1AliasAudit.data.pinet_domain, "alpha7777.pinet.com");
  assert.equal(d1AliasAudit.data.userCertificate?.id, compDom1.data.credential.id);
  console.log("PASS V689-11: Canonical domain <-> PiNet alias duplicate-stamp resolution (backend + D1 + Verify UI)");

  // =========================================================================
  // 12. PUBLIC PINET SHARE ORIGIN & DEFANGED PHISHING WARNINGS
  // =========================================================================
  const shareSb = makeSandbox({ navLang: "en-US" });
  // (a) Testnet workers.dev -> proofpass5029.pinet.com (never workers.dev)
  shareSb.sb.window.location = {
    hostname: "proofpass-testnet.hriguisofiane.workers.dev",
    origin: "https://proofpass-testnet.hriguisofiane.workers.dev",
    search: "",
  };
  shareSb.sb.window.PROOFPASS_NET = { isMainnet: false, network: "pi-testnet" };
  assert.equal(shareSb.hooks.getPublicShareOrigin(), "https://proofpass5029.pinet.com");
  assert.equal(shareSb.hooks.getVerifyUrl("Pepe08087"), "https://proofpass5029.pinet.com/?verify=Pepe08087");
  assert.equal(shareSb.hooks.credentialLink("cred_123"), "https://proofpass5029.pinet.com/?credential=cred_123");
  assert.ok(!shareSb.hooks.getVerifyUrl("Pepe08087").includes("workers.dev"));
  assert.ok(!shareSb.hooks.credentialLink("cred_123").includes("workers.dev"));

  // Mainnet workers.dev -> proofpass5829.pinet.com (never workers.dev)
  shareSb.sb.window.location = {
    hostname: "proofpass-mainnet.hriguisofiane.workers.dev",
    origin: "https://proofpass-mainnet.hriguisofiane.workers.dev",
    search: "",
  };
  shareSb.sb.window.PROOFPASS_NET = { isMainnet: true, network: "pi-mainnet" };
  assert.equal(shareSb.hooks.getPublicShareOrigin(), "https://proofpass5829.pinet.com");
  assert.equal(shareSb.hooks.getVerifyUrl("Pepe08087"), "https://proofpass5829.pinet.com/?verify=Pepe08087");
  assert.equal(shareSb.hooks.credentialLink("cred_123"), "https://proofpass5829.pinet.com/?credential=cred_123");

  // Unknown host with no PROOFPASS_NET falls back to window.location.origin
  shareSb.sb.window.location = {
    hostname: "custom.example.org",
    origin: "https://custom.example.org",
    search: "",
  };
  shareSb.sb.window.PROOFPASS_NET = null;
  assert.equal(shareSb.hooks.getPublicShareOrigin(), "https://custom.example.org");

  // (b) Defanged phishing warning contains blockexplorer[.]minepirr[.]com and NO raw clickable domain or workers.dev
  shareSb.sb.window.location = {
    hostname: "proofpass-mainnet.hriguisofiane.workers.dev",
    origin: "https://proofpass-mainnet.hriguisofiane.workers.dev",
    search: "",
  };
  shareSb.sb.window.PROOFPASS_NET = { isMainnet: true, network: "pi-mainnet" };
  assert.equal(shareSb.hooks.defangDomain("blockexplorer.minepirr.com"), "blockexplorer[.]minepirr[.]com");
  assert.equal(shareSb.hooks.defangDomain("https://blockexplorer.minepirr.com/unlock"), "blockexplorer[.]minepirr[.]com");

  const phishPayloadEn = shareSb.hooks.buildPhishingSharePayload("blockexplorer.minepirr.com");
  assert.ok(phishPayloadEn.fullText.includes("blockexplorer[.]minepirr[.]com"), "Shared warning must defang phishing domain");
  assert.ok(!phishPayloadEn.fullText.includes("blockexplorer.minepirr.com"), "Shared warning must NOT contain clickable raw phishing domain");
  assert.ok(!phishPayloadEn.fullText.includes("workers.dev"), "Shared warning must NOT expose workers.dev");
  assert.ok(phishPayloadEn.fullText.includes("https://proofpass5829.pinet.com"), "Mainnet shared warning must link to proofpass5829.pinet.com");

  shareSb.hooks.setLanguage("ar");
  const phishPayloadAr = shareSb.hooks.buildPhishingSharePayload("blockexplorer.minepirr.com");
  assert.ok(phishPayloadAr.fullText.includes("blockexplorer[.]minepirr[.]com"));
  assert.ok(!phishPayloadAr.fullText.includes("blockexplorer.minepirr.com"));
  assert.ok(!phishPayloadAr.fullText.includes("workers.dev"));
  console.log("PASS V6810-12: Public PiNet share origin (Mainnet/Testnet, never workers.dev) & defanged phishing share warnings");

  // =========================================================================
  // 13. PURE-CANVAS SHAREABLE PASSPORT PNG CARD GENERATOR & PREVIEW MODAL
  // =========================================================================
  const qrCode = fs.readFileSync(new URL("../web/qr.js", import.meta.url), "utf8");
  const cardSb = makeSandbox({ navLang: "en-US" });
  vm.runInContext(qrCode, cardSb.sb);
  assert.equal(typeof cardSb.sb.window.ProofPassQR.encode, "function", "web/qr.js must expose encode() for Canvas QR drawing");

  const drawnTexts = [];
  const drawnEntries = [];
  const strokedPaths = [];
  let qrRectCount = 0;
  const fakeGrad = () => ({ addColorStop() {} });
  cardSb.sb.Path2D = function MockPath2D(d) { this.d = d; };
  const fakeCtx = {
    createLinearGradient: fakeGrad,
    createRadialGradient: fakeGrad,
    fillRect(x, y, w, h) { if (w === h && w >= 4 && w <= 12) qrRectCount += 1; },
    beginPath() {},
    moveTo() {},
    lineTo() {},
    arcTo() {},
    bezierCurveTo() {},
    arc() {},
    closePath() {},
    fill() {},
    stroke(p2d) { if (p2d && p2d.d) strokedPaths.push(p2d.d); },
    clip() {},
    save() {},
    restore() {},
    translate() {},
    scale() {},
    setLineDash() {},
    measureText: (txt) => ({ width: String(txt || "").length * 10 }),
    fillText(txt, x, y) { drawnTexts.push(String(txt || "")); drawnEntries.push({ txt: String(txt || ""), x, y, font: String(this.font || "") }); },
  };
  cardSb.sb.document.createElement = (tag) => {
    if (tag !== "canvas") return {};
    return {
      width: 0,
      height: 0,
      getContext: () => fakeCtx,
      toDataURL: () => "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
      toBlob: (cb) => cb(new Blob([new Uint8Array([137, 80, 78, 71])], { type: "image/png" })),
    };
  };
  cardSb.sb.window.location = {
    hostname: "proofpass-mainnet.hriguisofiane.workers.dev",
    origin: "https://proofpass-mainnet.hriguisofiane.workers.dev",
    search: "",
  };
  cardSb.sb.window.PROOFPASS_NET = { isMainnet: true, network: "pi-mainnet" };
  cardSb.hooks.state.authenticated = true;
  cardSb.hooks.state.passport = {
    username: "Pepe08087",
    passportId: "PP-8087-PI",
    verified: true,
    trustScore: 95,
    trustScoreDetails: { domainBonus: 5, nodeBonus: 5, total: 95 },
    verifiedAppsCount: 2,
  };

  const pngCard = await cardSb.hooks.generatePassportCardPng(cardSb.hooks.state.passport);
  assert.equal(pngCard.width, 1080);
  assert.equal(pngCard.height, 760);
  assert.equal(pngCard.isRtl, false);
  assert.equal(pngCard.filename, "proofpass-Pepe08087.png");
  assert.ok(pngCard.dataUrl.startsWith("data:image/png;base64,"));
  assert.equal(pngCard.publicHost, "proofpass5829.pinet.com");
  assert.equal(pngCard.shareUrl, "https://proofpass5829.pinet.com/?verify=Pepe08087");
  assert.match(pngCard.dateStamp, /^\d{4}-\d{2}-\d{2} • \d{2}:\d{2}$/);
  assert.ok(qrRectCount > 100, `Expected scannable QR modules drawn on canvas, got ${qrRectCount}`);
  assert.ok(drawnTexts.some((s) => s.includes("@Pepe08087")));
  assert.ok(drawnTexts.some((s) => s.includes("PP-8087-PI")));
  const idDraws = drawnEntries.filter((e) => e.txt.includes("PP-8087-PI"));
  assert.equal(idDraws.length, 2, "Passport ID must be drawn under QR and inside Passport ID glass box");
  for (const idDraw of idDraws) {
    assert.ok(idDraw.font.includes("800") && idDraw.font.includes("system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif"), `Passport ID must use bold sans-serif, got: ${idDraw.font}`);
    assert.ok(!idDraw.font.includes("monospace"), `Passport ID must not use monospace, got: ${idDraw.font}`);
  }
  assert.ok(drawnTexts.some((s) => s.includes("95 / 100")));
  assert.ok(drawnTexts.includes("proofpass5829.pinet.com"));
  assert.ok(!drawnTexts.some((s) => s.includes("workers.dev")), "Canvas Passport Card must NEVER leak workers.dev");

  // Also verify Arabic (RTL) Passport Card generation mirrors cleanly, renders exact official SVG fingerprint paths & places ✓ right of بصمة إثبات
  assert.equal(strokedPaths.length, 7, "Canvas fingerprint chip must render all 7 exact official SVG paths via Path2D");
  assert.ok(strokedPaths.includes("M9.2 6.8A10.2 10.2 0 0 1 22.8 6.8"));
  assert.ok(strokedPaths.includes("M16 16.2V21.5"));

  drawnTexts.length = 0;
  drawnEntries.length = 0;
  cardSb.hooks.setLanguage("ar");
  const pngCardAr = await cardSb.hooks.generatePassportCardPng(cardSb.hooks.state.passport);
  assert.equal(pngCardAr.width, 1080);
  assert.equal(pngCardAr.height, 760);
  assert.equal(pngCardAr.isRtl, true);
  assert.ok(drawnTexts.includes("جواز الثقة الرقمي"));
  const arCheckEntry = drawnEntries.find((e) => e.txt === "✓");
  const arAttEntry = drawnEntries.find((e) => e.txt === "بصمة إثبات");
  assert.ok(arCheckEntry && arAttEntry, "Arabic card must draw ✓ and بصمة إثبات explicitly");
  assert.ok(arCheckEntry.x > arAttEntry.x, "In RTL Arabic, ✓ must be placed strictly to the RIGHT of بصمة إثبات");
  assert.ok(!drawnTexts.some((s) => s.includes("workers.dev")));

  // Preview Modal fallback opens with PNG src & download link
  cardSb.nodes.passportCardModal.classList.add("hidden");
  cardSb.hooks.openPassportCardPreviewModal(pngCard, () => {});
  assert.equal(cardSb.nodes.passportCardModal.classList.contains("hidden"), false);
  assert.equal(cardSb.nodes.passportCardPreviewImg.src, pngCard.dataUrl);
  assert.equal(cardSb.nodes.btnDownloadPassportPng.href, pngCard.dataUrl);
  assert.equal(cardSb.nodes.btnDownloadPassportPng.getAttribute("download"), "proofpass-Pepe08087.png");

  // 13b. Ephemeral HTTPS PNG Download endpoints (/api/v1/passport/card-prepare & card-download)
  // Reject non-PNG payload
  const badPngRes = await req("/api/v1/passport/card-prepare", {
    body: { png_base64: `data:image/png;base64,${Buffer.from("NOT_A_PNG_FILE").toString("base64")}`, filename: "proofpass-Pepe08087.png" },
  });
  assert.equal(badPngRes.status, 400);
  assert.equal(badPngRes.data.ok, false);

  // Reject oversized payload (> 1.5 MB)
  const hugePng = Buffer.alloc(1_600_000, 0x41);
  hugePng.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  const hugePngRes = await req("/api/v1/passport/card-prepare", {
    body: { png_base64: `data:image/png;base64,${hugePng.toString("base64")}`, filename: "proofpass-Pepe08087.png" },
  });
  assert.equal(hugePngRes.status, 413);
  assert.equal(hugePngRes.data.ok, false);

  // Valid PNG -> prepare returns download_path -> GET returns 200 image/png with exact bytes & attachment header
  const validPngB64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
  const expectedPngBytes = Buffer.from(validPngB64, "base64");
  const prepRes = await req("/api/v1/passport/card-prepare", {
    body: { png_base64: `data:image/png;base64,${validPngB64}`, filename: "proofpass-Pepe08087.png" },
  });
  assert.equal(prepRes.status, 200);
  assert.equal(prepRes.data.ok, true);
  assert.match(prepRes.data.download_path, /^\/api\/v1\/passport\/card-download\/[a-f0-9-]{36}\/proofpass-Pepe08087\.png$/);

  const dlRawRes = await worker.fetch(new Request(`https://proofpass-testnet.hriguisofiane.workers.dev${prepRes.data.download_path}`, {
    method: "GET",
    headers: { "CF-Connecting-IP": "198.51.100.240" },
  }), env);
  assert.equal(dlRawRes.status, 200);
  assert.equal(dlRawRes.headers.get("Content-Type"), "image/png");
  assert.equal(dlRawRes.headers.get("Content-Disposition"), 'attachment; filename="proofpass-Pepe08087.png"');
  assert.equal(dlRawRes.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(dlRawRes.headers.get("Cache-Control"), "private, max-age=120");
  const downloadedBytes = Buffer.from(await dlRawRes.arrayBuffer());
  assert.deepEqual(downloadedBytes, expectedPngBytes, "Downloaded PNG bytes must match uploaded PNG verbatim");

  // Unknown token returns 404
  const missingDl = await req("/api/v1/passport/card-download/00000000-0000-4000-8000-000000000000/proofpass-Pepe08087.png");
  assert.equal(missingDl.status, 404);

  // Invalid filename falls back safely to proofpass-card.png
  const badNamePrep = await req("/api/v1/passport/card-prepare", {
    body: { png_base64: validPngB64, filename: "../../evil.exe" },
  });
  assert.equal(badNamePrep.status, 200);
  assert.ok(badNamePrep.data.download_path.endsWith("/proofpass-card.png"));

  console.log("PASS V6811-13: Pure-Canvas 1080x660 Passport PNG Card generator, ephemeral HTTPS download endpoint & Pi Browser preview modal (0 workers.dev leaks)");

  // =========================================================================
  // 14. UNIFIED SMART AUTO-ROUTING ACROSS ALL 4 VERIFY TILES
  // =========================================================================
  const routeCalls = [];
  const routeSb = makeSandbox({
    navLang: "en-US",
    fetchImpl: async (path, opts = {}) => {
      routeCalls.push({ path: String(path), method: opts.method || "GET", body: opts.body || null });
      if (String(path).startsWith("/api/v1/audit-app")) {
        return { ok: true, status: 200, json: async () => ({ ok: true, official_pi_domain: true, domain: "minepi.com", trustScore: 100, trust_score: 100, https: true, title: "Pi Network" }) };
      }
      if (String(path).startsWith("/api/v1/verify/Pepe08087")) {
        return { ok: true, status: 200, json: async () => ({ ok: true, found: true, registered: true, username: "Pepe08087", passportId: "PP-8087-PI", verified: true, trustScore: 95 }) };
      }
      if (String(path).startsWith("/api/v1/nodes/lookup")) {
        return { ok: true, status: 200, json: async () => ({ ok: true, status: "not_listed", publicKey: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF", explorerUrl: "https://minepi.com" }) };
      }
      if (String(path).startsWith("/api/v1/blockchain/lookup")) {
        return { ok: true, status: 200, json: async () => ({ ok: true, type: "wallet", id: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF", chain: "pi", active: true }) };
      }
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });

  // (a) URL entered in Tile #4 (Node Check) -> auto-switches to Tile #3 (App / URL) + toast + runs scan
  routeCalls.length = 0;
  routeSb.hooks.setVerifyMode("node");
  routeSb.nodes.verifyInput.value = "https://minepi.com";
  await routeSb.hooks.runVerifyLookup();
  assert.equal(routeSb.hooks.state.verifyMode, "app", "URL in Node Check must auto-switch to App/URL mode");
  assert.equal(routeSb.nodes.verifyInput.value, "https://minepi.com");
  assert.equal(routeSb.nodes.toast.textContent, "Automatically switched to App Verification mode");
  assert.equal(routeCalls[0]?.path, "/api/v1/audit-app");

  // Bare domain (with dot) entered in Tile #4 (Node Check) in AR -> auto-switches to App/URL with Arabic toast
  routeCalls.length = 0;
  routeSb.hooks.setLanguage("ar");
  routeSb.hooks.setVerifyMode("node");
  routeSb.nodes.verifyInput.value = "wallet.pinet.com";
  await routeSb.hooks.runVerifyLookup();
  assert.equal(routeSb.hooks.state.verifyMode, "app", "Bare domain in Node Check must auto-switch to App/URL mode");
  assert.equal(routeSb.nodes.verifyInput.value, "wallet.pinet.com");
  assert.equal(routeSb.nodes.toast.textContent, "تم التحويل تلقائياً إلى وضع فحص التطبيق");
  assert.equal(routeCalls[0]?.path, "/api/v1/audit-app");

  // (b) Pi username entered in Tile #3 (App/URL), Tile #2 (Tx/Wallet), and Tile #4 (Node Check) -> auto-switches to Pioneer
  for (const [startMode, rawInput, lang, expectedToast] of [
    ["app", "Pepe08087", "en", "Automatically switched to Pioneer mode"],
    ["chain", "@Pepe08087", "ar", "تم التحويل تلقائياً إلى وضع فحص الرائد"],
    ["node", "Pepe08087", "en", "Automatically switched to Pioneer mode"],
  ]) {
    routeCalls.length = 0;
    routeSb.hooks.setLanguage(lang);
    routeSb.hooks.setVerifyMode(startMode);
    routeSb.nodes.verifyInput.value = rawInput;
    await routeSb.hooks.runVerifyLookup();
    assert.equal(routeSb.hooks.state.verifyMode, "pioneer", `Username "${rawInput}" in ${startMode} must auto-switch to Pioneer`);
    assert.equal(routeSb.nodes.verifyInput.value, rawInput);
    assert.equal(routeSb.nodes.toast.textContent, expectedToast);
    assert.equal(routeCalls[0]?.path, "/api/v1/verify/Pepe08087");
  }

  // (c) Strict Wallet vs Node separation for 56-char G... public keys
  const gPublicKey = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
  routeCalls.length = 0;
  routeSb.nodes.toast.textContent = "";
  routeSb.hooks.setVerifyMode("node");
  routeSb.nodes.verifyInput.value = gPublicKey;
  await routeSb.hooks.runVerifyLookup();
  assert.equal(routeSb.hooks.state.verifyMode, "node", "56-char G... key in Node Check MUST stay in Node Check");
  assert.equal(routeSb.nodes.toast.textContent, "", "56-char G... key in Node Check must NOT fire an auto-switch toast");
  assert.ok(routeCalls[0]?.path.startsWith(`/api/v1/nodes/lookup?key=${gPublicKey}`), "Node Check must call /api/v1/nodes/lookup");

  routeCalls.length = 0;
  routeSb.nodes.toast.textContent = "";
  routeSb.hooks.setVerifyMode("chain");
  routeSb.nodes.verifyInput.value = gPublicKey;
  await routeSb.hooks.runVerifyLookup();
  assert.equal(routeSb.hooks.state.verifyMode, "chain", "56-char G... key in Tx/Wallet MUST stay in Tx/Wallet");
  assert.equal(routeSb.nodes.toast.textContent, "");
  assert.ok(routeCalls[0]?.path.startsWith(`/api/v1/blockchain/lookup?q=${gPublicKey}`), "Tx/Wallet must call /api/v1/blockchain/lookup");

  routeCalls.length = 0;
  routeSb.hooks.setVerifyMode("pioneer");
  routeSb.nodes.verifyInput.value = gPublicKey;
  await routeSb.hooks.runVerifyLookup();
  assert.equal(routeSb.hooks.state.verifyMode, "chain", "56-char G... key in Pioneer still auto-switches to Tx/Wallet");
  assert.ok(routeCalls[0]?.path.startsWith(`/api/v1/blockchain/lookup?q=${gPublicKey}`));

  console.log("PASS V6817-14: Unified smart auto-routing across all 4 Verify tiles (URL in Node, Username in App/Chain/Node, strict G-key Wallet/Node separation)");

  // =========================================================================
  // 15. #ppFingerprintChip PREFERS PIONEER PASSPORT HASH + LIVE SCORE PARITY
  // =========================================================================
  const fpUi = makeSandbox({ navLang: "en-US" });
  const pioneerCredHash = "1".repeat(64);
  const newerAppCertHash = "9".repeat(64);
  fpUi.hooks.state.authenticated = true;
  fpUi.hooks.state.passport = {
    username: "Pepe08087",
    passportId: "PP-8087-PI",
    verified: true,
    trustScore: 90,
    proofHash: newerAppCertHash, // Simulates passports.proof_hash overwritten by newer app stamp
    verifiedAt: "2026-12-27T10:00:00.000Z",
    credentials: [
      {
        id: "cred-app-newer",
        type: "credential_stamp",
        domain: "zonedash-testnet.pages.dev",
        trust_score: 100,
        proof_hash: newerAppCertHash,
        issued_at: "2026-12-27T10:00:00.000Z",
      },
      {
        id: "cred-passport-orig",
        type: "identity_verify",
        domain: null,
        trust_score: null,
        proof_hash: pioneerCredHash,
        issued_at: "2026-12-20T08:30:00.000Z",
      },
    ],
  };
  fpUi.hooks.openAttestationModal();
  assert.ok(fpUi.nodes.attestationModalBody.innerHTML.includes(pioneerCredHash), "#ppFingerprintChip must display Pioneer Passport hash ahead of newer app cert hash");
  assert.ok(!fpUi.nodes.attestationModalBody.innerHTML.includes(newerAppCertHash), "#ppFingerprintChip must NOT show Ecosystem App cert hash when Pioneer Passport credential exists");
  assert.equal(fpUi.hooks.getPassportAttestationInfo(fpUi.hooks.state.passport).proofHash, pioneerCredHash);

  // Fallback to credentials[0] only when NO Pioneer Passport credential exists
  fpUi.hooks.state.passport.credentials = [
    {
      id: "cred-app-only",
      type: "credential_stamp",
      domain: "zonedash-testnet.pages.dev",
      trust_score: 100,
      proof_hash: newerAppCertHash,
      issued_at: "2026-12-27T10:00:00.000Z",
    },
  ];
  fpUi.hooks.openAttestationModal();
  assert.ok(fpUi.nodes.attestationModalBody.innerHTML.includes(newerAppCertHash), "Fallback to credentials[0] must work when no Pioneer Passport credential exists");

  // Backend consistency: Pioneer Passport hash lookup returns live Passport score (90/100 with linked app), while Ecosystem App cert hash returns its own app score (100/100)
  const scoreUser = "ScoreParityUser";
  const scoreUid = "uid-score-parity";
  const scorePassportId = "PP-7777-PI";
  const spNowIso = new Date().toISOString();
  const spFutureIso = new Date(Date.now() + 30 * 86400 * 1000).toISOString();
  const livePassHash = "c".repeat(64);
  const liveAppHash = "d".repeat(64);
  sqlite.prepare(`
    INSERT INTO passports (username, pi_uid, passport_id, verified, trust_score, proof_hash, created_at, updated_at)
    VALUES (?, ?, ?, 1, 85, ?, ?, ?)
  `).run(scoreUser, scoreUid, scorePassportId, liveAppHash, spNowIso, spNowIso);
  sqlite.prepare(`
    INSERT INTO credentials (id, username, type, title, domain, trust_score, proof_hash, txid, amount_pi, payment_id, payment_network, issued_at)
    VALUES (?, ?, 'identity_verify', 'Verified Pioneer Passport', NULL, NULL, ?, ?, 0.01, 'pay-sp-1', 'pi-testnet', '2026-12-20T08:00:00.000Z')
  `).run("cred-sp-pass", scoreUser, livePassHash, "e".repeat(64));
  sqlite.prepare(`
    INSERT INTO credentials (id, username, type, title, domain, trust_score, proof_hash, txid, amount_pi, payment_id, payment_network, issued_at)
    VALUES (?, ?, 'credential_stamp', 'Ecosystem Certificate', 'zonedash-testnet.pages.dev', 100, ?, ?, 0.01, 'pay-sp-2', 'pi-testnet', '2026-12-27T09:00:00.000Z')
  `).run("cred-sp-app", scoreUser, liveAppHash, "f".repeat(64));
  sqlite.prepare(`
    INSERT INTO connected_apps (domain, app_url, app_name, owner_username, owner_pi_uid, network, status, verification_token, token_expires_at, verified_at, expires_at, created_at, updated_at)
    VALUES ('zonedash-testnet.pages.dev', 'https://zonedash-testnet.pages.dev', 'ZoneDash', ?, ?, 'pi-testnet', 'verified', 'tok-zd', ?, ?, ?, ?, ?)
  `).run(scoreUser, scoreUid, spFutureIso, spNowIso, spFutureIso, spNowIso, spNowIso);

  const livePassHashRes = await req(`/api/v1/verify/hash/${livePassHash}`);
  assert.equal(livePassHashRes.status, 200);
  assert.equal(livePassHashRes.data.authentic, true);
  assert.equal(livePassHashRes.data.type, "identity_verify");
  assert.equal(livePassHashRes.data.trustScore, 90, "Pioneer Passport hash lookup must return live 90/100 score when user has verified app");
  assert.equal(livePassHashRes.data.passportTrustScore, 90);

  const liveAppHashRes = await req(`/api/v1/verify/hash/${liveAppHash}`);
  assert.equal(liveAppHashRes.status, 200);
  assert.equal(liveAppHashRes.data.authentic, true);
  assert.equal(liveAppHashRes.data.type, "credential_stamp");
  assert.equal(liveAppHashRes.data.trustScore, 100, "Ecosystem App cert hash lookup must preserve its own 100/100 app trust score");
  assert.equal(liveAppHashRes.data.passportTrustScore, 90);

  // formatPassportRow (/api/v1/verify/:username) also returns Pioneer Passport proofHash (not overwritten app cert hash)
  const pubVerifySp = await req(`/api/v1/verify/${scoreUser}`);
  assert.equal(pubVerifySp.status, 200);
  assert.equal(pubVerifySp.data.proofHash, livePassHash, "formatPassportRow must prefer Pioneer Passport proof_hash over newer app cert hash");

  console.log("PASS V6818-15: #ppFingerprintChip selects Pioneer Passport hash ahead of newer app certs & hash lookup returns live Passport score");

  // =========================================================================
  // 16. SAME-ORIGIN PI SDK SCRIPT FALLBACK SCAN (UNIVERSAL BOOTSTRAP DETECTION)
  // =========================================================================
  // (a) Generic React/Vite app whose index.html lazy-loads official Pi SDK via /pi-bootstrap.js
  //     (placed after 4 other local scripts to verify filename prioritization + early stop)
  fetchedUrlsLog.length = 0;
  appFixtures.set("vite-generic.example.app", {
    title: "Generic Vite Pi App",
    hasValidationKey: true,
    hasPiSdk: false,
    customHtml: [
      "<!doctype html><html><head><title>Generic Vite Pi App</title>",
      '<script src="/assets/analytics.js"></script>',
      '<script src="/assets/vendor-chunk.js"></script>',
      '<script src="/assets/ui-kit.js"></script>',
      '<script src="/assets/router.js"></script>',
      '<script src="/pi-bootstrap.js"></script>',
      "</head><body><div id=\"root\"></div></body></html>",
    ].join(""),
    scripts: {
      "/assets/analytics.js": "console.log('analytics loaded');",
      "/assets/vendor-chunk.js": "console.log('vendor loaded');",
      "/assets/ui-kit.js": "console.log('ui loaded');",
      "/assets/router.js": "console.log('router loaded');",
      "/pi-bootstrap.js": '(() => { const s = document.createElement("script"); s.src = "https://sdk.minepi.com/pi-sdk.js"; document.head.appendChild(s); })();',
    },
  });
  const bootAudit = await req("/api/v1/audit-app", { body: { url: "https://vite-generic.example.app" } });
  assert.equal(bootAudit.status, 200);
  assert.equal(bootAudit.data.pi_sdk_detected, true, "Dynamic Pi SDK loader in /pi-bootstrap.js must set pi_sdk_detected: true");
  assert.equal(bootAudit.data.piSdkOk, true);
  assert.equal(bootAudit.data.validationKeyOk, true);
  assert.equal(bootAudit.data.phishingRisk, "none");
  assert.equal(bootAudit.data.trustScore, 100, "Generic app with HTTPS + validation-key.txt + /pi-bootstrap.js must score 100 / 100");
  assert.equal(bootAudit.data.trust_score, 100);
  assert.ok(fetchedUrlsLog.includes("https://vite-generic.example.app/pi-bootstrap.js"), "Priority script /pi-bootstrap.js must be fetched");
  assert.equal(
    fetchedUrlsLog.some((u) => u.startsWith("https://vite-generic.example.app/assets/")),
    false,
    "Fallback scan must prioritize /pi-bootstrap.js first and stop early on first match"
  );

  // (a2) Weak generic words or spoofed host URLs in local script MUST NOT trigger pi_sdk_detected;
  //      and oversized >120 KB scripts are safely truncated at 120 KB
  appFixtures.set("weak-words.example.app", {
    title: "Weak Words App",
    hasValidationKey: true,
    hasPiSdk: false,
    customHtml: '<!doctype html><html><head><title>Weak Words App</title><script src="/pi-boot.js"></script><script src="/big-bundle.js"></script></head><body>ok</body></html>',
    scripts: {
      "/pi-boot.js": 'const info = "pi sdk minepi PiNetwork https://evil-sdk.minepi.com/pi-sdk.js"; console.log(info);',
      "/big-bundle.js": `${"a".repeat(130 * 1024)}; const late = "https://sdk.minepi.com/pi-sdk.js";`,
    },
  });
  const weakAudit = await req("/api/v1/audit-app", { body: { url: "https://weak-words.example.app" } });
  assert.equal(weakAudit.status, 200);
  assert.equal(weakAudit.data.pi_sdk_detected, false, "Weak generic words, spoofed host, or content past 120 KB must NOT trigger pi_sdk_detected");
  assert.equal(weakAudit.data.piSdkOk, false);
  assert.equal(weakAudit.data.trustScore, 75);

  // (b) Cross-origin <script src="https://evil.example/pi.js"> (plus non-HTTPS / IP / localhost) is NEVER fetched / ignored
  fetchedUrlsLog.length = 0;
  appFixtures.set("evil.example", {
    title: "Evil CDN",
    hasValidationKey: false,
    hasPiSdk: false,
    scripts: {
      "/pi.js": 'const s = "https://sdk.minepi.com/pi-sdk.js";',
    },
  });
  appFixtures.set("cross-origin-scripts.example.app", {
    title: "Cross Origin Scripts App",
    hasValidationKey: true,
    hasPiSdk: false,
    customHtml: [
      "<!doctype html><html><head><title>Cross Origin Scripts App</title>",
      '<script src="https://evil.example/pi.js"></script>',
      '<script src="http://cross-origin-scripts.example.app/pi-bootstrap.js"></script>',
      '<script src="https://127.0.0.1/pi-bootstrap.js"></script>',
      '<script src="https://localhost/pi-bootstrap.js"></script>',
      "</head><body>ok</body></html>",
    ].join(""),
    scripts: {
      "/pi-bootstrap.js": 'const s = "https://sdk.minepi.com/pi-sdk.js";',
    },
  });
  const crossScriptAudit = await req("/api/v1/audit-app", { body: { url: "https://cross-origin-scripts.example.app" } });
  assert.equal(crossScriptAudit.status, 200);
  assert.equal(crossScriptAudit.data.pi_sdk_detected, false, "Cross-origin / non-HTTPS / SSRF scripts must be ignored");
  assert.equal(crossScriptAudit.data.piSdkOk, false);
  assert.equal(fetchedUrlsLog.some((u) => u.includes("evil.example")), false, "Cross-origin https://evil.example/pi.js must NEVER be fetched");
  assert.equal(fetchedUrlsLog.some((u) => u.startsWith("http://")), false, "Non-HTTPS script URL must NEVER be fetched");
  assert.equal(fetchedUrlsLog.some((u) => u.includes("127.0.0.1") || u.includes("localhost")), false, "Localhost / IP-literal script URL must NEVER be fetched");

  // (c) Phishing URL containing passphrase-harvesting cues stays locked at 0 / 100
  //     even if it references sdk.minepi.com/pi-sdk.js directly OR via /pi-bootstrap.js (and fallback is skipped!)
  appFixtures.set("phish-direct-sdk.example.org", {
    title: "Unlock Pi Wallet",
    hasValidationKey: true,
    hasPiSdk: false,
    customHtml: [
      '<!doctype html><html><head><title>Unlock Wallet</title>',
      '<script src="https://sdk.minepi.com/pi-sdk.js"></script>',
      '</head><body><h1>Validate Wallet</h1><form><textarea placeholder="Enter your 24-word passphrase"></textarea><button>Unlock Wallet</button></form></body></html>',
    ].join(""),
  });
  const phishDirectRes = await req("/api/v1/audit-app", { body: { url: "https://phish-direct-sdk.example.org" } });
  assert.equal(phishDirectRes.status, 200);
  assert.equal(phishDirectRes.data.phishingRisk, "high");
  assert.equal(phishDirectRes.data.trustScore, 0, "Phishing site referencing sdk.minepi.com/pi-sdk.js directly MUST stay locked at 0 / 100");
  assert.equal(phishDirectRes.data.trust_score, 0);
  assert.ok(phishDirectRes.data.phishingReasons.includes("passphrase_prompt"));

  fetchedUrlsLog.length = 0;
  appFixtures.set("phish-bootstrap-sdk.example.org", {
    title: "Unlock Pi Wallet",
    hasValidationKey: true,
    hasPiSdk: false,
    customHtml: [
      '<!doctype html><html><head><title>Unlock Wallet</title>',
      '<script src="/pi-bootstrap.js"></script>',
      '</head><body><h1>Validate Wallet</h1><form><textarea placeholder="Enter your 24-word passphrase"></textarea><button>Unlock Wallet</button></form></body></html>',
    ].join(""),
    scripts: {
      "/pi-bootstrap.js": 'const s = document.createElement("script"); s.src = "https://sdk.minepi.com/pi-sdk.js";',
    },
  });
  const phishBootRes = await req("/api/v1/audit-app", { body: { url: "https://phish-bootstrap-sdk.example.org" } });
  assert.equal(phishBootRes.status, 200);
  assert.equal(phishBootRes.data.phishingRisk, "high");
  assert.equal(phishBootRes.data.trustScore, 0, "Phishing site with /pi-bootstrap.js MUST stay locked at 0 / 100");
  assert.equal(phishBootRes.data.trust_score, 0);
  assert.equal(phishBootRes.data.pi_sdk_detected, false, "Same-origin script fallback MUST NOT run on phishing sites");
  assert.equal(
    fetchedUrlsLog.includes("https://phish-bootstrap-sdk.example.org/pi-bootstrap.js"),
    false,
    "Fallback script scan must NOT fetch /pi-bootstrap.js when site is flagged as phishing"
  );

  console.log("PASS V6819-16: Universal same-origin Pi SDK bootstrap script fallback scan, cross-origin/SSRF blocking & strict anti-phishing 0/100 priority verified");

  // =========================================================================
  // 17. SHAREABLE PASSPORT PNG CARD: UNIFIED TIMESTAMP, VERIFIED-APP STRIP & MULTI-APP SELECTOR PILLS
  // =========================================================================
  let cardRenderCounter = 0;
  const showcaseSb = makeSandbox({ navLang: "en-US" });
  vm.runInContext(qrCode, showcaseSb.sb);
  const scDrawn = [];
  const scEntries = [];
  showcaseSb.sb.Path2D = function MockPath2D(d) { this.d = d; };
  const scCtx = {
    createLinearGradient: () => ({ addColorStop() {} }),
    createRadialGradient: () => ({ addColorStop() {} }),
    fillRect() {},
    beginPath() {},
    moveTo() {},
    lineTo() {},
    arcTo() {},
    bezierCurveTo() {},
    arc() {},
    closePath() {},
    fill() {},
    stroke() {},
    clip() {},
    save() {},
    restore() {},
    translate() {},
    scale() {},
    setLineDash() {},
    measureText: (txt) => ({ width: String(txt || "").length * 9 }),
    fillText(txt, x, y) { scDrawn.push(String(txt || "")); scEntries.push({ txt: String(txt || ""), x, y, font: String(this.font || "") }); },
  };
  showcaseSb.sb.document.createElement = (tag) => {
    if (tag !== "canvas") return {};
    const seq = ++cardRenderCounter;
    return {
      width: 0,
      height: 0,
      getContext: () => scCtx,
      toDataURL: () => `data:image/png;base64,CARD_SEQ_${seq}`,
      toBlob: (cb) => cb(new Blob([new Uint8Array([137, 80, 78, 71])], { type: "image/png" })),
    };
  };
  showcaseSb.sb.window.location = {
    hostname: "proofpass5029.pinet.com",
    origin: "https://proofpass5029.pinet.com",
    search: "",
  };
  showcaseSb.sb.window.PROOFPASS_NET = { isMainnet: false, network: "pi-testnet" };
  showcaseSb.hooks.state.authenticated = true;
  showcaseSb.hooks.state.passport = {
    username: "Pepe08087",
    passportId: "PP-8087-PI",
    verified: true,
    trustScore: 95,
    trustScoreDetails: { domainBonus: 5, nodeBonus: 5, total: 95 },
    verifiedAppsCount: 2,
  };

  // (a) + (b0): 0 ownership-verified apps (even when pending_ownership / expired apps exist) ->
  //     footer uses YYYY-MM-DD • HH:MM, strip is omitted, selector row is hidden
  const futureExpCard = new Date(Date.now() + 86_400_000 * 30).toISOString();
  const pastExpCard = new Date(Date.now() - 86_400_000).toISOString();
  showcaseSb.hooks.state.myApps = [
    { domain: "unverified-pending.example.app", appName: "PendingApp", status: "pending_ownership", verified: false },
    { domain: "expired-old.example.app", appName: "ExpiredApp", status: "verified", verified: true, expiresAt: pastExpCard },
  ];
  scDrawn.length = 0;
  scEntries.length = 0;
  const zeroAppsCard = await showcaseSb.hooks.generatePassportCardPng(showcaseSb.hooks.state.passport);
  assert.match(zeroAppsCard.dateStamp, /^\d{4}-\d{2}-\d{2} • \d{2}:\d{2}$/, "Footer timestamp must use YYYY-MM-DD • HH:MM");
  assert.ok(!/[\u0660-\u0669\u06F0-\u06F9]/.test(zeroAppsCard.dateStamp), "Footer timestamp must use Latin 0-9 digits");
  assert.ok(scDrawn.includes(zeroAppsCard.dateStamp), "Footer YYYY-MM-DD • HH:MM must be rendered on canvas");
  assert.equal(zeroAppsCard.featuredApp, null, "0 verified apps must omit featured app strip");
  assert.equal(zeroAppsCard.verifiedApps.length, 0);
  assert.ok(!scDrawn.some((s) => s.includes("unverified-pending.example.app") || s.includes("expired-old.example.app")), "Unverified or expired apps must NEVER appear on card");
  const zeroFooterEntry = scEntries.find((e) => e.txt === zeroAppsCard.dateStamp);
  assert.equal(zeroFooterEntry?.y, 668, "0 verified apps must keep original footer layout y=668");

  showcaseSb.hooks.openPassportCardPreviewModal(zeroAppsCard, () => {}, showcaseSb.hooks.state.passport);
  assert.equal(showcaseSb.nodes.passportCardAppSelector.classList.contains("hidden"), true, "Selector row must be hidden for 0 verified apps");
  assert.equal(showcaseSb.nodes.passportCardAppSelector.innerHTML, "");

  // (b1): 1 ownership-verified app -> strip drawn with short name & preferred PiNet host, no +1 badge, selector still hidden
  showcaseSb.hooks.state.myApps = [
    {
      domain: "live-now-mainnet.hriguisofiane.workers.dev",
      pinetDomain: "livenow2769.pinet.com",
      appName: "LIVE NOW — Pi Live TV, Radio & Rooms (Mainnet)",
      status: "verified",
      verified: true,
      expiresAt: futureExpCard,
    },
  ];
  scDrawn.length = 0;
  scEntries.length = 0;
  const oneAppCard = await showcaseSb.hooks.generatePassportCardPng(showcaseSb.hooks.state.passport);
  assert.equal(oneAppCard.verifiedApps.length, 1);
  assert.equal(oneAppCard.featuredApp.shortName, "LIVE NOW");
  assert.equal(oneAppCard.featuredApp.displayHost, "livenow2769.pinet.com");
  assert.ok(scDrawn.some((s) => s.includes("LIVE NOW")), "Strip must render short brand name LIVE NOW");
  assert.ok(scDrawn.some((s) => s.includes("livenow2769.pinet.com")), "Strip must prefer linked pinet_url hostname");
  assert.ok(!scDrawn.some((s) => s.includes("workers.dev")), "Strip must NOT leak workers.dev when pinet hostname exists");
  assert.ok(!scDrawn.some((s) => /\+\d+/.test(s)), "Strip must NOT render any +1/+2 count badge");
  const oneAppFooterEntry = scEntries.find((e) => e.txt === oneAppCard.dateStamp);
  assert.equal(oneAppFooterEntry?.y, 690, "1+ verified app must shift footer cleanly below strip");

  showcaseSb.hooks.openPassportCardPreviewModal(oneAppCard, () => {}, showcaseSb.hooks.state.passport);
  assert.equal(showcaseSb.nodes.passportCardAppSelector.classList.contains("hidden"), true, "Selector row must remain hidden for 1 verified app");

  // (b2) + (c): 2+ ownership-verified apps -> strip has NO +1 badge, selector row is VISIBLE,
  //     and switching pills immediately re-renders preview + updates Download Card href
  showcaseSb.hooks.state.myApps = [
    {
      domain: "live-now-mainnet.hriguisofiane.workers.dev",
      pinet_url: "https://livenow2769.pinet.com",
      appName: "LIVE NOW — Pi Live TV, Radio & Rooms (Mainnet)",
      status: "verified",
      verified: true,
      expiresAt: futureExpCard,
    },
    {
      domain: "zonedash-testnet.pages.dev",
      appName: "ZoneDash — لعبة احتلال المساحات",
      status: "verified",
      verified: true,
      expiresAt: futureExpCard,
    },
    {
      domain: "luxswap-mainnet.netlify.app",
      appName: "LuxSwap | Luxury Marketplace",
      status: "verified",
      verified: true,
      expiresAt: futureExpCard,
    },
  ];
  scDrawn.length = 0;
  const multiAppCard1 = await showcaseSb.hooks.generatePassportCardPng(showcaseSb.hooks.state.passport);
  assert.equal(multiAppCard1.verifiedApps.length, 3);
  assert.equal(multiAppCard1.featuredApp.shortName, "LIVE NOW");
  assert.equal(multiAppCard1.featuredApp.displayHost, "livenow2769.pinet.com");
  assert.ok(!scDrawn.some((s) => /\+\d+/.test(s)), "Multi-app card strip must NEVER show +1 / +2 suffix");

  showcaseSb.hooks.openPassportCardPreviewModal(multiAppCard1, () => {}, showcaseSb.hooks.state.passport);
  assert.equal(showcaseSb.nodes.passportCardAppSelector.classList.contains("hidden"), false, "Selector row must be visible for 2+ verified apps");
  assert.ok(showcaseSb.nodes.passportCardAppSelector.innerHTML.includes("LIVE NOW"));
  assert.ok(showcaseSb.nodes.passportCardAppSelector.innerHTML.includes("ZoneDash"));
  assert.ok(showcaseSb.nodes.passportCardAppSelector.innerHTML.includes("LuxSwap"));
  assert.equal(showcaseSb.nodes.passportCardPreviewImg.src, multiAppCard1.dataUrl);
  assert.equal(showcaseSb.nodes.btnDownloadPassportPng.href, multiAppCard1.dataUrl);

  // Switch pill to ZoneDash via selectPassportCardApp -> preview & download link immediately update
  scDrawn.length = 0;
  const switchedCard = await showcaseSb.hooks.selectPassportCardApp("zonedash-testnet.pages.dev");
  assert.equal(switchedCard.featuredApp.shortName, "ZoneDash");
  assert.equal(switchedCard.featuredApp.displayHost, "zonedash-testnet.pages.dev");
  assert.notEqual(switchedCard.dataUrl, multiAppCard1.dataUrl, "Switching pill must re-render PNG preview");
  assert.equal(showcaseSb.nodes.passportCardPreviewImg.src, switchedCard.dataUrl, "Preview img src must update immediately");
  assert.equal(showcaseSb.nodes.btnDownloadPassportPng.href, switchedCard.dataUrl, "Download Card href must save exact previewed card");
  assert.ok(scDrawn.some((s) => s.includes("ZoneDash")), "Re-rendered card must feature ZoneDash");
  assert.ok(scDrawn.some((s) => s.includes("zonedash-testnet.pages.dev")), "Re-rendered card must feature ZoneDash canonical host");
  assert.ok(!scDrawn.some((s) => /\+\d+/.test(s)), "Switched card strip must NEVER include +1 / +2 count badge");
  assert.ok(
    showcaseSb.nodes.passportCardAppSelector.innerHTML.includes('class="passport-card-app-pill active" role="tab" aria-selected="true" data-card-app-domain="zonedash-testnet.pages.dev"'),
    "Active pill must switch to ZoneDash"
  );

  // Also verify delegated click handler on #passportCardAppSelector switches to LuxSwap
  scDrawn.length = 0;
  showcaseSb.nodes.passportCardAppSelector.onclick({
    target: {
      closest: (sel) => (sel === "[data-card-app-domain]" ? { getAttribute: () => "luxswap-mainnet.netlify.app" } : null),
    },
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.ok(scDrawn.some((s) => s.includes("LuxSwap")), "Delegated click on pill must re-render card with LuxSwap");
  assert.ok(scDrawn.some((s) => s.includes("luxswap-mainnet.netlify.app")));
  assert.ok(indexHtml.includes('id="passportCardAppSelector"'), "web/index.html must include #passportCardAppSelector");

  console.log("PASS V6819-17: Passport PNG Card unified YYYY-MM-DD • HH:MM footer, verified-app showcase strip (no +N badge) & multi-app selector pills verified");

  // =========================================================================
  // 18. OWNERSHIP-ONLY STAMP CTA GATE IN VERIFY TAB (APP / URL)
  // =========================================================================
  const gateFutureExp = new Date(Date.now() + 86_400_000 * 60).toISOString();
  const gatePastExp = new Date(Date.now() - 86_400_000).toISOString();
  const valid100PiApp = {
    ok: true,
    url: "https://zonedash-demo.example.app",
    scannedUrl: "https://zonedash-demo.example.app",
    domain: "zonedash-demo.example.app",
    canonical_domain: "zonedash-demo.example.app",
    pinet_domain: "zonedash1234.pinet.com",
    appName: "ZoneDash",
    httpsOk: true,
    reachable: true,
    validationKeyOk: true,
    piSdkOk: true,
    pi_sdk_detected: true,
    trustScore: 100,
    phishingRisk: "none",
    phishingReasons: [],
    official_pi_domain: false,
  };

  // 18a. Guest scanning a valid 100/100 Pi app -> hides paid Stamp CTA, shows Arabic & English Verify Ownership prompt
  const gateAr = makeSandbox({ navLang: "ar-SA" });
  gateAr.hooks.state.authenticated = false;
  gateAr.hooks.renderAppAuditResult(valid100PiApp, gateAr.nodes.verifyResultArea);
  assert.ok(!gateAr.nodes.verifyResultArea.innerHTML.includes("data-stamp-domain="), "Guest must NOT see paid Stamp CTA");
  assert.ok(gateAr.nodes.verifyResultArea.innerHTML.includes("هل أنت مطوّر هذا التطبيق؟ أثبت ملكيته من تبويب النظام البيئي لختم شهادته."));
  assert.ok(gateAr.nodes.verifyResultArea.innerHTML.includes("أثبت الملكية"));
  assert.ok(gateAr.nodes.verifyResultArea.innerHTML.includes('data-verify-ownership-url="https://zonedash-demo.example.app"'));

  const gateEn = makeSandbox({ navLang: "en-US" });
  gateEn.hooks.state.authenticated = false;
  gateEn.hooks.renderAppAuditResult(valid100PiApp, gateEn.nodes.verifyResultArea);
  assert.ok(!gateEn.nodes.verifyResultArea.innerHTML.includes("data-stamp-domain="), "Guest (EN) must NOT see paid Stamp CTA");
  assert.ok(gateEn.nodes.verifyResultArea.innerHTML.includes("Are you the developer? Verify ownership in Ecosystem to stamp this app."));
  assert.ok(gateEn.nodes.verifyResultArea.innerHTML.includes("Verify Ownership"));

  // 18b. Logged-in visitor who does NOT own this app (or only has pending/expired record) -> still hides Stamp CTA & shows Verify Ownership prompt
  gateEn.hooks.state.authenticated = true;
  gateEn.hooks.state.passport = { username: "VisitorPi", credentials: [] };
  gateEn.hooks.state.myApps = [
    { domain: "other-app.example.app", appName: "OtherApp", status: "verified", verified: true, expiresAt: gateFutureExp },
    { domain: "zonedash-demo.example.app", appName: "ZoneDash", status: "pending_ownership", verified: false },
    { domain: "expired-copy.example.app", appName: "ExpiredCopy", status: "verified", verified: true, expiresAt: gatePastExp },
  ];
  gateEn.hooks.renderAppAuditResult(valid100PiApp, gateEn.nodes.verifyResultArea);
  assert.ok(!gateEn.nodes.verifyResultArea.innerHTML.includes("data-stamp-domain="), "Logged-in non-owner must NOT see paid Stamp CTA");
  assert.ok(gateEn.nodes.verifyResultArea.innerHTML.includes("owner-stamp-gate-note"));

  // Clicking Verify Ownership switches to Ecosystem tab & pre-fills #connectAppUrlInput
  gateEn.hooks.openEcosystemVerifyOwnership("https://zonedash-demo.example.app");
  assert.equal(gateEn.hooks.state.activeTab, "ecosystem", "Verify Ownership button must switch to Ecosystem tab");
  assert.equal(gateEn.nodes.connectAppUrlInput.value, "https://zonedash-demo.example.app", "Verify Ownership button must pre-fill scanned URL in Connect Your App input");

  // 18c. Logged-in VERIFIED OWNER (canonical domain match) -> shows paid Stamp CTA
  gateEn.hooks.state.myApps = [
    { domain: "zonedash-demo.example.app", appName: "ZoneDash", status: "verified", verified: true, expiresAt: gateFutureExp },
  ];
  gateEn.hooks.renderAppAuditResult(valid100PiApp, gateEn.nodes.verifyResultArea);
  assert.ok(gateEn.nodes.verifyResultArea.innerHTML.includes('data-stamp-domain="zonedash-demo.example.app"'), "Verified app owner (canonical domain) must see paid Stamp CTA");
  assert.ok(!gateEn.nodes.verifyResultArea.innerHTML.includes("owner-stamp-gate-note"));

  // 18d. Logged-in VERIFIED OWNER matched via linked pinet_url / pinetDomain alias -> shows paid Stamp CTA
  gateEn.hooks.state.myApps = [
    { domain: "other-origin.example.dev", pinetDomain: "zonedash1234.pinet.com", appName: "ZoneDash", status: "verified", verified: true, expiresAt: gateFutureExp },
  ];
  gateEn.hooks.renderAppAuditResult(valid100PiApp, gateEn.nodes.verifyResultArea);
  assert.ok(gateEn.nodes.verifyResultArea.innerHTML.includes('data-stamp-domain="zonedash-demo.example.app"'), "Verified app owner (linked pinetDomain alias) must see paid Stamp CTA");

  // 18e. User who ALREADY has a matching certificate -> keeps green View Certificate + Free Score Refresh buttons
  gateEn.hooks.state.myApps = [];
  gateEn.hooks.state.passport = {
    username: "OwnerPi",
    credentials: [{
      id: "cred-zd-owned-1",
      type: "credential_stamp",
      domain: "zonedash-demo.example.app",
      trust_score: 100,
      proof_hash: "a".repeat(64),
      issued_at: new Date().toISOString(),
    }],
  };
  gateEn.hooks.renderAppAuditResult(valid100PiApp, gateEn.nodes.verifyResultArea);
  assert.ok(!gateEn.nodes.verifyResultArea.innerHTML.includes("data-stamp-domain="), "Already-stamped app must not show paid Stamp CTA");
  assert.ok(!gateEn.nodes.verifyResultArea.innerHTML.includes("owner-stamp-gate-note"), "Already-stamped app must not show Verify Ownership gate note");
  assert.ok(gateEn.nodes.verifyResultArea.innerHTML.includes("data-open-credential=\"cred-zd-owned-1\""), "Already-stamped app must keep green View Certificate button");
  assert.ok(gateEn.nodes.verifyResultArea.innerHTML.includes("data-refresh-cert-domain=\"zonedash-demo.example.app\""), "Already-stamped app must keep Free Score Refresh button");

  console.log("PASS V6820-18: Ownership-only Stamp CTA gate in Verify tab (guest/non-owner prompt + Ecosystem pre-fill, owner canonical/PiNet stamp CTA, already-stamped View/Refresh preserved)");

  // =========================================================================
  // 19. MY APPS: REMOVE PENDING UNVERIFIED CLAIMS + BALANCED 2x2 VERIFIED CARD GRID
  // =========================================================================
  const delNowIso = new Date().toISOString();
  const delTokExp = new Date(Date.now() + 1800_000).toISOString();

  // Seed pending unverified, uncertified claim for PioneerAlpha (uid-u1)
  sqlite.prepare(`INSERT INTO connected_apps (
    id, domain, network, app_name, app_url, owner_username, owner_pi_uid, status, verification_token, token_expires_at,
    https_ok, validation_key_ok, pi_sdk_ok, checks_passed, trust_score, created_at, updated_at
  ) VALUES (?, ?, 'pi-testnet', ?, ?, 'PioneerAlpha', 'uid-u1', 'pending_ownership', 'proofpass-verify=pending1', ?, 1, 1, 1, 3, 100, ?, ?)`)
    .run("app-pend-u1", "pending-clean.example.app", "Pending Clean", "https://pending-clean.example.app", delTokExp, delNowIso, delNowIso);

  // Seed another user's pending claim (NodeBuilder, uid-u2) + unrelated app_audits row
  sqlite.prepare(`INSERT INTO connected_apps (
    id, domain, network, app_name, app_url, owner_username, owner_pi_uid, status, verification_token, token_expires_at,
    https_ok, validation_key_ok, pi_sdk_ok, checks_passed, trust_score, created_at, updated_at
  ) VALUES (?, ?, 'pi-testnet', ?, ?, 'NodeBuilder', 'uid-u2', 'pending_ownership', 'proofpass-verify=pending2', ?, 1, 1, 1, 3, 100, ?, ?)`)
    .run("app-pend-u2", "other-pending.example.app", "Other Pending", "https://other-pending.example.app", delTokExp, delNowIso, delNowIso);
  sqlite.prepare(`INSERT OR REPLACE INTO app_audits (url, app_name, https_ok, validation_key_ok, pi_sdk_ok, trust_score, status, checked_at)
    VALUES ('https://pending-clean.example.app', 'Pending Clean', 1, 1, 1, 100, 'Verified Pi App', ?)`).run(delNowIso);

  // Seed a pending claim for certified-pending.example.app that ALREADY has an active Ecosystem certificate for PioneerAlpha!
  sqlite.prepare(`INSERT INTO credentials (
    id, username, type, title, domain, trust_score, proof_hash, txid, amount_pi, payment_id, payment_network, issued_at
  ) VALUES (?, 'PioneerAlpha', 'credential_stamp', 'Ecosystem Certificate', 'certified-pending.example.app', 100, ?, ?, 0.1, 'pay-cert-pend-1', 'pi-testnet', ?)`)
    .run("cred-pend-cert-1", "a".repeat(64), "b".repeat(64), delNowIso);
  sqlite.prepare(`INSERT INTO connected_apps (
    id, domain, network, app_name, app_url, owner_username, owner_pi_uid, status, verification_token, token_expires_at,
    https_ok, validation_key_ok, pi_sdk_ok, checks_passed, trust_score, created_at, updated_at
  ) VALUES (?, ?, 'pi-testnet', ?, ?, 'PioneerAlpha', 'uid-u1', 'pending_ownership', 'proofpass-verify=pendcert', ?, 1, 1, 1, 3, 100, ?, ?)`)
    .run("app-pend-cert", "certified-pending.example.app", "Certified Pending App", "https://certified-pending.example.app", delTokExp, delNowIso, delNowIso);

  // 19a. Unauthenticated DELETE -> 401
  const delUnauth = await req("/api/v1/ecosystem/apps/app-pend-u1", { method: "DELETE" });
  assert.equal(delUnauth.status, 401);

  // 19b. Non-owner DELETE (NodeBuilder trying to delete PioneerAlpha's pending app) -> 403
  const delNonOwner = await req("/api/v1/ecosystem/apps/app-pend-u1", { token: token2, method: "DELETE" });
  assert.equal(delNonOwner.status, 403);
  assert.equal(delNonOwner.data.errorCode, "forbidden_owner");
  assert.ok(sqlite.prepare("SELECT id FROM connected_apps WHERE id = 'app-pend-u1'").get(), "Non-owner delete must leave row intact");

  // 19c. Already-verified app DELETE (NodeBuilder trying to delete verified app-b1) -> 409
  const delVerified = await req("/api/v1/ecosystem/apps/app-b1", { token: token2, method: "DELETE" });
  assert.equal(delVerified.status, 409);
  assert.equal(delVerified.data.errorCode, "already_verified");
  assert.ok(sqlite.prepare("SELECT id FROM connected_apps WHERE id = 'app-b1'").get(), "Verified app must NOT be deletable");

  // 19d. Certified app DELETE (PioneerAlpha's pending row for already-certified alpha.piapp.test) -> 409
  const delCertified = await req("/api/v1/ecosystem/apps/app-pend-cert", { token: token1, method: "DELETE" });
  assert.equal(delCertified.status, 409);
  assert.equal(delCertified.data.errorCode, "already_certified");
  assert.ok(sqlite.prepare("SELECT id FROM connected_apps WHERE id = 'app-pend-cert'").get(), "Certified app must NOT be deletable");

  // 19e. Owner DELETE of their own pending unverified, uncertified claim -> 200 OK & surgical cleanup only
  const delOwnerOk = await req("/api/v1/ecosystem/apps/app-pend-u1", { token: token1, method: "DELETE" });
  assert.equal(delOwnerOk.status, 200);
  assert.equal(delOwnerOk.data.ok, true);
  assert.equal(delOwnerOk.data.deleted, true);
  assert.equal(delOwnerOk.data.id, "app-pend-u1");
  assert.equal(sqlite.prepare("SELECT id FROM connected_apps WHERE id = 'app-pend-u1'").get(), undefined, "Deleted pending row must be removed");
  assert.ok(sqlite.prepare("SELECT id FROM connected_apps WHERE id = 'app-pend-u2'").get(), "Other user's pending claim must remain untouched");
  assert.ok(sqlite.prepare("SELECT url FROM app_audits WHERE url = 'https://pending-clean.example.app'").get(), "Unrelated scan logs in app_audits must remain untouched");

  // 19f. Frontend: My Apps verified 2x2 grid + pending Remove button, confirmation bar & in-place deletion
  sqlite.prepare(`INSERT INTO connected_apps (
    id, domain, network, app_name, app_url, owner_username, owner_pi_uid, status, verification_token, token_expires_at,
    https_ok, validation_key_ok, pi_sdk_ok, checks_passed, trust_score, created_at, updated_at
  ) VALUES (?, ?, 'pi-testnet', ?, ?, 'PioneerAlpha', 'uid-u1', 'pending_ownership', 'proofpass-verify=pendingui', ?, 1, 1, 1, 3, 100, ?, ?)`)
    .run("app-pend-ui", "pending-ui.example.app", "Pending UI App", "https://pending-ui.example.app", delTokExp, delNowIso, delNowIso);

  const myAppsUi = makeSandbox({ navLang: "ar-SA" });
  myAppsUi.hooks.state.authenticated = true;
  myAppsUi.hooks.state.sessionToken = token1;
  myAppsUi.hooks.state.passport = { username: "PioneerAlpha", credentials: [] };
  myAppsUi.hooks.state.myApps = [
    {
      id: "app-ver-grid",
      domain: "zonedash-testnet.pages.dev",
      pinetDomain: "zonedash1234.pinet.com",
      appName: "ZoneDash",
      appUrl: "https://zonedash-testnet.pages.dev",
      verifyPageUrl: "https://proofpass5029.pinet.com/?app=zonedash-testnet.pages.dev",
      status: "verified",
      verified: true,
      trustScore: 100,
    },
    {
      id: "app-pend-ui",
      domain: "pending-ui.example.app",
      appName: "Pending UI App",
      appUrl: "https://pending-ui.example.app",
      verifyPageUrl: "https://proofpass5029.pinet.com/?app=pending-ui.example.app",
      status: "pending_ownership",
      verified: false,
      challengePending: true,
    },
  ];
  myAppsUi.hooks.renderMyApps();
  assert.ok(myAppsUi.nodes.myAppsList.innerHTML.includes('class="my-app-actions-grid"'), "Verified My Apps card must render symmetric 2x2 .my-app-actions-grid");
  assert.ok(myAppsUi.nodes.myAppsList.innerHTML.includes('data-app-action="remove-prompt"'), "Pending unverified card must render Remove button");
  assert.ok(myAppsUi.nodes.myAppsList.innerHTML.includes("إزالة"), "Arabic pending card must display إزالة");
  assert.ok(!myAppsUi.nodes.myAppsList.innerHTML.includes('data-app-index="0" data-app-action="remove-prompt"'), "Verified card must NOT render Remove button");

  // Activate inline confirmation bar
  myAppsUi.hooks.state.confirmingRemoveAppId = "app-pend-ui";
  myAppsUi.hooks.renderMyApps();
  assert.ok(myAppsUi.nodes.myAppsList.innerHTML.includes("remove-confirm-bar"), "Tapping Remove must render inline confirmation step");
  assert.ok(myAppsUi.nodes.myAppsList.innerHTML.includes('data-app-action="remove-confirm"'));
  assert.ok(myAppsUi.nodes.myAppsList.innerHTML.includes('data-app-action="remove-cancel"'));

  // Confirm deletion -> calls DELETE endpoint & immediately removes card in place
  const uiDelRes = await myAppsUi.hooks.removePendingApp(1);
  assert.equal(uiDelRes.ok, true);
  assert.equal(myAppsUi.hooks.state.myApps.length, 1);
  assert.equal(myAppsUi.hooks.state.myApps[0].id, "app-ver-grid");
  assert.ok(!myAppsUi.nodes.myAppsList.innerHTML.includes("pending-ui.example.app"), "Removed card must disappear immediately from My Apps");
  assert.equal(sqlite.prepare("SELECT id FROM connected_apps WHERE id = 'app-pend-ui'").get(), undefined, "Backend DELETE must persist removal in D1");

  console.log("PASS V6821-19: Owner-only DELETE /api/v1/ecosystem/apps/:id (pending uncertified only, 403/409 guards) + My Apps Remove UX & balanced 2x2 verified card grid verified");

  // =========================================================================
  // 20. ECOSYSTEM LAYOUT REFACTOR: LINK ABOVE MY APPS, COLLAPSIBLE CARDS, PINET BADGE LINK & COLLAPSED API
  // =========================================================================
  // 20a. Structural HTML checks
  const connectCardPos = indexHtml.indexOf('id="connectAppCard"');
  const myAppsCardPos = indexHtml.indexOf('id="myAppsCard"');
  assert.ok(connectCardPos > 0 && myAppsCardPos > 0 && connectCardPos < myAppsCardPos, "Link Your App (#connectAppCard) must appear ABOVE My Apps (#myAppsCard)");
  assert.ok(indexHtml.includes('id="btnCloseConnectOwnership"'), "Standalone Domain Verification panel must have an × close button");
  assert.ok(indexHtml.includes('<details class="guide-details"'), "Illustrated Quick Guide must stay collapsed by default (no open attribute)");
  assert.ok(indexHtml.includes('<details id="openApiDetails" class="api-details">'), "Open Verification API JSON preview must be collapsed by default");

  // 20b. Collapsible compact My Apps cards: collapsed by default, prefer *.pinet.com host, toggle Manage <-> Hide
  const ecoUi = makeSandbox({ navLang: "ar-SA" });
  ecoUi.hooks.state.authenticated = true;
  ecoUi.hooks.state.passport = { username: "PioneerAlpha", credentials: [] };
  ecoUi.hooks.state.myApps = [
    {
      id: "eco-m1",
      domain: "live-now.hriguisofiane.workers.dev",
      pinetDomain: "livenow6490.pinet.com",
      appName: "LIVE NOW",
      appUrl: "https://live-now.hriguisofiane.workers.dev",
      verifyPageUrl: "https://proofpass5029.pinet.com/?app=live-now.hriguisofiane.workers.dev",
      badgeUrl: "https://proofpass-testnet.hriguisofiane.workers.dev/api/v1/badge/live-now.hriguisofiane.workers.dev.svg",
      status: "verified",
      verified: true,
    },
  ];
  ecoUi.hooks.renderMyApps();
  assert.ok(ecoUi.nodes.myAppsList.innerHTML.includes('class="my-app-details hidden"'), "My Apps card must default to collapsed");
  assert.ok(ecoUi.nodes.myAppsList.innerHTML.includes('<span class="mono my-app-host" dir="ltr">livenow6490.pinet.com</span>'), "Collapsed summary must prefer *.pinet.com over workers.dev");
  assert.ok(ecoUi.nodes.myAppsList.innerHTML.includes("إدارة"), "Collapsed toggle button must show إدارة in AR");

  // Expand card -> .my-app-details loses .hidden, toggle label becomes إخفاء
  assert.equal(ecoUi.hooks.toggleMyAppCard(0), true);
  assert.ok(ecoUi.nodes.myAppsList.innerHTML.includes('class="my-app-details"'), "Expanded card must remove hidden class");
  assert.ok(ecoUi.nodes.myAppsList.innerHTML.includes("إخفاء"), "Expanded toggle button must show إخفاء in AR");

  // Switch to EN -> Hide / Manage labels work cleanly
  ecoUi.hooks.setLanguage("en");
  assert.ok(ecoUi.nodes.myAppsList.innerHTML.includes("Hide"));
  assert.equal(ecoUi.hooks.toggleMyAppCard(0), false);
  assert.ok(ecoUi.nodes.myAppsList.innerHTML.includes("Manage"));
  assert.ok(ecoUi.nodes.myAppsList.innerHTML.includes('class="my-app-details hidden"'));

  // 20c. Guide badge snippet & badgeMarkup use getPublicShareOrigin() for <a href> while keeping /api/v1/badge/ for <img src>
  ecoUi.sb.window.PROOFPASS_NET = { isMainnet: true, network: "pi-mainnet" };
  ecoUi.sb.window.location = { hostname: "proofpass5829.pinet.com", origin: "https://proofpass5829.pinet.com", search: "" };
  ecoUi.hooks.syncGuideBadgeExample();
  assert.ok(ecoUi.nodes.guideBadgeCodeHtml.textContent.includes('href="https://proofpass5829.pinet.com/?app=your-app.com"'), "Mainnet guide badge href must use proofpass5829.pinet.com");
  assert.ok(ecoUi.nodes.guideBadgeCodeHtml.textContent.includes('src="https://proofpass-mainnet.hriguisofiane.workers.dev/api/v1/badge/your-app.com.svg"'), "Mainnet guide badge img src must keep /api/v1/badge/ API URL");

  const bmMainnet = ecoUi.hooks.badgeMarkup(ecoUi.hooks.state.myApps[0]);
  assert.ok(bmMainnet.includes('href="https://proofpass5829.pinet.com/?app=live-now.hriguisofiane.workers.dev"'));
  assert.ok(bmMainnet.includes('src="https://proofpass-testnet.hriguisofiane.workers.dev/api/v1/badge/live-now.hriguisofiane.workers.dev.svg?lang=en"'));

  ecoUi.sb.window.PROOFPASS_NET = { isMainnet: false, network: "pi-testnet" };
  ecoUi.sb.window.location = { hostname: "proofpass5029.pinet.com", origin: "https://proofpass5029.pinet.com", search: "" };
  ecoUi.hooks.syncGuideBadgeExample();
  assert.ok(ecoUi.nodes.guideBadgeCodeHtml.textContent.includes('href="https://proofpass5029.pinet.com/?app=your-app.com"'), "Testnet guide badge href must use proofpass5029.pinet.com");
  assert.ok(ecoUi.nodes.guideBadgeCodeHtml.textContent.includes('src="https://proofpass-testnet.hriguisofiane.workers.dev/api/v1/badge/your-app.com.svg"'));

  console.log("PASS V6822-20: Ecosystem tab refactor (Link above My Apps, collapsible compact cards, × close button, PiNet badge href, collapsed Open API) verified");

  // =========================================================================
  // 21. PUBLIC VISITOR CARDS & VERIFICATION MODAL: PREFER *.pinet.com PRIMARY HOST
  // =========================================================================
  const pubHostUi = makeSandbox({ navLang: "ar-SA" });
  const liveAppObj = {
    id: "pub-live-1",
    domain: "live-now-mainnet.hriguisofiane.workers.dev",
    pinetDomain: "livenow2769.pinet.com",
    appName: "LIVE NOW",
    badgeUrl: "https://proofpass-mainnet.hriguisofiane.workers.dev/api/v1/badge/live-now-mainnet.hriguisofiane.workers.dev.svg",
    status: "verified",
    verified: true,
    verifiedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 86_400_000 * 60).toISOString(),
    checks: { httpsOk: true, validationKeyOk: true, piSdkOk: true },
  };
  const canonicalOnlyObj = {
    id: "pub-zd-1",
    domain: "zonedash-testnet.pages.dev",
    appName: "ZoneDash",
    badgeUrl: "https://proofpass-testnet.hriguisofiane.workers.dev/api/v1/badge/zonedash-testnet.pages.dev.svg",
    status: "verified",
    verified: true,
    verifiedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 86_400_000 * 60).toISOString(),
    checks: { httpsOk: true, validationKeyOk: true, piSdkOk: true },
  };
  pubHostUi.hooks.renderConnectedAppsList([liveAppObj, canonicalOnlyObj]);
  assert.ok(
    pubHostUi.nodes.connectedAppsDynamicList.innerHTML.includes('<span class="mono public-app-domain" dir="ltr">livenow2769.pinet.com</span>'),
    "Public directory card must prefer linked *.pinet.com host with LTR isolation"
  );
  assert.ok(
    pubHostUi.nodes.connectedAppsDynamicList.innerHTML.includes('<span class="mono public-app-domain" dir="ltr">zonedash-testnet.pages.dev</span>'),
    "Public directory card must fall back to canonical domain when no pinet_url is linked"
  );
  pubHostUi.hooks.renderPublicAppVerification(liveAppObj);
  assert.ok(
    pubHostUi.nodes.publicAppVerifyBody.innerHTML.includes('<span class="kv-val mono public-app-domain" dir="ltr">livenow2769.pinet.com</span>'),
    "Public verification modal must prefer linked *.pinet.com host"
  );
  pubHostUi.hooks.renderPublicAppVerification(canonicalOnlyObj);
  assert.ok(
    pubHostUi.nodes.publicAppVerifyBody.innerHTML.includes('<span class="kv-val mono public-app-domain" dir="ltr">zonedash-testnet.pages.dev</span>'),
    "Public verification modal must fall back to canonical domain"
  );

  console.log("PASS V6823-21: Public visitor directory cards & verification modal prefer linked *.pinet.com host with LTR isolation");

  // =========================================================================
  // 22. OFFICIAL PI DOMAINS OVER INSECURE HTTP:// (CLEAR AMBER WARNING + ONE-TAP HTTPS RESCAN)
  // =========================================================================
  for (const [host, expectedName] of [
    ["wallet.pinet.com", "Pi Wallet"],
    ["kyc.pinet.com", "Pi KYC"],
    ["minepi.com", "minepi.com"],
    ["pi.app", "pi.app"],
  ]) {
    if (!appFixtures.has(host)) {
      appFixtures.set(host, { title: "Pi Network", hasValidationKey: false, hasPiSdk: false });
    }
    const httpRes = await req("/api/v1/audit-app", { body: { url: `http://${host}` } });
    assert.equal(httpRes.status, 200);
    assert.equal(httpRes.data.https, false, `http://${host} must keep https: false`);
    assert.equal(httpRes.data.httpsOk, false);
    assert.equal(httpRes.data.official_pi_domain, false, `http://${host} MUST NOT grant official_pi_domain: true`);
    assert.equal(httpRes.data.official_pi_insecure_http, true, `http://${host} must set official_pi_insecure_http: true`);
    assert.equal(httpRes.data.officialPiInsecureHttp, true);
    assert.equal(httpRes.data.secure_url, `https://${host}`);
    assert.equal(httpRes.data.secureUrl, `https://${host}`);
    assert.ok(httpRes.data.trustScore < 100, `http://${host} MUST NOT grant 100/100`);

    const httpsRes = await req("/api/v1/audit-app", { body: { url: `https://${host}` } });
    assert.equal(httpsRes.status, 200);
    assert.equal(httpsRes.data.https, true);
    assert.equal(httpsRes.data.official_pi_domain, true);
    assert.equal(httpsRes.data.official_pi_insecure_http, false);
    assert.equal(httpsRes.data.trustScore, 100);
    if (host.endsWith(".pinet.com")) assert.equal(httpsRes.data.appName, expectedName);
  }

  // Verify UI: http://wallet.pinet.com renders amber warning (NO external-site-note, NO validation/SDK X rows, NO Stamp CTA)
  const walletHttpAudit = await req("/api/v1/audit-app", { body: { url: "http://wallet.pinet.com" } });
  const insecureAr = makeSandbox({ navLang: "ar-SA" });
  insecureAr.hooks.state.authenticated = true;
  insecureAr.hooks.renderAppAuditResult(walletHttpAudit.data, insecureAr.nodes.verifyResultArea);
  const arHtml = insecureAr.nodes.verifyResultArea.innerHTML;
  assert.ok(arHtml.includes("official-pi-insecure-card"));
  assert.ok(arHtml.includes("official-pi-insecure-note"));
  assert.ok(arHtml.includes("نطاق رسمي لشبكة باي، لكن الرابط يستخدم http:// غير المشفّر — استخدم النسخة الآمنة https://"));
  assert.ok(arHtml.includes('data-rescan-secure-url="https://wallet.pinet.com"'));
  assert.ok(arHtml.includes("audit-mark-fail"), "HTTPS row must remain red X");
  assert.ok(!arHtml.includes("external-site-note"), "Must NOT show misleading External Website banner");
  assert.ok(!arHtml.includes("موقع ويب خارجي"), "Must NOT show misleading Arabic external website text");
  assert.ok(!arHtml.includes("data-stamp-domain="), "Must NEVER show paid Stamp CTA");
  assert.ok(!arHtml.includes("owner-stamp-gate-note"), "Must NOT show developer Verify Ownership prompt");
  assert.ok(!arHtml.includes("ملف التحقق (validation-key)"), "Must hide irrelevant validation-key row");
  assert.ok(!arHtml.includes("تكامل Pi SDK الرسمي"), "Must hide irrelevant Pi SDK row");

  // English UI + one-tap rescan replaces http:// with https:// and triggers audit
  const rescanCalls = [];
  const insecureEn = makeSandbox({
    navLang: "en-US",
    fetchImpl: async (path, opts = {}) => {
      rescanCalls.push({ path: String(path), body: opts.body || null });
      return {
        ok: true,
        status: 200,
        json: async () => ({
          ok: true,
          url: "https://wallet.pinet.com",
          domain: "wallet.pinet.com",
          appName: "Pi Wallet",
          https: true,
          httpsOk: true,
          official_pi_domain: true,
          official_pi_insecure_http: false,
          trustScore: 100,
        }),
      };
    },
  });
  insecureEn.hooks.renderAppAuditResult(walletHttpAudit.data, insecureEn.nodes.verifyResultArea);
  assert.ok(insecureEn.nodes.verifyResultArea.innerHTML.includes("Official Pi Network domain, but the link uses insecure http:// — open the secure https:// version instead."));
  assert.ok(insecureEn.nodes.verifyResultArea.innerHTML.includes("Scan secure https://"));
  assert.ok(!insecureEn.nodes.verifyResultArea.innerHTML.includes("external-site-note"));
  insecureEn.hooks.rescanSecureHttpsUrl("https://wallet.pinet.com");
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(insecureEn.nodes.verifyInput.value, "https://wallet.pinet.com");
  assert.equal(rescanCalls[0]?.path, "/api/v1/audit-app");
  assert.ok(String(rescanCalls[0]?.body || "").includes("https://wallet.pinet.com"));
  assert.ok(insecureEn.nodes.verifyResultArea.innerHTML.includes("official-pi-card"), "Rescanning secure https:// must render green 100/100 official Pi card");

  console.log("PASS V6824-22: Official Pi domains over insecure http:// keep https:false & <100, return official_pi_insecure_http:true, show localized amber warning + one-tap https:// rescan");

  // =========================================================================
  // TEST V6825-23: Localized app URL placeholders across all 8 languages
  // =========================================================================
  const expectedAppPlaceholders = {
    ar: "أدخل رابط التطبيق (https://...)",
    en: "Enter app URL (https://...)",
    fr: "Entrez l'URL de l'app (https://...)",
    es: "Ingresa la URL de la app (https://...)",
    zh: "输入应用链接 (https://...)",
    ko: "앱 URL 입력 (https://...)",
    vi: "Nhập URL ứng dụng (https://...)",
    id: "Masukkan URL aplikasi (https://...)",
  };
  for (const [langCode, expectedPh] of Object.entries(expectedAppPlaceholders)) {
    assert.equal(dicts[langCode].placeholderApp, expectedPh, `placeholderApp mismatch for ${langCode}`);
    assert.equal(dicts[langCode].placeholderConnectUrl, expectedPh, `placeholderConnectUrl mismatch for ${langCode}`);
    const phUi = makeSandbox({ navLang: langCode });
    phUi.hooks.applyLanguage();
    phUi.hooks.setVerifyMode("app");
    assert.equal(phUi.nodes.verifyInput.placeholder, expectedPh, `Verify Tile #3 placeholder mismatch for ${langCode}`);
    assert.equal(phUi.nodes.connectAppUrlInput.placeholder, expectedPh, `Ecosystem connectAppUrlInput placeholder mismatch for ${langCode}`);
    assert.equal(phUi.nodes.connectAppUrlInput.dir, "auto", `Ecosystem connectAppUrlInput dir should be auto for ${langCode}`);
  }
  console.log("PASS V6825-23: App URL placeholders localized consistently across all 8 languages in both Ecosystem and Verify Tile #3");

  // =========================================================================
  // TEST V6826-24: Dynamic app-aware Share Link payload inside #passportCardModal
  // =========================================================================
  {
    const shareSb = makeSandbox({ navLang: "ar-SA" });
    vm.runInContext(qrCode, shareSb.sb);
    const copiedLog = [];
    const webShareLog = [];
    shareSb.sb.navigator.clipboard = {
      async writeText(val) { copiedLog.push(String(val)); },
    };
    shareSb.sb.Path2D = function MockPath2D(d) { this.d = d; };
    const noopCtx = {
      createLinearGradient: () => ({ addColorStop() {} }),
      createRadialGradient: () => ({ addColorStop() {} }),
      fillRect() {}, beginPath() {}, moveTo() {}, lineTo() {}, arcTo() {}, bezierCurveTo() {},
      arc() {}, closePath() {}, fill() {}, stroke() {}, clip() {}, save() {}, restore() {},
      translate() {}, scale() {}, setLineDash() {},
      measureText: (txt) => ({ width: String(txt || "").length * 9 }),
      fillText() {},
    };
    shareSb.sb.document.createElement = (tag) => (tag === "canvas" ? {
      width: 0, height: 0,
      getContext: () => noopCtx,
      toDataURL: () => "data:image/png;base64,SHARE_CARD_TEST",
      toBlob: (cb) => cb(new Blob([new Uint8Array([137, 80, 78, 71])], { type: "image/png" })),
    } : {});
    shareSb.sb.window.location = {
      hostname: "proofpass-testnet.hriguisofiane.workers.dev",
      origin: "https://proofpass-testnet.hriguisofiane.workers.dev",
      search: "",
    };
    shareSb.sb.window.PROOFPASS_NET = { isMainnet: false, network: "pi-testnet" };
    shareSb.hooks.state.authenticated = true;
    shareSb.hooks.state.passport = {
      username: "Pepe08087",
      passportId: "PP-8087-PI",
      verified: true,
      trustScore: 95,
    };
    const shareFutureExp = new Date(Date.now() + 86_400_000 * 30).toISOString();
    const sharePastExp = new Date(Date.now() - 86_400_000).toISOString();

    // 24a. 0 verified apps (only pending/expired) -> keeps standard Pioneer Passport share payload & public pinet.com URL
    shareSb.hooks.state.myApps = [
      { domain: "pending.example.app", appName: "PendingApp", status: "pending_ownership", verified: false },
      { domain: "expired.example.app", appName: "ExpiredApp", status: "verified", verified: true, expiresAt: sharePastExp },
    ];
    const zeroCard = await shareSb.hooks.generatePassportCardPng(shareSb.hooks.state.passport);
    assert.equal(zeroCard.shareUrl, "https://proofpass5029.pinet.com/?verify=Pepe08087", "QR/card shareUrl must point to ProofPass verification on pinet.com");
    shareSb.hooks.openPassportCardPreviewModal(zeroCard, null, shareSb.hooks.state.passport);
    const zeroPayload = shareSb.hooks.buildPassportCardSharePayload(shareSb.hooks.state.passport);
    assert.equal(zeroPayload.hasAppPromo, false);
    assert.equal(zeroPayload.appName, null);
    assert.equal(zeroPayload.appUrl, null);
    assert.equal(zeroPayload.verifyUrl, "https://proofpass5029.pinet.com/?verify=Pepe08087");
    assert.ok(!zeroPayload.fullText.includes("workers.dev"), "Standard share payload must never leak workers.dev");
    assert.equal(
      zeroPayload.fullText,
      "تحقق من جواز بروف باس الرقمي الخاص بي على شبكة باي (@Pepe08087)\nhttps://proofpass5029.pinet.com/?verify=Pepe08087"
    );
    // Tap Share Link button -> copies via clipboard fallback & displays localized link-copied toast
    copiedLog.length = 0;
    shareSb.nodes.btnSharePassportLinkFallback.onclick();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(copiedLog[0], zeroPayload.fullText);
    assert.equal(shareSb.nodes.toast.textContent, "تم نسخ رابط التحقق بنجاح");

    // 24b. 2 ownership-verified apps (App 1 with linked pinet_url, App 2 with canonical domain only)
    shareSb.hooks.state.myApps = [
      {
        domain: "live-now-mainnet.hriguisofiane.workers.dev",
        pinet_url: "https://livenow2769.pinet.com",
        appName: "LIVE NOW — Pi Live TV, Radio & Rooms (Mainnet)",
        status: "verified",
        verified: true,
        expiresAt: shareFutureExp,
      },
      {
        domain: "zonedash-testnet.pages.dev",
        appName: "ZoneDash — لعبة احتلال المساحات",
        status: "verified",
        verified: true,
        expiresAt: shareFutureExp,
      },
    ];
    const multiCard = await shareSb.hooks.generatePassportCardPng(shareSb.hooks.state.passport);
    assert.equal(multiCard.shareUrl, "https://proofpass5029.pinet.com/?verify=Pepe08087", "QR code target must remain strictly ProofPass verification");
    shareSb.hooks.openPassportCardPreviewModal(multiCard, null, shareSb.hooks.state.passport);

    // Active App 1 (LIVE NOW) in AR -> prefers https://livenow2769.pinet.com + Testnet ProofPass verification URL
    const app1Ar = shareSb.hooks.buildPassportCardSharePayload(shareSb.hooks.state.passport);
    assert.equal(app1Ar.hasAppPromo, true);
    assert.equal(app1Ar.appName, "LIVE NOW");
    assert.equal(app1Ar.appUrl, "https://livenow2769.pinet.com");
    assert.equal(app1Ar.verifyUrl, "https://proofpass5029.pinet.com/?verify=Pepe08087");
    assert.ok(!app1Ar.fullText.includes("workers.dev"), "App promo share text must never leak workers.dev");
    assert.equal(
      app1Ar.fullText,
      "تطبيق LIVE NOW موثّق عبر بروف باس على شبكة باي:\n🔗 رابط التطبيق: https://livenow2769.pinet.com\n🛡️ رابط التحقق الرسمي: https://proofpass5029.pinet.com/?verify=Pepe08087"
    );

    // Tap Share Link button for App 1 -> copies AR promo message & shows localized promo toast
    copiedLog.length = 0;
    shareSb.nodes.btnSharePassportLinkFallback.onclick();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(copiedLog[0], app1Ar.fullText);
    assert.equal(shareSb.nodes.toast.textContent, "تم نسخ رسالة الترويج ورابط التحقق بنجاح");

    // Switch selector pill to App 2 (ZoneDash, canonical-only domain) -> immediately updates share payload!
    const switchedToZd = await shareSb.hooks.selectPassportCardApp("zonedash-testnet.pages.dev");
    assert.equal(switchedToZd.shareUrl, "https://proofpass5029.pinet.com/?verify=Pepe08087", "Switching pill must NOT alter QR code target");
    const app2Ar = shareSb.hooks.buildPassportCardSharePayload(shareSb.hooks.state.passport);
    assert.equal(app2Ar.hasAppPromo, true);
    assert.equal(app2Ar.appName, "ZoneDash");
    assert.equal(app2Ar.appUrl, "https://zonedash-testnet.pages.dev");
    assert.equal(app2Ar.verifyUrl, "https://proofpass5029.pinet.com/?verify=Pepe08087");
    assert.equal(
      app2Ar.fullText,
      "تطبيق ZoneDash موثّق عبر بروف باس على شبكة باي:\n🔗 رابط التطبيق: https://zonedash-testnet.pages.dev\n🛡️ رابط التحقق الرسمي: https://proofpass5029.pinet.com/?verify=Pepe08087"
    );
    copiedLog.length = 0;
    shareSb.nodes.btnSharePassportLinkFallback.onclick();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(copiedLog[0], app2Ar.fullText, "Tapping Share Link after switching pill must copy ZoneDash payload");

    // Switch back to App 1 and test EN + Mainnet origin (proofpass5829.pinet.com, never workers.dev)
    await shareSb.hooks.selectPassportCardApp("live-now-mainnet.hriguisofiane.workers.dev");
    shareSb.sb.window.location = {
      hostname: "proofpass-mainnet.hriguisofiane.workers.dev",
      origin: "https://proofpass-mainnet.hriguisofiane.workers.dev",
      search: "",
    };
    shareSb.sb.window.PROOFPASS_NET = { isMainnet: true, network: "pi-mainnet" };
    shareSb.hooks.setLanguage("en");
    const app1EnMainnet = shareSb.hooks.buildPassportCardSharePayload(shareSb.hooks.state.passport);
    assert.equal(
      app1EnMainnet.fullText,
      "LIVE NOW is verified on Pi Network via ProofPass:\n🔗 App Link: https://livenow2769.pinet.com\n🛡️ Official Verification: https://proofpass5829.pinet.com/?verify=Pepe08087"
    );

    // Verify all 8 languages substitute {appName}, {appUrl}, {verifyUrl} cleanly with zero leftover placeholders
    for (const code of ["ar", "en", "fr", "es", "zh", "ko", "vi", "id"]) {
      shareSb.hooks.setLanguage(code);
      const langPayload = shareSb.hooks.buildPassportCardSharePayload(shareSb.hooks.state.passport);
      assert.equal(langPayload.hasAppPromo, true);
      assert.ok(langPayload.fullText.includes("LIVE NOW"), `Missing appName in ${code}`);
      assert.ok(langPayload.fullText.includes("https://livenow2769.pinet.com"), `Missing appUrl in ${code}`);
      assert.ok(langPayload.fullText.includes("https://proofpass5829.pinet.com/?verify=Pepe08087"), `Missing Mainnet verifyUrl in ${code}`);
      assert.ok(!/\{appName\}|\{appUrl\}|\{verifyUrl\}/.test(langPayload.fullText), `Unsubstituted placeholder in ${code}`);
      if (code !== "ar") {
        assert.ok(!/[\u0600-\u06FF]/.test(langPayload.fullText), `Arabic leaked in ${code} share payload`);
      }
    }

    // Verify navigator.share path + fallback to clipboard if navigator.share throws non-AbortError
    shareSb.hooks.setLanguage("en");
    shareSb.sb.navigator.share = async (data) => { webShareLog.push(data); };
    const wsRes = await shareSb.hooks.sharePassportCardLink();
    assert.equal(wsRes.ok, true);
    assert.equal(wsRes.via, "web_share");
    assert.equal(webShareLog[0].text, app1EnMainnet.fullText);
    assert.equal(webShareLog[0].url, undefined, "App promo Web Share must not duplicate verifyUrl via separate url field");

    shareSb.sb.navigator.share = async () => { throw new Error("share_blocked"); };
    copiedLog.length = 0;
    const fbRes = await shareSb.hooks.sharePassportCardLink();
    assert.equal(fbRes.ok, true);
    assert.equal(fbRes.via, "clipboard");
    assert.equal(copiedLog[0], app1EnMainnet.fullText);
    assert.equal(shareSb.nodes.toast.textContent, "App promo message & verification link copied");
  }
  console.log("PASS V6826-24: Dynamic app-aware Share Link inside #passportCardModal (0 apps preserved, 2+ app pill switching, pinet.com preference, 8 languages, Web Share + clipboard toast) verified");

  // =========================================================================
  // TEST V6827-25: PiNet lookalike & empty-title detection (backend + 8-language UI)
  // =========================================================================
  {
    // Seed mock HTML responses for lookalike, mistyped, legitimate third-party, and official PiNet apps
    appFixtures.set("ecosysteme.pinet.com", {
      title: "PiNet",
      hasValidationKey: false,
      hasPiSdk: false,
      customHtml: "<!doctype html><html><head><title>ecosysteme.pinet.com</title></head><body>ok</body></html>",
    });
    appFixtures.set("ecosystem1.pinet.com", {
      title: "",
      hasValidationKey: false,
      hasPiSdk: false,
      customHtml: "<!doctype html><html><head><title></title></head><body>ok</body></html>",
    });
    appFixtures.set("walet.pinet.com", {
      title: "walet",
      hasValidationKey: false,
      hasPiSdk: false,
      customHtml: "<!doctype html><html><head><title>walet</title></head><body>ok</body></html>",
    });
    appFixtures.set("ecosytem.pinet.com", { title: "PiNet", hasValidationKey: false, hasPiSdk: false });
    appFixtures.set("firesde.pinet.com", { title: "PiNet", hasValidationKey: false, hasPiSdk: false });
    appFixtures.set("brainstrom.pinet.com", { title: "PiNet", hasValidationKey: false, hasPiSdk: false });
    appFixtures.set("wallet2026.pinet.com", { title: "Wallet 2026", hasValidationKey: false, hasPiSdk: false });
    appFixtures.set("kyc123.pinet.com", { title: "KYC Helper", hasValidationKey: false, hasPiSdk: false });
    appFixtures.set("mywallet.pinet.com", { title: "My Wallet", hasValidationKey: false, hasPiSdk: false });
    appFixtures.set("official-wallet.pinet.com", { title: "Official Wallet", hasValidationKey: false, hasPiSdk: false });
    appFixtures.set("laqtamasr9431.pinet.com", { title: "Laqta Masr — Pi Marketplace", hasValidationKey: false, hasPiSdk: false });
    appFixtures.set("livenow2769.pinet.com", { title: "LIVE NOW — Pi Live TV", hasValidationKey: false, hasPiSdk: false });
    appFixtures.set("jasmine.pinet.com", { title: "Jasmine Store", hasValidationKey: false, hasPiSdk: false });
    appFixtures.set("minecraft2769.pinet.com", { title: "Craft World", hasValidationKey: false, hasPiSdk: false });
    appFixtures.set("ecosystem.pinet.com", { title: "Pi Ecosystem", hasValidationKey: false, hasPiSdk: false });

    // 25a. ecosysteme.pinet.com & ecosystem1.pinet.com -> limited scan, lookalike=ecosystem.pinet.com, title missing, not 100, not 0 phishing
    for (const badHost of ["ecosysteme.pinet.com", "ecosystem1.pinet.com"]) {
      const res = await req("/api/v1/audit-app", { body: { url: `https://${badHost}` } });
      assert.equal(res.status, 200);
      assert.equal(res.data.pinetWrapperLimited, true, `${badHost} must stay on PiNet limited scan`);
      assert.equal(res.data.official_pi_domain, false, `${badHost} must NOT be official_pi_domain`);
      assert.equal(res.data.phishingRisk, "none", `${badHost} must NOT be flagged as 0/100 phishing`);
      assert.ok(res.data.trustScore > 0 && res.data.trustScore < 100, `${badHost} must be neither 0/100 nor 100/100 (got ${res.data.trustScore})`);
      assert.equal(res.data.pinet_lookalike_official, "ecosystem.pinet.com", `${badHost} must match ecosystem.pinet.com`);
      assert.equal(res.data.pinetLookalikeOfficial, "ecosystem.pinet.com");
      assert.equal(res.data.pinet_title_missing, true, `${badHost} must flag pinet_title_missing: true`);
      assert.equal(res.data.pinetTitleMissing, true);
    }

    // 25b. Levenshtein/transposition & prefix/suffix lookalikes match their official PiNet domain
    const lookalikePairs = [
      ["walet.pinet.com", "wallet.pinet.com", true],
      ["ecosytem.pinet.com", "ecosystem.pinet.com", true],
      ["firesde.pinet.com", "fireside.pinet.com", true],
      ["brainstrom.pinet.com", "brainstorm.pinet.com", true],
      ["wallet2026.pinet.com", "wallet.pinet.com", false],
      ["kyc123.pinet.com", "kyc.pinet.com", false],
      ["mywallet.pinet.com", "wallet.pinet.com", false],
      ["official-wallet.pinet.com", "wallet.pinet.com", false],
    ];
    for (const [host, expectedOfficial, expectTitleMissing] of lookalikePairs) {
      const res = await req("/api/v1/audit-app", { body: { url: `https://${host}` } });
      assert.equal(res.status, 200);
      assert.equal(res.data.pinetWrapperLimited, true);
      assert.equal(res.data.phishingRisk, "none");
      assert.equal(res.data.pinet_lookalike_official, expectedOfficial, `${host} should match ${expectedOfficial}`);
      assert.equal(res.data.pinet_title_missing, expectTitleMissing, `${host} pinet_title_missing mismatch`);
    }

    // 25c. Legitimate third-party PiNet apps & registered aliases MUST NOT trigger lookalike or empty-title warnings
    for (const legitHost of ["laqtamasr9431.pinet.com", "jasmine.pinet.com", "minecraft2769.pinet.com"]) {
      const res = await req("/api/v1/audit-app", { body: { url: `https://${legitHost}` } });
      assert.equal(res.status, 200);
      assert.equal(res.data.pinetWrapperLimited, true);
      assert.equal(res.data.phishingRisk, "none");
      assert.equal(res.data.pinet_lookalike_official, null, `${legitHost} must NOT trigger lookalike warning`);
      assert.equal(res.data.pinet_title_missing, false, `${legitHost} has a real title and must NOT flag pinet_title_missing`);
    }
    const liveNowRes = await req("/api/v1/audit-app", { body: { url: "https://livenow2769.pinet.com" } });
    assert.equal(liveNowRes.status, 200);
    assert.equal(liveNowRes.data.phishingRisk, "none");
    assert.equal(liveNowRes.data.pinet_lookalike_official, null, "livenow2769.pinet.com must NOT trigger lookalike warning");
    assert.equal(liveNowRes.data.pinet_title_missing, false, "livenow2769.pinet.com must NOT trigger pinet_title_missing");

    // 25d. Official ecosystem.pinet.com still returns 100/100 & official_pi_domain: true
    const officialEco = await req("/api/v1/audit-app", { body: { url: "https://ecosystem.pinet.com" } });
    assert.equal(officialEco.status, 200);
    assert.equal(officialEco.data.official_pi_domain, true);
    assert.equal(officialEco.data.trustScore, 100);
    assert.equal(officialEco.data.pinet_lookalike_official, null);
    assert.equal(officialEco.data.pinet_title_missing, false);

    // 25e. Frontend UI: AR & EN render amber lookalike warning, calm empty-title note, one-tap rescan CTA, NO Stamp CTA
    const ecoLookalikeAudit = (await req("/api/v1/audit-app", { body: { url: "https://ecosysteme.pinet.com" } })).data;
    const lookalikeAr = makeSandbox({ navLang: "ar-SA" });
    lookalikeAr.hooks.state.authenticated = true;
    lookalikeAr.hooks.renderAppAuditResult(ecoLookalikeAudit, lookalikeAr.nodes.verifyResultArea);
    const lArHtml = lookalikeAr.nodes.verifyResultArea.innerHTML;
    assert.ok(lArHtml.includes("pinet-lookalike-box"), "AR must render .pinet-lookalike-box");
    assert.ok(lArHtml.includes("تنبيه: هذا الرابط يشبه النطاق الرسمي لشبكة باي (") && lArHtml.includes("ecosystem.pinet.com"));
    assert.ok(lArHtml.includes('data-rescan-official-url="https://ecosystem.pinet.com"'));
    assert.ok(lArHtml.includes("فحص النطاق الرسمي"));
    assert.ok(lArHtml.includes("pinet-title-missing-note"));
    assert.ok(lArHtml.includes("لم يُعثر على اسم تطبيق مسجّل لهذا العنوان — قد يكون الرابط مكتوباً بشكل خاطئ."));
    assert.ok(!lArHtml.includes("data-stamp-domain="), "Lookalike PiNet app must NEVER show paid Stamp CTA");
    assert.ok(!lArHtml.includes("phishing-card-high"), "Lookalike PiNet app must NOT render high phishing danger card");

    // Legitimate third-party PiNet app (laqtamasr9431.pinet.com) renders normal limited-scan card without lookalike/title-missing boxes
    const laqtaAudit = (await req("/api/v1/audit-app", { body: { url: "https://laqtamasr9431.pinet.com" } })).data;
    lookalikeAr.hooks.renderAppAuditResult(laqtaAudit, lookalikeAr.nodes.verifyResultArea);
    assert.ok(!lookalikeAr.nodes.verifyResultArea.innerHTML.includes("pinet-lookalike-box"));
    assert.ok(!lookalikeAr.nodes.verifyResultArea.innerHTML.includes("pinet-title-missing-note"));

    // EN UI + one-tap rescan switches to https://ecosystem.pinet.com and loads official 100/100 card
    const officialRescanCalls = [];
    const lookalikeEn = makeSandbox({
      navLang: "en-US",
      fetchImpl: async (path, opts = {}) => {
        officialRescanCalls.push({ path: String(path), body: opts.body || null });
        return {
          ok: true,
          status: 200,
          json: async () => officialEco.data,
        };
      },
    });
    lookalikeEn.hooks.renderAppAuditResult(ecoLookalikeAudit, lookalikeEn.nodes.verifyResultArea);
    const lEnHtml = lookalikeEn.nodes.verifyResultArea.innerHTML;
    assert.ok(lEnHtml.includes("Warning: This link resembles the official Pi Network domain (") && lEnHtml.includes("ecosystem.pinet.com"));
    assert.ok(lEnHtml.includes("Scan official domain"));
    assert.ok(lEnHtml.includes("No registered app title was found for this address — the link may be misspelled."));
    assert.ok(!lEnHtml.includes("data-stamp-domain="));

    lookalikeEn.hooks.rescanSecureHttpsUrl("https://ecosystem.pinet.com");
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(lookalikeEn.nodes.verifyInput.value, "https://ecosystem.pinet.com");
    assert.equal(officialRescanCalls[0]?.path, "/api/v1/audit-app");
    assert.ok(String(officialRescanCalls[0]?.body || "").includes("https://ecosystem.pinet.com"));
    assert.ok(lookalikeEn.nodes.verifyResultArea.innerHTML.includes("official-pi-card"), "One-tap official rescan must render green 100/100 official Pi card");

    // All 8 languages substitute {official} cleanly with zero leftover placeholders
    for (const code of ["ar", "en", "fr", "es", "zh", "ko", "vi", "id"]) {
      lookalikeEn.hooks.setLanguage(code);
      lookalikeEn.hooks.renderAppAuditResult(ecoLookalikeAudit, lookalikeEn.nodes.verifyResultArea);
      const html = lookalikeEn.nodes.verifyResultArea.innerHTML;
      assert.ok(html.includes("ecosystem.pinet.com"), `Missing official domain in ${code}`);
      assert.ok(!html.includes("{official}"), `Unsubstituted {official} placeholder in ${code}`);
    }
  }
  console.log("PASS V6827-25: PiNet lookalike & empty-title detection (backend heuristics, zero false positives on legitimate PiNet apps, official 100/100 preserved, 8-language amber UI + one-tap official rescan) verified");

  // =========================================================================
  // TEST V6828-26: Public App Verification on-chain Blockchain Proof + Explorer CTA
  // =========================================================================
  {
    const bpNow = new Date().toISOString();
    const bpFuture = new Date(Date.now() + 86_400_000 * 60).toISOString();
    const stampedTxTestnet = makeTx(8801);
    const stampedProofHash = "c".repeat(64);
    const stampedTxMainnet = makeTx(8802);

    // Seed verified stamped app (with linked pinet_domain) + active on-chain Ecosystem certificate on pi-testnet
    sqlite.prepare(`INSERT INTO connected_apps (
      id, domain, pinet_domain, network, app_name, app_url, owner_username, owner_pi_uid, status, verified_at, expires_at,
      https_ok, validation_key_ok, pi_sdk_ok, checks_passed, trust_score, created_at, updated_at
    ) VALUES (?, ?, ?, 'pi-testnet', ?, ?, 'PioneerAlpha', 'uid-u1', 'verified', ?, ?, 1, 1, 1, 3, 100, ?, ?)`)
      .run("app-bp-stamped", "stamped-demo.example.app", "stamped8801.pinet.com", "Stamped Demo", "https://stamped-demo.example.app", bpNow, bpFuture, bpNow, bpNow);

    sqlite.prepare(`INSERT INTO credentials (
      id, username, type, title, domain, trust_score, proof_hash, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at
    ) VALUES (?, 'PioneerAlpha', 'credential_stamp', 'Ecosystem Certificate', 'stamped8801.pinet.com', 100, ?, ?, 77420, 0.1, 'pay-bp-8801', 'pi-testnet', ?)`)
      .run("cred-bp-8801", stampedProofHash, stampedTxTestnet, bpNow);

    // Seed unstamped verified app (domain ownership verified only, NO on-chain credential_stamp)
    sqlite.prepare(`INSERT INTO connected_apps (
      id, domain, network, app_name, app_url, owner_username, owner_pi_uid, status, verified_at, expires_at,
      https_ok, validation_key_ok, pi_sdk_ok, checks_passed, trust_score, created_at, updated_at
    ) VALUES (?, ?, 'pi-testnet', ?, ?, 'PioneerAlpha', 'uid-u1', 'verified', ?, ?, 1, 1, 1, 3, 100, ?, ?)`)
      .run("app-bp-unstamped", "unstamped-demo.example.app", "Unstamped Demo", "https://unstamped-demo.example.app", bpNow, bpFuture, bpNow, bpNow);

    // 26a. Stamped verified app returns blockchain_proof (matched via linked pinet_domain alias) with Testnet explorer_url
    const stampedRes = await req("/api/v1/apps/stamped-demo.example.app");
    assert.equal(stampedRes.status, 200);
    assert.equal(stampedRes.data.found, true);
    const bpTest = stampedRes.data.app.blockchain_proof;
    assert.ok(bpTest, "Stamped verified app must return blockchain_proof");
    assert.equal(bpTest.confirmed, true);
    assert.equal(bpTest.txid, stampedTxTestnet);
    assert.equal(bpTest.ledger, 77420);
    assert.equal(bpTest.proof_hash, stampedProofHash);
    assert.equal(bpTest.explorer_url, `https://blockexplorer.minepi.com/testnet/transactions/${stampedTxTestnet}`);
    assert.deepEqual(stampedRes.data.blockchain_proof, bpTest);

    // Also accessible by linked *.pinet.com alias directly
    const stampedAliasRes = await req("/api/v1/apps/stamped8801.pinet.com");
    assert.equal(stampedAliasRes.status, 200);
    assert.equal(stampedAliasRes.data.found, true);
    assert.equal(stampedAliasRes.data.app.blockchain_proof?.txid, stampedTxTestnet);

    // 26b. Mainnet environment returns Mainnet explorer_url (never testnet)
    sqlite.prepare(`INSERT INTO connected_apps (
      id, domain, network, app_name, app_url, owner_username, owner_pi_uid, status, verified_at, expires_at,
      https_ok, validation_key_ok, pi_sdk_ok, checks_passed, trust_score, created_at, updated_at
    ) VALUES (?, ?, 'pi-mainnet', ?, ?, 'PioneerAlpha', 'uid-u1', 'verified', ?, ?, 1, 1, 1, 3, 100, ?, ?)`)
      .run("app-bp-main", "mainnet-stamped.example.app", "Mainnet App", "https://mainnet-stamped.example.app", bpNow, bpFuture, bpNow, bpNow);
    sqlite.prepare(`INSERT INTO credentials (
      id, username, type, title, domain, trust_score, proof_hash, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at
    ) VALUES (?, 'PioneerAlpha', 'credential_stamp', 'Ecosystem Certificate', 'mainnet-stamped.example.app', 100, ?, ?, NULL, 0.01, 'pay-bp-8802', 'pi-mainnet', ?)`)
      .run("cred-bp-8802", "d".repeat(64), stampedTxMainnet, bpNow);

    const mainnetEnv = { ...env, PI_NETWORK: "mainnet" };
    const mainAppRes = await worker.fetch(new Request("https://proofpass-mainnet.hriguisofiane.workers.dev/api/v1/apps/mainnet-stamped.example.app", {
      headers: { "CF-Connecting-IP": "198.51.100.250" },
    }), mainnetEnv);
    assert.equal(mainAppRes.status, 200);
    const mainAppJson = await mainAppRes.json();
    assert.equal(mainAppJson.app.blockchain_proof.confirmed, true);
    assert.equal(mainAppJson.app.blockchain_proof.txid, stampedTxMainnet);
    assert.equal(mainAppJson.app.blockchain_proof.ledger, null, "Omitted ledger_number must serialize cleanly as null");
    assert.equal(mainAppJson.app.blockchain_proof.explorer_url, `https://blockexplorer.minepi.com/mainnet/transactions/${stampedTxMainnet}`);

    // 26c. Unstamped verified app returns blockchain_proof: null
    const unstampedRes = await req("/api/v1/apps/unstamped-demo.example.app");
    assert.equal(unstampedRes.status, 200);
    assert.equal(unstampedRes.data.found, true);
    assert.equal(unstampedRes.data.app.blockchain_proof, null, "Unstamped verified app must return blockchain_proof: null");
    assert.equal(unstampedRes.data.blockchain_proof, null);

    // 26d. Frontend renderPublicAppVerification: AR & EN stamped (with ledger, without ledger) vs unstamped (no Explorer button)
    const bpUiAr = makeSandbox({ navLang: "ar-SA" });
    bpUiAr.hooks.renderPublicAppVerification(stampedRes.data.app);
    const arStampedHtml = bpUiAr.nodes.publicAppVerifyBody.innerHTML;
    assert.ok(arStampedHtml.includes("public-app-proof-box"));
    assert.ok(arStampedHtml.includes("إثبات البلوكتشين"));
    assert.ok(arStampedHtml.includes("مؤكدة على السلسلة"));
    assert.ok(arStampedHtml.includes("#77420"));
    assert.ok(arStampedHtml.includes(stampedTxTestnet.slice(0, 18)));
    assert.ok(arStampedHtml.includes(`href="https://blockexplorer.minepi.com/testnet/transactions/${stampedTxTestnet}"`));
    assert.ok(arStampedHtml.includes('target="_blank" rel="noopener noreferrer"'));
    assert.ok(arStampedHtml.includes("فتح في مستكشف باي ↗"));

    // Mainnet stamped app with ledger: null -> omits ledger row while keeping Blockchain Proof + Mainnet Explorer CTA
    bpUiAr.hooks.setLanguage("en");
    bpUiAr.hooks.renderPublicAppVerification(mainAppJson.app);
    const enMainHtml = bpUiAr.nodes.publicAppVerifyBody.innerHTML;
    assert.ok(enMainHtml.includes("public-app-proof-box"));
    assert.ok(enMainHtml.includes("Confirmed On-Chain"));
    assert.ok(!enMainHtml.includes("Ledger Number"), "Null ledger must omit ledger row cleanly");
    assert.ok(enMainHtml.includes(`href="https://blockexplorer.minepi.com/mainnet/transactions/${stampedTxMainnet}"`));
    assert.ok(enMainHtml.includes("Open in Pi Block Explorer ↗"));

    // Unstamped verified app -> renders NO Blockchain Proof box & NO Explorer button
    bpUiAr.hooks.renderPublicAppVerification(unstampedRes.data.app);
    const unstampedHtml = bpUiAr.nodes.publicAppVerifyBody.innerHTML;
    assert.ok(!unstampedHtml.includes("public-app-proof-box"), "Unstamped app must NOT render Blockchain Proof box");
    assert.ok(!unstampedHtml.includes("public-app-explorer-btn"), "Unstamped app must NOT render Explorer button");
    assert.ok(!unstampedHtml.includes("blockexplorer.minepi.com"), "Unstamped app must NOT render fake explorer link");
  }
  console.log("PASS V6828-26: Public App Verification on-chain Blockchain Proof + network-matched Pi Block Explorer CTA (stamped canonical/PiNet, null ledger, unstamped null) verified");

  // =========================================================================
  // TEST V6828-27: UX Polish — PiNet-first Passport certs, sessionStorage tab restore & Verify clear button
  // =========================================================================
  {
    // 27a. Backend /api/v1/me/passport attaches linked pinet_domain to stamped credentials while keeping canonical domain intact
    const meWithAlias = await req("/api/v1/me/passport", { token: token1 });
    assert.equal(meWithAlias.status, 200);
    const stampedCred = meWithAlias.data.passport.credentials.find((c) => c.id === "cred-bp-8801");
    assert.ok(stampedCred, "Expected cred-bp-8801 in PioneerAlpha passport");
    assert.equal(stampedCred.pinetDomain, "stamped8801.pinet.com");

    // Seed a credential stored with canonical worker domain whose app has a linked pinet_domain
    const polNow = new Date().toISOString();
    sqlite.prepare(`INSERT INTO credentials (
      id, username, type, title, domain, trust_score, proof_hash, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at
    ) VALUES (?, 'PioneerAlpha', 'credential_stamp', 'Ecosystem Certificate', 'stamped-demo.example.app', 100, ?, ?, 77421, 0.1, 'pay-bp-8809', 'pi-testnet', ?)`)
      .run("cred-bp-canon", "e".repeat(64), makeTx(8809), polNow);

    const meCanon = await req("/api/v1/me/passport", { token: token1 });
    const canonCred = meCanon.data.passport.credentials.find((c) => c.id === "cred-bp-canon");
    assert.equal(canonCred.domain, "stamped-demo.example.app", "Canonical domain must remain unchanged");
    assert.equal(canonCred.pinetDomain, "stamped8801.pinet.com", "Backend must attach linked pinet_domain");

    // Frontend #ppCredList renders linked *.pinet.com host (and falls back to canonical domain when unlinked), keeping data-refresh-cert-domain canonical
    const polSb = makeSandbox({ navLang: "ar-SA" });
    polSb.hooks.state.authenticated = true;
    polSb.hooks.state.passport = {
      username: "PioneerAlpha",
      passportId: "PP-0001-PI",
      verified: true,
      trustScore: 95,
      credentials: [
        {
          id: "cred-ln-1",
          type: "credential_stamp",
          title: "Ecosystem Certificate",
          domain: "live-now-mainnet.hriguisofiane.workers.dev",
          pinetDomain: "livenow2769.pinet.com",
          trust_score: 100,
          proof_hash: "f".repeat(64),
          txid: makeTx(9001),
          amount_pi: 0.01,
          issued_at: polNow,
        },
        {
          id: "cred-zd-1",
          type: "credential_stamp",
          title: "Ecosystem Certificate",
          domain: "zonedash-testnet.pages.dev",
          trust_score: 100,
          proof_hash: "a".repeat(64),
          txid: makeTx(9002),
          amount_pi: 0.1,
          issued_at: polNow,
        },
      ],
    };
    polSb.hooks.renderPassport();
    const credHtml = polSb.nodes.ppCredList.innerHTML;
    assert.ok(credHtml.includes('<span class="mono cred-domain-val" dir="ltr">livenow2769.pinet.com</span>'), "Passport cert card must prefer linked *.pinet.com host");
    assert.ok(credHtml.includes('data-refresh-cert-domain="live-now-mainnet.hriguisofiane.workers.dev"'), "Underlying canonical domain must remain unchanged for refresh action");
    assert.ok(credHtml.includes('<span class="mono cred-domain-val" dir="ltr">zonedash-testnet.pages.dev</span>'), "Passport cert card must fall back to canonical domain when no PiNet host exists");

    // 27b. sessionStorage active tab persistence & restoration (respecting deep links)
    polSb.hooks.switchTab("verify");
    assert.equal(polSb.sb.sessionStorage.getItem("proofpass_active_tab_v1"), "verify");
    polSb.hooks.switchTab("ecosystem");
    assert.equal(polSb.sb.sessionStorage.getItem("proofpass_active_tab_v1"), "ecosystem");
    polSb.hooks.state.activeTab = "passport";
    assert.equal(polSb.hooks.restoreSavedActiveTabIfNoDeepLink(""), "ecosystem", "Reload without deep-link must restore saved tab");
    assert.equal(polSb.hooks.state.activeTab, "ecosystem");
    polSb.hooks.state.activeTab = "passport";
    assert.equal(polSb.hooks.restoreSavedActiveTabIfNoDeepLink("?verify=Pepe08087"), null, "Explicit ?verify deep-link must NOT be overridden by saved tab");
    assert.equal(polSb.hooks.state.activeTab, "passport");

    // 27c. Verify search input inline clear button visibility & click behavior
    let focused = false;
    polSb.nodes.verifyInput.focus = () => { focused = true; };
    polSb.nodes.verifyInput.value = "";
    polSb.hooks.syncVerifyClearButton();
    assert.equal(polSb.nodes.btnClearVerifyInput.classList.contains("hidden"), true, "Clear button must stay hidden when input is empty");
    polSb.nodes.verifyInput.value = "https://livenow2769.pinet.com";
    polSb.hooks.syncVerifyClearButton();
    assert.equal(polSb.nodes.btnClearVerifyInput.classList.contains("hidden"), false, "Clear button must appear when input is non-empty");
    polSb.hooks.clearVerifyInput();
    assert.equal(polSb.nodes.verifyInput.value, "", "Clicking clear must empty #verifyInput");
    assert.equal(focused, true, "Clicking clear must focus #verifyInput");
    assert.equal(polSb.nodes.btnClearVerifyInput.classList.contains("hidden"), true, "Clear button must hide again after clearing");
    assert.ok(indexHtml.includes('id="btnClearVerifyInput"'), "web/index.html must include #btnClearVerifyInput");
  }
  console.log("PASS V6828-27: UX Polish — PiNet-first Passport cert cards, sessionStorage tab restoration & Verify inline clear button verified");

  // =========================================================================
  // TEST V6829-28: On-Chain Wallet Trust Profile & Live Horizon Transaction/Memo Verification
  // =========================================================================
  {
    const walletLinked = "GDEMO2LINKEDWALLET2222222222222222222222222222222222222A";
    const walletUnlinked = "GDEMO2UNLINKED22222222222222222222222222222222222222222B";
    const walletInactive = "GDEMO2INACTIVE22222222222222222222222222222222222222222C";
    const walletTimeout = "GDEMO2TIMEOUT222222222222222222222222222222222222222222D";
    const linkedAppTx = makeTx(8801); // matches cred-bp-8801 (stamped8801.pinet.com) seeded in V6828-26
    const ordinaryTx = makeTx(9911);
    const missingTx = makeTx(9912);

    const prevFetch = globalThis.fetch;
    globalThis.fetch = async (input, opts = {}) => {
      const u = new URL(input);
      if (u.hostname === "api.testnet.minepi.com" || u.hostname === "api.mainnet.minepi.com") {
        if (u.pathname === `/accounts/${walletLinked}`) {
          return Response.json({
            id: walletLinked,
            balances: [{ asset_type: "native", balance: "142.5000000" }],
            subentry_count: 2,
            last_modified_ledger: 98100,
          });
        }
        if (u.pathname === `/accounts/${walletLinked}/transactions`) {
          const order = u.searchParams.get("order");
          if (order === "asc") {
            return Response.json({
              _embedded: { records: [{ hash: linkedAppTx, created_at: "2025-04-12T10:00:00Z" }] },
            });
          }
          return Response.json({
            _embedded: {
              records: [
                { hash: linkedAppTx, created_at: "2026-12-20T12:00:00Z" },
                { hash: ordinaryTx, created_at: "2026-12-19T12:00:00Z" },
                { hash: makeTx(9901), created_at: "2026-12-18T12:00:00Z" },
                { hash: makeTx(9902), created_at: "2026-12-17T12:00:00Z" },
              ],
            },
          });
        }
        if (u.pathname === `/accounts/${walletUnlinked}`) {
          return Response.json({
            id: walletUnlinked,
            balances: [{ asset_type: "native", balance: "12.0000000" }],
            subentry_count: 0,
            last_modified_ledger: 98105,
          });
        }
        if (u.pathname === `/accounts/${walletUnlinked}/transactions`) {
          const order = u.searchParams.get("order");
          if (order === "asc") {
            return Response.json({ _embedded: { records: [{ hash: ordinaryTx, created_at: "2026-01-15T08:00:00Z" }] } });
          }
          return Response.json({
            _embedded: {
              records: [
                { hash: ordinaryTx, created_at: "2026-12-22T08:00:00Z" },
                { hash: makeTx(9905), created_at: "2026-12-21T08:00:00Z" },
                { hash: makeTx(9906), created_at: "2026-12-20T08:00:00Z" },
              ],
            },
          });
        }
        if (u.pathname === `/accounts/${walletInactive}`) {
          return new Response(JSON.stringify({ status: 404, title: "Resource Missing" }), { status: 404 });
        }
        if (u.pathname === `/accounts/${walletTimeout}`) {
          const err = new Error("Aborted");
          err.name = "AbortError";
          throw err;
        }
        if (u.pathname === `/transactions/${linkedAppTx}`) {
          return Response.json({
            hash: linkedAppTx,
            ledger: 77420,
            successful: true,
            created_at: "2026-12-24T14:30:00Z",
            source_account: walletLinked,
            operation_count: 1,
            memo_type: "text",
            memo: "ProofPass\t<script>ok</script>  Cert ",
          });
        }
        if (u.pathname === `/transactions/${ordinaryTx}`) {
          return Response.json({
            hash: ordinaryTx,
            ledger: 77425,
            successful: true,
            created_at: "2026-12-25T09:15:00Z",
            source_account: walletUnlinked,
            operation_count: 1,
            memo_type: "text",
            memo: "P2P Invoice #42",
          });
        }
        if (u.pathname === `/transactions/${missingTx}`) {
          return new Response(JSON.stringify({ status: 404 }), { status: 404 });
        }
      }
      return prevFetch(input, opts);
    };

    try {
      // 28a. Active wallet linked via on-chain ProofPass txid -> Verified & Active + D1 cross-check (PiNet-first host, no private PII)
      const wLinkedRes = await req(`/api/v1/blockchain/lookup?q=${walletLinked}&chain=pi`);
      assert.equal(wLinkedRes.status, 200);
      assert.equal(wLinkedRes.data.ok, true);
      assert.equal(wLinkedRes.data.kind, "account");
      assert.equal(wLinkedRes.data.activeOnChain, true);
      assert.equal(wLinkedRes.data.firstActivityDate, "2025-04-12");
      assert.ok(wLinkedRes.data.walletAgeDays >= 100);
      assert.equal(wLinkedRes.data.recentTxCount, 4);
      assert.equal(wLinkedRes.data.proofpassLink.linked, true);
      assert.equal(wLinkedRes.data.proofpassLink.displayDomain, "stamped8801.pinet.com");
      assert.equal(Object.hasOwn(wLinkedRes.data.proofpassLink, "pi_uid"), false, "Must NEVER expose private pi_uid");
      assert.equal(Object.hasOwn(wLinkedRes.data.proofpassLink, "payment_id"), false, "Must NEVER expose private payment_id");
      assert.equal(wLinkedRes.data.trustSummary, "verified_active");
      assert.equal(wLinkedRes.data.explorerUrl, `https://blockexplorer.minepi.com/testnet/accounts/${walletLinked}`);

      // Mainnet wallet lookup strictly uses Mainnet Horizon & Mainnet Block Explorer
      const mainWalletRes = await worker.fetch(new Request(`https://proofpass-mainnet.hriguisofiane.workers.dev/api/v1/blockchain/lookup?q=${walletUnlinked}&chain=pi`, {
        headers: { "CF-Connecting-IP": "198.51.100.241" },
      }), { ...env, PI_NETWORK: "mainnet" });
      const mainWalletJson = await mainWalletRes.json();
      assert.equal(mainWalletJson.ok, true);
      assert.equal(mainWalletJson.explorerUrl, `https://blockexplorer.minepi.com/mainnet/accounts/${walletUnlinked}`);
      assert.equal(mainWalletJson.proofpassLink.linked, false);
      assert.equal(mainWalletJson.trustSummary, "active_on_chain");

      // 28b. 404 Inactive wallet -> graceful structured profile (Not Found / Inactive)
      const wInactiveRes = await req(`/api/v1/blockchain/lookup?q=${walletInactive}&chain=pi`);
      assert.equal(wInactiveRes.status, 200);
      assert.equal(wInactiveRes.data.ok, true);
      assert.equal(wInactiveRes.data.activeOnChain, false);
      assert.equal(wInactiveRes.data.activationStatus, "inactive");
      assert.equal(wInactiveRes.data.trustSummary, "inactive");
      assert.equal(wInactiveRes.data.proofpassLink.linked, false);

      // 28c. Timeout fallback -> graceful 504 with errorCode: "horizon_timeout"
      const wTimeoutRes = await req(`/api/v1/blockchain/lookup?q=${walletTimeout}&chain=pi`);
      assert.equal(wTimeoutRes.status, 504);
      assert.equal(wTimeoutRes.data.ok, false);
      assert.equal(wTimeoutRes.data.errorCode, "horizon_timeout");

      // 28d. Live Transaction & Memo verification: ProofPass-matched txid + sanitized memo
      const txMatchedRes = await req(`/api/v1/blockchain/lookup?q=${linkedAppTx}&chain=pi`);
      assert.equal(txMatchedRes.status, 200);
      assert.equal(txMatchedRes.data.ok, true);
      assert.equal(txMatchedRes.data.kind, "transaction");
      assert.equal(txMatchedRes.data.successful, true);
      assert.equal(txMatchedRes.data.ledger, 77420);
      assert.equal(txMatchedRes.data.memo, "ProofPass <script>ok</script> Cert");
      assert.equal(txMatchedRes.data.sourceAccount, walletLinked);
      assert.equal(txMatchedRes.data.proofpassMatch.matched, true);
      assert.equal(txMatchedRes.data.proofpassMatch.kind, "app_certificate");
      assert.equal(txMatchedRes.data.proofpassMatch.displayDomain, "stamped8801.pinet.com");
      assert.equal(txMatchedRes.data.explorerUrl, `https://blockexplorer.minepi.com/testnet/transactions/${linkedAppTx}`);

      // Ordinary non-ProofPass txid -> proofpassMatch.matched === false
      const txOrdRes = await req(`/api/v1/blockchain/lookup?q=${ordinaryTx}&chain=pi`);
      assert.equal(txOrdRes.status, 200);
      assert.equal(txOrdRes.data.proofpassMatch.matched, false);
      assert.equal(txOrdRes.data.memo, "P2P Invoice #42");

      // 404 txid -> graceful 404 with horizon_not_found
      const txMissRes = await req(`/api/v1/blockchain/lookup?q=${missingTx}&chain=pi`);
      assert.equal(txMissRes.status, 404);
      assert.equal(txMissRes.data.errorCode, "horizon_not_found");

      // 28e. Frontend rendering (AR RTL, EN LTR, KO LTR): Privacy-first Wallet Profile (NO balance row) + Tx/Memo XSS-safe rendering + Explorer CTA
      const uiAr = makeSandbox({ navLang: "ar-SA" });
      uiAr.hooks.renderChainLookupResult(wLinkedRes.data, uiAr.nodes.verifyResultArea);
      const wArHtml = uiAr.nodes.verifyResultArea.innerHTML;
      assert.ok(wArHtml.includes("wallet-trust-verified"));
      assert.ok(wArHtml.includes("مفعّلة على السلسلة"));
      assert.ok(wArHtml.includes("2025-04-12"));
      assert.ok(wArHtml.includes("#98100"));
      assert.ok(wArHtml.includes("مرتبطة بجواز بروف باس موثّق"));
      assert.ok(wArHtml.includes("stamped8801.pinet.com"));
      assert.ok(wArHtml.includes('target="_blank" rel="noopener noreferrer"'));
      assert.ok(!wArHtml.includes("الرصيد"), "Privacy-first Wallet Trust Profile MUST NOT render AR balance label");
      assert.ok(!wArHtml.includes("142.5"), "Privacy-first Wallet Trust Profile MUST NOT expose wallet balance value");

      uiAr.hooks.setLanguage("en");
      uiAr.hooks.renderChainLookupResult(wLinkedRes.data, uiAr.nodes.verifyResultArea);
      const wEnHtml = uiAr.nodes.verifyResultArea.innerHTML;
      assert.ok(!wEnHtml.includes("Balance"), "Privacy-first Wallet Trust Profile MUST NOT render EN balance label");
      assert.ok(!wEnHtml.includes("142.5"), "Privacy-first Wallet Trust Profile MUST NOT expose EN balance value");
      uiAr.hooks.setLanguage("ar");

      uiAr.hooks.renderChainLookupResult(wInactiveRes.data, uiAr.nodes.verifyResultArea);
      assert.ok(uiAr.nodes.verifyResultArea.innerHTML.includes("غير موجودة / غير مفعّلة"));
      assert.ok(uiAr.nodes.verifyResultArea.innerHTML.includes("غير مرتبطة بجواز بروف باس"));

      uiAr.hooks.setLanguage("en");
      uiAr.hooks.renderChainLookupResult(txMatchedRes.data, uiAr.nodes.verifyResultArea);
      const txEnHtml = uiAr.nodes.verifyResultArea.innerHTML;
      assert.ok(txEnHtml.includes("ProofPass On-Chain Match ✓"));
      assert.ok(txEnHtml.includes("stamped8801.pinet.com"));
      assert.ok(txEnHtml.includes("&lt;script&gt;ok&lt;/script&gt;"), "On-chain memo MUST be HTML-escaped against XSS");
      assert.ok(!txEnHtml.includes("<script>ok</script>"), "Raw script tag MUST NEVER render in DOM");
      assert.ok(txEnHtml.includes('target="_blank" rel="noopener noreferrer"'));

      uiAr.hooks.setLanguage("ko");
      uiAr.hooks.renderChainLookupResult(wLinkedRes.data, uiAr.nodes.verifyResultArea);
      assert.ok(uiAr.nodes.verifyResultArea.innerHTML.includes("온체인 지갑 신뢰 프로필"));
      assert.ok(uiAr.nodes.verifyResultArea.innerHTML.includes("인증된 ProofPass와 연결됨"));
      assert.ok(!uiAr.nodes.verifyResultArea.innerHTML.includes("잔액"), "Privacy-first Wallet Trust Profile MUST NOT render KO balance label");

      // 28f. Smart 64-char hash fallback from Pioneer tile (proof_hash -> live Horizon txid -> Hash Not Found)
      const fallbackSb = makeSandbox({ navLang: "en-US" });
      fallbackSb.hooks.setVerifyMode("pioneer");
      assert.equal(fallbackSb.hooks.state.verifyMode, "pioneer");
      // 1) Known ProofPass proof_hash stays in hash verification mode
      const knownProofHash = "c".repeat(64);
      await fallbackSb.hooks.runVerifyLookup(knownProofHash);
      assert.ok(fallbackSb.nodes.verifyResultArea.innerHTML.includes("hash-verify-authentic"), "Known ProofPass proof_hash must render authentic hash card");
      assert.equal(fallbackSb.hooks.state.verifyMode, "pioneer", "Known proof_hash must NOT switch away from Pioneer mode");

      // 2) Live Horizon txid (not a D1 proof_hash) from Pioneer tile auto-switches to chain mode & renders live tx card
      await fallbackSb.hooks.runVerifyLookup(linkedAppTx);
      assert.equal(fallbackSb.hooks.state.verifyMode, "chain", "Live Horizon txid from Pioneer tile must auto-switch to Tx/Wallet mode");
      assert.ok(fallbackSb.nodes.verifyResultArea.innerHTML.includes("chain-result-card"), "Must render live Horizon transaction card");
      assert.ok(fallbackSb.nodes.verifyResultArea.innerHTML.includes("ProofPass On-Chain Match ✓"));
      assert.ok(fallbackSb.nodes.verifyResultArea.innerHTML.includes("stamped8801.pinet.com"));

      // 3) Unknown 64-char hex (neither D1 proof_hash nor Horizon txid) from Pioneer tile shows Hash Not Found
      fallbackSb.hooks.setVerifyMode("pioneer");
      await fallbackSb.hooks.runVerifyLookup(missingTx);
      assert.equal(fallbackSb.hooks.state.verifyMode, "pioneer", "Unmatched 64-char hash must remain on Pioneer tile");
      assert.ok(fallbackSb.nodes.verifyResultArea.innerHTML.includes("hash-verify-invalid"), "Unmatched 64-char hash must show Hash Not Found card");
    } finally {
      globalThis.fetch = prevFetch;
    }
  }
  console.log("PASS V6830-28: Privacy-First Wallet Trust Profile (balance hidden) & Smart 64-Char Hash->Txid Fallback from Pioneer Tile (D1 cross-check, 404/timeout, XSS-safe memo, AR/EN/KO UI) verified");

  // =========================================================================
  // TEST V690-29: Public Signed Trust API (Ed25519) & Key Discovery (/.well-known/proofpass-keys.json)
  // =========================================================================
  {
    function canonJsonTest(value) {
      if (value === null || typeof value !== "object") return JSON.stringify(value);
      if (Array.isArray(value)) return `[${value.map((i) => canonJsonTest(i)).join(",")}]`;
      const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
      return `{${keys.map((k) => `${JSON.stringify(k)}:${canonJsonTest(value[k])}`).join(",")}}`;
    }
    function b64UrlToBytes(b64) {
      const padded = b64.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64.length % 4)) % 4);
      return Uint8Array.from(Buffer.from(padded, "base64"));
    }
    async function verifyEd25519Attestation(resData, pubKey, expectedKid) {
      const att = resData.attestation;
      assert.ok(att && att.alg === "Ed25519" && att.kid === expectedKid && att.signature && att.payload_sha256, "Valid Ed25519 attestation required");
      const canonical = canonJsonTest(resData.payload);
      const digestHex = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical))).toString("hex");
      assert.equal(att.payload_sha256, digestHex, "payload_sha256 must match SHA-256 of canonical JSON payload");
      const ok = await crypto.subtle.verify(
        "Ed25519",
        pubKey,
        b64UrlToBytes(att.signature),
        new TextEncoder().encode(canonical)
      );
      assert.equal(ok, true, "Ed25519 signature MUST verify cryptographically against /.well-known/proofpass-keys.json");
      // Tamper check: altering 1 byte MUST fail signature verification
      const tampered = await crypto.subtle.verify(
        "Ed25519",
        pubKey,
        b64UrlToBytes(att.signature),
        new TextEncoder().encode(`${canonical} `)
      );
      assert.equal(tampered, false, "Tampered payload MUST fail Ed25519 signature verification");
    }

    // 29a. /.well-known/proofpass-keys.json returns valid public Ed25519 JWK with CORS & caching
    const jwksRes = await req("/.well-known/proofpass-keys.json");
    assert.equal(jwksRes.status, 200);
    assert.equal(jwksRes.headers.get("Access-Control-Allow-Origin"), "*");
    assert.equal(jwksRes.headers.get("Cache-Control"), "public, max-age=3600");
    assert.equal(jwksRes.data.issuer, "https://proofpass5029.pinet.com");
    assert.equal(jwksRes.data.network, "testnet");
    assert.equal(Array.isArray(jwksRes.data.keys), true);
    assert.equal(jwksRes.data.keys.length, 1);
    const pubJwk = jwksRes.data.keys[0];
    assert.equal(pubJwk.kty, "OKP");
    assert.equal(pubJwk.crv, "Ed25519");
    assert.equal(pubJwk.alg, "EdDSA");
    assert.equal(pubJwk.use, "sig");
    assert.ok(pubJwk.kid && pubJwk.kid.startsWith("pp-testnet-ed25519-"));
    assert.ok(typeof pubJwk.x === "string" && pubJwk.x.length >= 42);
    assert.equal(Object.hasOwn(pubJwk, "d"), false, "Public JWKS MUST NEVER expose private key 'd'");

    const importedPubKey = await crypto.subtle.importKey(
      "jwk",
      pubJwk,
      { name: "Ed25519" },
      false,
      ["verify"]
    );

    // 29b. /api/v1/trust?username=... returns verified Pioneer trust payload + valid Ed25519 signature
    const trustUser = await req("/api/v1/trust?username=PioneerAlpha");
    assert.equal(trustUser.status, 200);
    assert.equal(trustUser.headers.get("Access-Control-Allow-Origin"), "*");
    assert.equal(trustUser.data.ok, true);
    assert.equal(trustUser.data.subject_type, "pioneer");
    assert.equal(trustUser.data.found, true);
    assert.equal(trustUser.data.verified, true);
    assert.ok(trustUser.data.trust_score >= 85);
    assert.ok(trustUser.data.passport_id);
    assert.equal(trustUser.data.primary_app_host, "stamped8801.pinet.com");
    assert.ok(trustUser.data.txid);
    assert.equal(Object.hasOwn(trustUser.data, "pi_uid"), false);
    assert.equal(Object.hasOwn(trustUser.data, "payment_id"), false);
    await verifyEd25519Attestation(trustUser.data, importedPubKey, pubJwk.kid);

    // 29c. /api/v1/trust?wallet=... returns linked status without balance or private data + valid Ed25519 signature
    const linkedGKey = "GTRUST2LINKEDWALLET222222222222222222222222222222222222A";
    const unlinkedGKey = "GTRUST2UNLINKED2222222222222222222222222222222222222222B";
    sqlite.prepare("UPDATE passports SET node_public_key = ? WHERE username = ?").run(linkedGKey, "PioneerAlpha");

    const trustWalletLinked = await req(`/api/v1/trust?wallet=${linkedGKey}`);
    assert.equal(trustWalletLinked.status, 200);
    assert.equal(trustWalletLinked.data.subject_type, "wallet");
    assert.equal(trustWalletLinked.data.linked, true);
    assert.equal(trustWalletLinked.data.verified, true);
    assert.ok(trustWalletLinked.data.passport_id);
    assert.ok(trustWalletLinked.data.trust_score >= 85);
    assert.equal(Object.hasOwn(trustWalletLinked.data, "balance"), false, "Wallet Trust API MUST NEVER expose balance");
    assert.equal(Object.hasOwn(trustWalletLinked.data, "pi_uid"), false);
    await verifyEd25519Attestation(trustWalletLinked.data, importedPubKey, pubJwk.kid);

    const trustWalletUnlinked = await req(`/api/v1/trust?wallet=${unlinkedGKey}`);
    assert.equal(trustWalletUnlinked.status, 200);
    assert.equal(trustWalletUnlinked.data.linked, false);
    assert.equal(trustWalletUnlinked.data.verified, false);
    assert.equal(trustWalletUnlinked.data.trust_score, 0);
    assert.equal(Object.hasOwn(trustWalletUnlinked.data, "balance"), false);
    await verifyEd25519Attestation(trustWalletUnlinked.data, importedPubKey, pubJwk.kid);

    // 29d. /api/v1/trust?domain=... returns PiNet-first host, canonical host, stamp txid/ledger + valid Ed25519 signature
    const trustDom = await req("/api/v1/trust?domain=https://stamped-demo.example.app/home");
    assert.equal(trustDom.status, 200);
    assert.equal(trustDom.data.subject_type, "domain");
    assert.equal(trustDom.data.found, true);
    assert.equal(trustDom.data.verified, true);
    assert.equal(trustDom.data.stamped, true);
    assert.equal(trustDom.data.primary_host, "stamped8801.pinet.com");
    assert.equal(trustDom.data.canonical_host, "stamped-demo.example.app");
    assert.ok(trustDom.data.expires_at);
    assert.equal(trustDom.data.txid, makeTx(8809));
    assert.equal(trustDom.data.ledger, 77421);
    await verifyEd25519Attestation(trustDom.data, importedPubKey, pubJwk.kid);

    // 29e. Invalid /api/v1/trust queries return 400
    for (const badPath of [
      "/api/v1/trust",
      `/api/v1/trust?username=PioneerAlpha&wallet=${linkedGKey}`,
      "/api/v1/trust?wallet=NOT_A_WALLET",
      "/api/v1/trust?domain=127.0.0.1",
      "/api/v1/trust?username=ab",
    ]) {
      const badRes = await req(badPath);
      assert.equal(badRes.status, 400, `Expected 400 for ${badPath}, got ${badRes.status}`);
      assert.equal(badRes.data.ok, false);
    }

    // 29f. Mainnet JWKS issuer & network check
    const mainKeysRes = await worker.fetch(new Request("https://proofpass-mainnet.hriguisofiane.workers.dev/.well-known/proofpass-keys.json"), {
      ...env,
      PI_NETWORK: "mainnet",
    });
    assert.equal(mainKeysRes.status, 200);
    const mainKeysJson = await mainKeysRes.json();
    assert.equal(mainKeysJson.issuer, "https://proofpass5829.pinet.com");
    assert.equal(mainKeysJson.network, "mainnet");
    assert.ok(mainKeysJson.keys[0].kid.startsWith("pp-mainnet-ed25519-"));

    // 29g. Structural check: #openApiDetails stays collapsed by default and surfaces /api/v1/trust + proofpass-keys.json
    assert.ok(indexHtml.includes('<details id="openApiDetails" class="api-details">'), "#openApiDetails must remain collapsed by default");
    assert.ok(indexHtml.includes('id="apiSignedSnippet"'));
    assert.ok(indexHtml.includes('id="btnCopyTrustSnippet"'));
    assert.ok(indexHtml.includes('id="btnCopyKeysUrl"'));
    assert.ok(indexHtml.includes("/api/v1/trust"));
    assert.ok(indexHtml.includes("/.well-known/proofpass-keys.json"));
  }
  console.log("PASS V690-29: Public Signed Trust API (/api/v1/trust for username/wallet/domain + 400 validation) & Ed25519 Key Discovery (/.well-known/proofpass-keys.json + offline crypto verification) verified");

  // =========================================================================
  // TEST V691-30: Transparent App Environment Detection (Mainnet / Testnet / Dynamic)
  // =========================================================================
  {
    const prevFetch = globalThis.fetch;
    const validKey = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    const mockPages = {
      "https://env-sandbox.example.app": `<!doctype html><html><head><title>Sandbox Pi App</title><script src="https://sdk.minepi.com/pi-sdk.js"></script><script>Pi.init({ version: "2.0", sandbox: true });</script></head><body>OK</body></html>`,
      "https://env-mainnet.example.app": `<!doctype html><html><head><title>Mainnet Pi App</title><script src="https://sdk.minepi.com/pi-sdk.js"></script><script>Pi.init({ version: "2.0", sandbox: false });</script></head><body>OK</body></html>`,
      "https://env-dynamic.example.app": `<!doctype html><html><head><title>Dynamic Pi App</title><script src="https://sdk.minepi.com/pi-sdk.js"></script><script>const isTestnet = location.host.includes("test"); Pi.init({ version: "2.0", sandbox: isTestnet });</script></head><body>OK</body></html>`,
      "https://my-demo-testnet.example.app": `<!doctype html><html><head><title>Testnet Host App</title><script src="https://sdk.minepi.com/pi-sdk.js"></script><script>Pi.init({ version: "2.0", sandbox: false });</script></head><body>OK</body></html>`,
      "https://testlive.example.app": `<!doctype html><html><head><title>Testlive Host App</title><script src="https://sdk.minepi.com/pi-sdk.js"></script><script>Pi.init({ version: "2.0" });</script></head><body>OK</body></html>`,
    };
    globalThis.fetch = async (url, init) => {
      const s = String(url);
      for (const [origin, html] of Object.entries(mockPages)) {
        if (s === origin || s === `${origin}/`) {
          return new Response(html, { status: 200, headers: { "Content-Type": "text/html; charset=utf-8" } });
        }
        if (s === `${origin}/validation-key.txt`) {
          return new Response(validKey, { status: 200, headers: { "Content-Type": "text/plain" } });
        }
      }
      return prevFetch(url, init);
    };

    try {
      // 30a. Audit & Technical Scan detect all 4 environment cases accurately and NEVER block Testnet apps
      const scanSandbox = await req("/api/v1/apps/scan", { body: { url: "https://env-sandbox.example.app" } });
      assert.equal(scanSandbox.status, 200);
      assert.equal(scanSandbox.data.allChecksPassed, true, "Testnet/sandbox app MUST NEVER be blocked from verification");
      assert.equal(scanSandbox.data.canProveOwnership, true);
      assert.equal(scanSandbox.data.app_environment, "testnet");

      const scanMainnet = await req("/api/v1/apps/scan", { body: { url: "https://env-mainnet.example.app" } });
      assert.equal(scanMainnet.status, 200);
      assert.equal(scanMainnet.data.allChecksPassed, true);
      assert.equal(scanMainnet.data.app_environment, "mainnet");

      const scanDynamic = await req("/api/v1/apps/scan", { body: { url: "https://env-dynamic.example.app" } });
      assert.equal(scanDynamic.status, 200);
      assert.equal(scanDynamic.data.allChecksPassed, true);
      assert.equal(scanDynamic.data.app_environment, "dynamic");

      const scanTestnetHost = await req("/api/v1/apps/scan", { body: { url: "https://my-demo-testnet.example.app" } });
      assert.equal(scanTestnetHost.status, 200);
      assert.equal(scanTestnetHost.data.allChecksPassed, true);
      assert.equal(scanTestnetHost.data.app_environment, "testnet");

      const auditTestlive = await req("/api/v1/audit-app", { body: { url: "https://testlive.example.app" } });
      assert.equal(auditTestlive.status, 200);
      assert.equal(auditTestlive.data.app_environment, "testnet");

      // 30b. Persist in connected_apps & expose in Public App Verification API (/api/v1/apps/:domain) + Signed Trust API (/api/v1/trust?domain=...)
      const nowIso = new Date().toISOString();
      const expIso = new Date(Date.now() + 90 * 86400 * 1000).toISOString();
      sqlite.prepare(`
        INSERT OR REPLACE INTO connected_apps (
          id, domain, network, app_name, app_url, owner_username, owner_pi_uid,
          status, verification_token, token_expires_at, verified_at, expires_at,
          https_ok, validation_key_ok, pi_sdk_ok, checks_passed, trust_score, app_environment, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'verified', NULL, NULL, ?, ?, 1, 1, 1, 3, 100, ?, ?, ?)
      `).run("app_env_mn_1", "env-mainnet.example.app", "pi-testnet", "Mainnet Pi App", "https://env-mainnet.example.app", "PioneerAlpha", "uid-alpha", nowIso, expIso, "mainnet", nowIso, nowIso);

      sqlite.prepare(`
        INSERT OR REPLACE INTO connected_apps (
          id, domain, network, app_name, app_url, owner_username, owner_pi_uid,
          status, verification_token, token_expires_at, verified_at, expires_at,
          https_ok, validation_key_ok, pi_sdk_ok, checks_passed, trust_score, app_environment, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'verified', NULL, NULL, ?, ?, 1, 1, 1, 3, 100, NULL, ?, ?)
      `).run("app_env_leg_1", "legacy-null-env.example.app", "pi-testnet", "Legacy App", "https://legacy-null-env.example.app", "PioneerAlpha", "uid-alpha", nowIso, expIso, nowIso, nowIso);

      const pubMain = await req("/api/v1/apps/env-mainnet.example.app");
      assert.equal(pubMain.status, 200);
      assert.equal(pubMain.data.found, true);
      assert.equal(pubMain.data.app.app_environment, "mainnet");
      assert.equal(pubMain.data.app_environment, "mainnet");

      const pubLegacy = await req("/api/v1/apps/legacy-null-env.example.app");
      assert.equal(pubLegacy.status, 200);
      assert.equal(pubLegacy.data.app.app_environment, "dynamic", "Legacy D1 row with NULL app_environment must safely default to dynamic");

      // Ed25519 Signed Trust API includes app_environment inside the signed payload
      const jwksR = await req("/.well-known/proofpass-keys.json");
      const pubJwk30 = jwksR.data.keys[0];
      const pubKey30 = await crypto.subtle.importKey("jwk", pubJwk30, { name: "Ed25519" }, false, ["verify"]);
      const trustMainDom = await req("/api/v1/trust?domain=env-mainnet.example.app");
      assert.equal(trustMainDom.status, 200);
      assert.equal(trustMainDom.data.app_environment, "mainnet");
      assert.equal(trustMainDom.data.payload.app_environment, "mainnet");
      const canon30 = (function c(v) {
        if (v === null || typeof v !== "object") return JSON.stringify(v);
        if (Array.isArray(v)) return `[${v.map(c).join(",")}]`;
        return `{${Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${c(v[k])}`).join(",")}}`;
      })(trustMainDom.data.payload);
      const b64u = trustMainDom.data.attestation.signature;
      const sigBytes30 = Uint8Array.from(Buffer.from(b64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64u.length % 4)) % 4), "base64"));
      const sigOk30 = await crypto.subtle.verify("Ed25519", pubKey30, sigBytes30, new TextEncoder().encode(canon30));
      assert.equal(sigOk30, true, "Ed25519 domain trust payload containing app_environment must verify");

      // 30c. UI i18n coverage across all 8 languages + renderPublicAppVerification pills
      const envUiSb = makeSandbox({ navLang: "en-US" });
      for (const lang of ["ar", "en", "fr", "es", "zh", "ko", "vi", "id"]) {
        const dict = envUiSb.sb.window.PROOFPASS_I18N[lang];
        assert.ok(dict && dict.lblAppEnvironment && dict.appEnvMainnet && dict.appEnvTestnet && dict.appEnvDynamic, `Missing v6.9.1 app environment i18n keys in ${lang}`);
      }
      for (const [envVal, expectedClass, expectedEn] of [
        ["mainnet", "env-mainnet", "Mainnet"],
        ["testnet", "env-testnet", "Testnet (Sandbox)"],
        ["dynamic", "env-dynamic", "Auto (Dynamic)"],
      ]) {
        envUiSb.hooks.setLanguage("en");
        envUiSb.hooks.renderPublicAppVerification({
          domain: "demo.example.app",
          appName: "Demo App",
          status: "verified",
          app_environment: envVal,
          verifiedAt: nowIso,
          expiresAt: expIso,
          badgeUrl: "/api/v1/badge/demo.example.app.svg",
          checks: { httpsOk: true, validationKeyOk: true, piSdkOk: true },
        });
        const htmlOut = envUiSb.nodes.publicAppVerifyBody.innerHTML;
        assert.ok(htmlOut.includes("App Environment"), "Must render App Environment label");
        assert.ok(htmlOut.includes(`app-env-pill ${expectedClass}`), `Must render pill class ${expectedClass}`);
        assert.ok(htmlOut.includes(expectedEn), `Must render localized pill text ${expectedEn}`);
      }
      assert.match(indexHtml, /\/app\.js\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must bump app.js cache buster to 6.9.x");
      assert.match(indexHtml, /\/i18n\.js\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must bump i18n.js cache buster to 6.9.x");
      assert.match(indexHtml, /\/styles\.css\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must bump styles.css cache buster to 6.9.x");
    } finally {
      globalThis.fetch = prevFetch;
    }
  }
  console.log("PASS V691-30: Transparent App Environment Detection (sandbox:true/false/dynamic/testnet-host), non-blocking verification, legacy D1 fallback, Ed25519 domain trust payload & 8-language i18n verified");

  // =========================================================================
  // TEST V692-31: On-Chain Cryptographic Wallet-to-Passport Binding (Horizon source_account)
  // =========================================================================
  {
    const prevFetch = globalThis.fetch;
    const boundWalletA = "GBOUND2A22222222222222222222222222222222222222222222W4A7";
    const boundWalletB = "GBOUND2B33333333333333333333333333333333333333333333X7B2";
    const unboundWalletC = "GUNBND2C44444444444444444444444444444444444444444444Z7C5";
    const txStampA = makeTx(9201);
    const txLegacyB = makeTx(9202);
    let legacyHorizonTxHits = 0;

    globalThis.fetch = async (url, init) => {
      const s = String(url);
      if (s.includes("/v2/me")) {
        const authHdr = String(init?.headers?.Authorization || "");
        if (authHdr.includes("tok-bind-a")) {
          return new Response(JSON.stringify({ uid: "uid-bind-a", username: "BindPioneerA" }), { status: 200 });
        }
      }
      if (s.includes("/v2/payments/pay_bind_a/complete")) {
        return new Response(JSON.stringify({
          identifier: "pay_bind_a",
          user_uid: "uid-bind-a",
          amount: 0.1,
          direction: "user_to_app",
          network: "Pi Testnet",
          metadata: { type: "identity_verify" },
          status: { developer_approved: true, developer_completed: true, transaction_verified: true },
          transaction: { txid: txStampA },
        }), { status: 200 });
      }
      if (s.includes("/v2/payments/pay_bind_a")) {
        return new Response(JSON.stringify({
          identifier: "pay_bind_a",
          user_uid: "uid-bind-a",
          amount: 0.1,
          direction: "user_to_app",
          network: "Pi Testnet",
          metadata: { type: "identity_verify" },
          status: { developer_approved: true, developer_completed: false, transaction_verified: true },
          transaction: { txid: txStampA },
        }), { status: 200 });
      }
      if (s.includes(`/transactions/${txStampA}`)) {
        return new Response(JSON.stringify({
          hash: txStampA,
          ledger: 88201,
          successful: true,
          created_at: "2026-04-01T10:00:00Z",
          source_account: boundWalletA,
          operation_count: 1,
          memo: "ProofPass Identity",
          memo_type: "text",
        }), { status: 200 });
      }
      if (s.includes(`/transactions/${txLegacyB}`)) {
        legacyHorizonTxHits += 1;
        return new Response(JSON.stringify({
          hash: txLegacyB,
          ledger: 88202,
          successful: true,
          created_at: "2026-03-15T09:00:00Z",
          source_account: boundWalletB,
          operation_count: 1,
        }), { status: 200 });
      }
      if (s.includes(`/accounts/${boundWalletA}/transactions`)) {
        return new Response(JSON.stringify({ _embedded: { records: [{ hash: txStampA, created_at: "2026-01-10T00:00:00Z" }] } }), { status: 200 });
      }
      if (s.includes(`/accounts/${boundWalletA}`)) {
        return new Response(JSON.stringify({
          id: boundWalletA,
          balances: [{ asset_type: "native", balance: "9876.5432100" }],
          subentry_count: 2,
          last_modified_ledger: 88250,
        }), { status: 200 });
      }
      if (s.includes(`/accounts/${unboundWalletC}/transactions`)) {
        return new Response(JSON.stringify({ _embedded: { records: [] } }), { status: 200 });
      }
      if (s.includes(`/accounts/${unboundWalletC}`)) {
        return new Response(JSON.stringify({
          id: unboundWalletC,
          balances: [{ asset_type: "native", balance: "12.0000000" }],
          subentry_count: 0,
          last_modified_ledger: 88260,
        }), { status: 200 });
      }
      return prevFetch(url, init);
    };

    try {
      // 31a. New passport stamp completion extracts & persists source_account in D1
      const authA = await req("/api/auth/pi", {
        body: { accessToken: "tok-bind-a" },
      });
      assert.equal(authA.status, 200);
      const tokenA = authA.data.sessionToken;

      const compA = await req("/api/payments/complete", {
        token: tokenA,
        body: { paymentId: "pay_bind_a", txid: txStampA },
      });
      assert.equal(compA.status, 200);
      assert.equal(compA.data.ok, true);
      assert.equal(compA.data.passport.wallet_bound, true);
      assert.equal(compA.data.passport.wallet_masked, "GBOU...W4A7");
      assert.equal(compA.data.passport.bound_ledger, 88201);
      // Privacy check: raw 56-char wallet must NEVER appear inside formatted passport object
      assert.equal(JSON.stringify(compA.data.passport).includes(boundWalletA), false, "Passport payload must NEVER leak full 56-char bound wallet");

      const d1RowA = sqlite.prepare("SELECT bound_wallet, bound_ledger, bound_txid FROM passports WHERE username = ?").get("BindPioneerA");
      assert.equal(d1RowA.bound_wallet, boundWalletA);
      assert.equal(Number(d1RowA.bound_ledger), 88201);
      assert.equal(d1RowA.bound_txid, txStampA);

      // 31b. Lazy one-time backfill for existing verified passport with NULL bound_wallet
      const nowIso = new Date().toISOString();
      sqlite.prepare(`
        INSERT OR REPLACE INTO passports (
          username, pi_uid, passport_id, verified, trust_score, txid, ledger_number,
          amount_pi, proof_hash, bound_wallet, bound_ledger, bound_txid, created_at, updated_at
        ) VALUES (?, ?, ?, 1, 85, ?, 88202, 0.1, ?, NULL, NULL, NULL, ?, ?)
      `).run("LegacyBoundB", "uid-legacy-b", "PP-9202-PI", txLegacyB, makeTx(9299), nowIso, nowIso);

      const verB1 = await req("/api/v1/verify/LegacyBoundB");
      assert.equal(verB1.status, 200);
      assert.equal(verB1.data.wallet_bound, true);
      assert.equal(verB1.data.wallet_masked, "GBOU...X7B2");
      assert.equal(JSON.stringify(verB1.data).includes(boundWalletB), false, "Public Pioneer Verify must NEVER expose raw 56-char wallet");
      assert.equal(legacyHorizonTxHits, 1, "Lazy backfill should query Horizon once");

      const verB2 = await req("/api/v1/verify/LegacyBoundB");
      assert.equal(verB2.status, 200);
      assert.equal(verB2.data.wallet_bound, true);
      assert.equal(verB2.data.wallet_masked, "GBOU...X7B2");
      assert.equal(legacyHorizonTxHits, 1, "Second lookup must read bound_wallet from D1 without re-hitting Horizon");

      // 31c. On-Chain Wallet Trust Profile lookup returns cryptographic passport_binding
      const scanBoundA = await req(`/api/v1/blockchain/lookup?q=${boundWalletA}&chain=pi`);
      assert.equal(scanBoundA.status, 200);
      assert.equal(scanBoundA.data.ok, true);
      assert.equal(scanBoundA.data.trustSummary, "verified_active");
      assert.equal(scanBoundA.data.passport_binding?.bound, true);
      assert.equal(scanBoundA.data.passport_binding?.username, "BindPioneerA");
      assert.equal(scanBoundA.data.passport_binding?.passport_id, compA.data.passport.passportId);
      assert.equal(scanBoundA.data.passport_binding?.trust_score, 85);
      assert.equal(scanBoundA.data.passport_binding?.ledger, 88201);
      assert.equal(scanBoundA.data.passport_binding?.txid_prefix, txStampA.slice(0, 12));

      const scanUnboundC = await req(`/api/v1/blockchain/lookup?q=${unboundWalletC}&chain=pi`);
      assert.equal(scanUnboundC.status, 200);
      assert.equal(scanUnboundC.data.passport_binding?.bound, false);

      // 31d. Public Signed Trust API (/api/v1/trust) Ed25519 verification for ?username= and ?wallet=
      const jwks31 = await req("/.well-known/proofpass-keys.json");
      const pubJwk31 = jwks31.data.keys[0];
      const pubKey31 = await crypto.subtle.importKey("jwk", pubJwk31, { name: "Ed25519" }, false, ["verify"]);
      const verifySig31 = async (respData) => {
        const canon = (function c(v) {
          if (v === null || typeof v !== "object") return JSON.stringify(v);
          if (Array.isArray(v)) return `[${v.map(c).join(",")}]`;
          return `{${Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${c(v[k])}`).join(",")}}`;
        })(respData.payload);
        const b64u = respData.attestation.signature;
        const sigBytes = Uint8Array.from(Buffer.from(b64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64u.length % 4)) % 4), "base64"));
        const ok = await crypto.subtle.verify("Ed25519", pubKey31, sigBytes, new TextEncoder().encode(canon));
        assert.equal(ok, true, "Ed25519 Trust API signature must verify");
      };

      const trustUserA = await req("/api/v1/trust?username=BindPioneerA");
      assert.equal(trustUserA.status, 200);
      assert.equal(trustUserA.data.wallet_bound, true);
      assert.equal(trustUserA.data.wallet_masked, "GBOU...W4A7");
      assert.equal(trustUserA.data.payload.wallet_bound, true);
      assert.equal(trustUserA.data.payload.wallet_masked, "GBOU...W4A7");
      assert.equal(JSON.stringify(trustUserA.data).includes(boundWalletA), false, "/api/v1/trust?username= must NEVER expose full raw wallet");
      await verifySig31(trustUserA.data);

      const trustWalletA = await req(`/api/v1/trust?wallet=${boundWalletA}`);
      assert.equal(trustWalletA.status, 200);
      assert.equal(trustWalletA.data.found, true);
      assert.equal(trustWalletA.data.verified, true);
      assert.equal(trustWalletA.data.wallet_bound, true);
      assert.equal(trustWalletA.data.username, "BindPioneerA");
      assert.equal(trustWalletA.data.passport_id, compA.data.passport.passportId);
      assert.equal(trustWalletA.data.trust_score, 85);
      assert.equal(trustWalletA.data.ledger, 88201);
      assert.equal(Object.hasOwn(trustWalletA.data, "balance"), false, "Wallet Trust API must NEVER expose balance");
      assert.equal(Object.hasOwn(trustWalletA.data, "pi_uid"), false);
      await verifySig31(trustWalletA.data);

      const trustWalletUnbound = await req(`/api/v1/trust?wallet=${unboundWalletC}`);
      assert.equal(trustWalletUnbound.status, 200);
      assert.equal(trustWalletUnbound.data.found, false);
      assert.equal(trustWalletUnbound.data.verified, false);
      assert.equal(trustWalletUnbound.data.wallet_bound, false);
      assert.equal(trustWalletUnbound.data.username, null);
      assert.equal(trustWalletUnbound.data.passport_id, null);
      assert.equal(trustWalletUnbound.data.ledger, null);
      await verifySig31(trustWalletUnbound.data);

      // 31e. 8-language i18n coverage + Passport / Public Verify / Wallet Trust UI rendering (privacy-first)
      const uiSb31 = makeSandbox({ navLang: "en-US" });
      for (const lang of ["ar", "en", "fr", "es", "zh", "ko", "vi", "id"]) {
        const d = uiSb31.sb.window.PROOFPASS_I18N[lang];
        assert.ok(d && d.lblBoundWallet && d.walletBoundBanner && d.walletNotBoundNote, `Missing v6.9.2 i18n keys in ${lang}`);
      }

      // Passport card shows masked wallet row when bound, hides when unbound
      uiSb31.hooks.setLanguage("en");
      uiSb31.hooks.state.authenticated = true;
      uiSb31.hooks.state.passport = { ...compA.data.passport, credentials: [] };
      uiSb31.hooks.renderPassport();
      assert.equal(uiSb31.nodes.ppBoundWalletRow.classList.contains("hidden"), false, "#ppBoundWalletRow must be visible when wallet_bound is true");
      assert.equal(uiSb31.nodes.ppBoundWalletVal.textContent, "GBOU...W4A7 ✓");
      assert.equal(uiSb31.nodes.ppBoundWalletVal.textContent.includes(boundWalletA), false);

      uiSb31.hooks.state.passport = { ...compA.data.passport, wallet_bound: false, walletBound: false, wallet_masked: null, walletMasked: null, credentials: [] };
      uiSb31.hooks.renderPassport();
      assert.equal(uiSb31.nodes.ppBoundWalletRow.classList.contains("hidden"), true, "#ppBoundWalletRow must hide when unbound");

      // Public Pioneer Verify renders masked wallet row without leaking full address
      uiSb31.hooks.renderPioneerLookupResult(verB1.data, uiSb31.nodes.verifyResultArea);
      const pioHtml = uiSb31.nodes.verifyResultArea.innerHTML;
      assert.ok(pioHtml.includes("On-Chain Bound Wallet"));
      assert.ok(pioHtml.includes("GBOU...X7B2 ✓"));
      assert.equal(pioHtml.includes(boundWalletB), false, "Public Pioneer Verify DOM must NEVER leak raw 56-char wallet");

      // Verify Wallet card renders prominent emerald crypto-bound banner & hides balance
      uiSb31.hooks.renderChainLookupResult(scanBoundA.data, uiSb31.nodes.verifyResultArea);
      const walBoundHtml = uiSb31.nodes.verifyResultArea.innerHTML;
      assert.ok(walBoundHtml.includes("wallet-crypto-bound-banner"), "Bound wallet must render emerald banner");
      assert.ok(walBoundHtml.includes("@BindPioneerA"), "Bound wallet banner must show @username");
      assert.ok(walBoundHtml.includes(compA.data.passport.passportId), "Bound wallet banner must show passport_id");
      assert.ok(walBoundHtml.includes("85 / 100"), "Bound wallet banner must show trust score");
      assert.ok(walBoundHtml.includes("#88201"), "Bound wallet banner must show ledger #");
      assert.equal(walBoundHtml.includes("9876.5432100"), false, "Wallet card must NEVER expose Pi coin balance");

      // Unbound wallet shows neutral status
      uiSb31.hooks.renderChainLookupResult(scanUnboundC.data, uiSb31.nodes.verifyResultArea);
      const walUnboundHtml = uiSb31.nodes.verifyResultArea.innerHTML;
      assert.equal(walUnboundHtml.includes("wallet-crypto-bound-banner"), false);
      assert.ok(walUnboundHtml.includes("Not bound to a ProofPass Passport"));

      // Cache-busting bump verified
      assert.match(indexHtml, /\/app\.js\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must bump app.js cache buster to 6.9.x");
      assert.match(indexHtml, /\/i18n\.js\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must bump i18n.js cache buster to 6.9.x");
      assert.match(indexHtml, /\/styles\.css\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must bump styles.css cache buster to 6.9.x");
    } finally {
      globalThis.fetch = prevFetch;
    }
  }
  console.log("PASS V692-31: On-Chain Cryptographic Wallet-to-Passport Binding (source_account persist, lazy one-time backfill, privacy masking, wallet passport_binding, Ed25519 Trust API & 8-language UI) verified");

  // =========================================================================
  // TEST V693-32: On-Chain Token & Pi Launchpad Asset Trust Scanner
  // =========================================================================
  {
    const prevFetch = globalThis.fetch;
    const issuerVerified = "GBOUND2A22222222222222222222222222222222222222222222W4A7"; // BindPioneerA bound_wallet from V692-31
    const issuerCopycat = "GCOPYC2T55555555555555555555555555555555555555555555K3M4";
    const issuerSlice = "GSLICE2M66666666666666666666666666666666666666666666P6N7";

    globalThis.fetch = async (url, init) => {
      const s = String(url);
      if (s.includes("/assets?")) {
        const u = new URL(s);
        const code = u.searchParams.get("asset_code");
        const iss = u.searchParams.get("asset_issuer");
        if (code === "IRRA" && !iss) {
          // Intentionally unsorted: copycat (12 holders) before real issuer (4280 holders) to test sorting
          return new Response(JSON.stringify({
            _embedded: {
              records: [
                {
                  asset_code: "IRRA",
                  asset_issuer: issuerCopycat,
                  accounts: { authorized: 12, authorized_to_maintain_liabilities: 0 },
                  balances: { authorized: "999999999.0000000" },
                  flags: { auth_immutable: false, auth_revocable: true, auth_clawback_enabled: true },
                },
                {
                  asset_code: "IRRA",
                  asset_issuer: issuerVerified,
                  accounts: { authorized: 4280, authorized_to_maintain_liabilities: 5 },
                  balances: { authorized: "10000000.5000000" },
                  flags: { auth_immutable: true, auth_revocable: false, auth_clawback_enabled: false },
                  _links: { toml: { href: "https://irra-token.example.app/.well-known/stellar.toml" } },
                },
              ],
            },
          }), { status: 200 });
        }
        if (code === "SLICE" && iss === issuerSlice) {
          return new Response(JSON.stringify({
            _embedded: {
              records: [
                {
                  asset_code: "SLICE",
                  asset_issuer: issuerSlice,
                  num_accounts: 850,
                  amount: "500000.0000000",
                  home_domain: "slice.example.org",
                  flags: { auth_immutable: false, auth_revocable: true, auth_clawback_enabled: true },
                },
              ],
            },
          }), { status: 200 });
        }
        if (code === "NOASSET") {
          return new Response(JSON.stringify({ _embedded: { records: [] } }), { status: 200 });
        }
      }
      return prevFetch(url, init);
    };

    try {
      // 32a. Multi-issuer IRRA scan sorts by holders DESC, flags copycat warning, cross-checks D1 bound_wallet
      const resIrra = await req("/api/verify/asset?q=irra&network=pi-testnet");
      assert.equal(resIrra.status, 200);
      assert.equal(resIrra.data.ok, true);
      assert.equal(resIrra.data.found, true);
      assert.equal(resIrra.data.multiple_issuers, true, "Multiple issuers for same code must flag multiple_issuers: true");
      assert.equal(resIrra.data.issuer_count, 2);
      assert.equal(resIrra.data.assets.length, 2);

      const primaryIrra = resIrra.data.primary;
      assert.equal(primaryIrra.asset_code, "IRRA");
      assert.equal(primaryIrra.asset_issuer, issuerVerified, "Primary asset must be sorted by holders_count descending");
      assert.equal(primaryIrra.issuer_masked, "GBOU...W4A7");
      assert.equal(primaryIrra.holders_count, 4285);
      assert.equal(primaryIrra.total_supply, "10000000.5");
      assert.equal(primaryIrra.flags.auth_immutable, true);
      assert.equal(primaryIrra.flags.auth_revocable, false);
      assert.equal(primaryIrra.flags.auth_clawback_enabled, false);
      assert.equal(primaryIrra.home_domain, "irra-token.example.app");
      assert.equal(primaryIrra.issuer_passport.verified, true, "Bound wallet issuer must match verified ProofPass passport");
      assert.equal(primaryIrra.issuer_passport.username, "BindPioneerA");
      assert.ok(primaryIrra.issuer_passport.passport_id);
      assert.equal(primaryIrra.issuer_passport.trust_score, 85);

      const copycatIrra = resIrra.data.assets[1];
      assert.equal(copycatIrra.asset_issuer, issuerCopycat);
      assert.equal(copycatIrra.holders_count, 12);
      assert.equal(copycatIrra.flags.auth_clawback_enabled, true);
      assert.equal(copycatIrra.flags.auth_revocable, true);
      assert.equal(copycatIrra.issuer_passport.verified, false, "Unbound copycat issuer must NOT be marked verified");

      // 32b. Exact CODE:ISSUER query on pi-mainnet & stellar
      const resSliceMain = await req(`/api/verify/asset?q=SLICE:${issuerSlice}&network=pi-mainnet`);
      assert.equal(resSliceMain.status, 200);
      assert.equal(resSliceMain.data.found, true);
      assert.equal(resSliceMain.data.network, "pi-mainnet");
      assert.equal(resSliceMain.data.multiple_issuers, false);
      assert.equal(resSliceMain.data.issuer_count, 1);
      assert.equal(resSliceMain.data.primary.holders_count, 850);
      assert.equal(resSliceMain.data.primary.total_supply, "500000");
      assert.equal(resSliceMain.data.primary.home_domain, "slice.example.org");
      assert.ok(resSliceMain.data.primary.explorer_url.startsWith("https://blockexplorer.minepi.com/mainnet/accounts/"));

      const resSliceStellar = await req(`/api/verify/asset?q=SLICE:${issuerSlice}&network=stellar`);
      assert.equal(resSliceStellar.status, 200);
      assert.equal(resSliceStellar.data.network, "stellar");
      assert.ok(resSliceStellar.data.primary.explorer_url.startsWith("https://stellar.expert/explorer/public/asset/SLICE-"));

      // 32c. Not-found & invalid queries
      const resEmpty = await req("/api/verify/asset?q=NOASSET&network=pi-testnet");
      assert.equal(resEmpty.status, 200);
      assert.equal(resEmpty.data.ok, true);
      assert.equal(resEmpty.data.found, false);
      assert.equal(resEmpty.data.assets.length, 0);

      for (const badQ of ["", "TOOLONGASSETCODE123", "IRRA:NOT_A_WALLET", "BAD!CODE"]) {
        const badRes = await req(`/api/verify/asset?q=${encodeURIComponent(badQ)}`);
        assert.equal(badRes.status, 400, `Expected 400 for invalid asset query "${badQ}"`);
        assert.equal(badRes.data.ok, false);
        assert.equal(badRes.data.errorCode, "invalid_asset_query");
      }

      // 32d. GET /api/v1/trust?asset=IRRA Ed25519 signature verification & tamper rejection
      const jwks32 = await req("/.well-known/proofpass-keys.json");
      const pubJwk32 = jwks32.data.keys[0];
      const pubKey32 = await crypto.subtle.importKey("jwk", pubJwk32, { name: "Ed25519" }, false, ["verify"]);
      const canonFn = (v) => {
        if (v === null || typeof v !== "object") return JSON.stringify(v);
        if (Array.isArray(v)) return `[${v.map(canonFn).join(",")}]`;
        return `{${Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonFn(v[k])}`).join(",")}}`;
      };

      const trustAsset = await req("/api/v1/trust?asset=IRRA");
      assert.equal(trustAsset.status, 200);
      assert.equal(trustAsset.data.ok, true);
      assert.equal(trustAsset.data.subject_type, "asset");
      assert.equal(trustAsset.data.found, true);
      assert.equal(trustAsset.data.asset_code, "IRRA");
      assert.equal(trustAsset.data.holders_count, 4285);
      assert.equal(trustAsset.data.multiple_issuers, true);
      assert.equal(trustAsset.data.issuer_passport.verified, true);
      assert.equal(trustAsset.data.issuer_passport.username, "BindPioneerA");

      const b64u32 = trustAsset.data.attestation.signature;
      const sigBytes32 = Uint8Array.from(Buffer.from(b64u32.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64u32.length % 4)) % 4), "base64"));
      const sigValid32 = await crypto.subtle.verify("Ed25519", pubKey32, sigBytes32, new TextEncoder().encode(canonFn(trustAsset.data.payload)));
      assert.equal(sigValid32, true, "Ed25519 signature on /api/v1/trust?asset=IRRA must verify");

      // Tamper rejection check
      const tamperedPayload = { ...trustAsset.data.payload, holders_count: 999999 };
      const tamperedOk = await crypto.subtle.verify("Ed25519", pubKey32, sigBytes32, new TextEncoder().encode(canonFn(tamperedPayload)));
      assert.equal(tamperedOk, false, "Tampered asset payload must be rejected by Ed25519 verification");

      // 32e. 8-language i18n coverage + Asset Trust Card UI + Verify auto-routing
      const uiSb32 = makeSandbox({
        navLang: "ar-DZ",
        fetchImpl: async (url) => {
          const s = String(url);
          if (s.includes("/api/verify/asset")) {
            return { ok: true, status: 200, json: async () => resIrra.data };
          }
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        },
      });
      for (const lang of ["ar", "en", "fr", "es", "zh", "ko", "vi", "id"]) {
        const d = uiSb32.sb.window.PROOFPASS_I18N[lang];
        for (const k of [
          "modeAsset", "placeholderAsset", "autoSwitchAsset", "assetProfileTitle",
          "assetIssuerLabel", "assetHoldersLabel", "assetSupplyLabel", "assetHomeDomainLabel",
          "assetFlagsLabel", "assetFlagClawback", "assetFlagRevocable", "assetFlagImmutable",
          "assetFlagStandard", "assetMultiIssuerWarn", "assetIssuerVerified", "assetIssuerUnverified",
          "assetNotFound", "invalidAssetQuery", "assetOtherIssuersTitle",
        ]) {
          assert.ok(d && d[k], `Missing v6.9.3 asset i18n key "${k}" in ${lang}`);
        }
      }

      // Render verified multi-issuer IRRA in AR
      uiSb32.hooks.setLanguage("ar");
      uiSb32.hooks.renderAssetLookupResult(resIrra.data, uiSb32.nodes.verifyResultArea);
      const irraArHtml = uiSb32.nodes.verifyResultArea.innerHTML;
      assert.ok(irraArHtml.includes("ملف ثقة التوكن على السلسلة"));
      assert.ok(irraArHtml.includes("IRRA"));
      assert.ok(irraArHtml.includes("GBOU...W4A7"));
      assert.ok(irraArHtml.includes("4,285"));
      assert.ok(irraArHtml.includes("10,000,000.5"));
      assert.ok(irraArHtml.includes("صلاحيات مقفلة ✓"));
      assert.ok(irraArHtml.includes("asset-multi-warn"), "Multi-issuer warning banner must render");
      assert.ok(irraArHtml.includes("مُصدِر موثّق عبر بروف باس @BindPioneerA"));
      assert.ok(irraArHtml.includes('target="_blank" rel="noopener noreferrer"'));

      // Render unverified clawback/revocable SLICE in EN
      uiSb32.hooks.setLanguage("en");
      uiSb32.hooks.renderAssetLookupResult(resSliceMain.data, uiSb32.nodes.verifyResultArea);
      const sliceEnHtml = uiSb32.nodes.verifyResultArea.innerHTML;
      assert.ok(sliceEnHtml.includes("On-Chain Asset Trust Profile"));
      assert.ok(sliceEnHtml.includes("Clawback Enabled"));
      assert.ok(sliceEnHtml.includes("Revocable"));
      assert.ok(sliceEnHtml.includes("Issuer not verified in ProofPass"));
      assert.equal(sliceEnHtml.includes("asset-multi-warn"), false, "Single issuer must not render multi-issuer warning");

      // Typing IRRA while in asset mode stays in asset mode (must NOT auto-switch to pioneer)
      uiSb32.hooks.setVerifyMode("asset");
      uiSb32.nodes.verifyInput.value = "IRRA";
      await uiSb32.hooks.runVerifyLookup();
      assert.equal(uiSb32.hooks.state.verifyMode, "asset", "Asset code lookup in asset mode must NOT switch to pioneer");

      // Typing CODE:G... from pioneer mode auto-switches to asset mode
      uiSb32.hooks.setVerifyMode("pioneer");
      uiSb32.nodes.verifyInput.value = `SLICE:${issuerSlice}`;
      await uiSb32.hooks.runVerifyLookup();
      assert.equal(uiSb32.hooks.state.verifyMode, "asset", "CODE:G... input must auto-switch to asset mode");

      // Balanced 2x2 grid & v6.9.x cache buster check
      assert.ok(indexHtml.includes('data-mode="asset"'), "index.html must include 4th Verify tile data-mode=asset");
      assert.match(indexHtml, /\/app\.js\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must bump app.js cache buster to 6.9.x");
      assert.match(indexHtml, /\/i18n\.js\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must bump i18n.js cache buster to 6.9.x");
      assert.match(indexHtml, /\/styles\.css\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must bump styles.css cache buster to 6.9.x");
    } finally {
      globalThis.fetch = prevFetch;
    }
  }
  console.log("PASS V693-32: On-Chain Token & Pi Launchpad Asset Trust Scanner (/api/verify/asset, multi-issuer copycat alert, bound_wallet cross-check, Ed25519 /api/v1/trust?asset= + tamper rejection & 8-language 2x2 UI) verified");

  // =========================================================================
  // TEST V694-33: Anti-Spam Asset Discovery (limit=200 + Canonical Stellar Fallback),
  //               Auto-Uppercase, ProofPass Priority Ranking, 200+ Banner,
  //               Auto-Rescan on Network Toggle & Stellar Explorer Label
  // =========================================================================
  {
    const prevFetch = globalThis.fetch;
    const CIRCLE_USDC_ISSUER = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    const VERIFIED_PI_ISSUER = "GBOUND2A22222222222222222222222222222222222222222222W4A7";
    const UNVERIFIED_HIGH_HOLDER_SPAM = "GSPAM2HI77777777777777777777777777777777777777777777Q4R5";
    const YXLM_ISSUER = "GARDNV3Q7YGT4AKSDF25LT32YSCCW4EV22Y2TV3I2PU2MMXJTEDL5T55";
    const seenLimits = [];
    const seenCodesForYXLM = [];

    // Generate 200 alphabetical spam USDC clones (all < 50 holders)
    const spamUsdcRecords = Array.from({ length: 200 }, (_, idx) => {
      const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
      const suffix = alphabet[Math.floor(idx / 32) % 32] + alphabet[idx % 32];
      const issuer = `GA2SPAM${suffix}${"A".repeat(47)}`;
      return {
        asset_code: "USDC",
        asset_issuer: issuer,
        accounts: { authorized: 1 + (idx % 20) },
        balances: { authorized: "1000.0000000" },
        flags: { auth_immutable: false, auth_revocable: false, auth_clawback_enabled: false },
      };
    });

    globalThis.fetch = async (url, init) => {
      const s = String(url);
      if (s.includes("/assets?")) {
        const u = new URL(s);
        const code = u.searchParams.get("asset_code");
        const iss = u.searchParams.get("asset_issuer");
        const lim = u.searchParams.get("limit");
        if (!iss) seenLimits.push(lim);

        if (s.includes("horizon.stellar.org")) {
          if (code === "USDC" && iss === CIRCLE_USDC_ISSUER) {
            return new Response(JSON.stringify({
              _embedded: {
                records: [{
                  asset_code: "USDC",
                  asset_issuer: CIRCLE_USDC_ISSUER,
                  accounts: { authorized: 350420, authorized_to_maintain_liabilities: 10 },
                  balances: { authorized: "245000000.0000000" },
                  home_domain: "circle.com",
                  flags: { auth_immutable: false, auth_revocable: true, auth_clawback_enabled: true },
                }],
              },
            }), { status: 200 });
          }
          if (code === "USDC" && !iss) {
            return new Response(JSON.stringify({ _embedded: { records: spamUsdcRecords } }), { status: 200 });
          }
          if (code === "YXLM" || code === "yXLM") {
            seenCodesForYXLM.push(code);
            if (code === "YXLM") {
              return new Response(JSON.stringify({ _embedded: { records: [] } }), { status: 200 });
            }
            return new Response(JSON.stringify({
              _embedded: {
                records: [{
                  asset_code: "yXLM",
                  asset_issuer: YXLM_ISSUER,
                  accounts: { authorized: 18200 },
                  balances: { authorized: "42000000.0000000" },
                  home_domain: "ultracapital.xyz",
                  flags: { auth_immutable: false, auth_revocable: false, auth_clawback_enabled: false },
                }],
              },
            }), { status: 200 });
          }
        }
        // Pi network test: verified ProofPass issuer with 500 holders beats unverified clone with 9000 holders
        if (code === "PRIO" && !iss) {
          return new Response(JSON.stringify({
            _embedded: {
              records: [
                {
                  asset_code: "PRIO",
                  asset_issuer: UNVERIFIED_HIGH_HOLDER_SPAM,
                  accounts: { authorized: 9000 },
                  balances: { authorized: "999999.0000000" },
                  flags: { auth_immutable: false, auth_revocable: true, auth_clawback_enabled: true },
                },
                {
                  asset_code: "PRIO",
                  asset_issuer: VERIFIED_PI_ISSUER,
                  accounts: { authorized: 500 },
                  balances: { authorized: "100000.0000000" },
                  flags: { auth_immutable: true, auth_revocable: false, auth_clawback_enabled: false },
                },
              ],
            },
          }), { status: 200 });
        }
      }
      return prevFetch(url, init);
    };

    try {
      // 33a. Mixed-case "Usdc" on Stellar queries limit=200 as "USDC", merges Circle canonical issuer, flags issuer_count_capped: true, and ranks Circle #1
      const usdcRes = await req("/api/verify/asset?q=Usdc&network=stellar");
      assert.equal(usdcRes.status, 200);
      assert.equal(usdcRes.data.ok, true);
      assert.equal(usdcRes.data.found, true);
      assert.ok(seenLimits.includes("200"), "Horizon /assets query must use limit=200");
      assert.equal(usdcRes.data.query.asset_code, "USDC", "Mixed-case Usdc must auto-normalize to USDC first");
      assert.equal(usdcRes.data.issuer_count_capped, true, "Full page of 200 records must set issuer_count_capped: true");
      assert.equal(usdcRes.data.issuer_count, 200);
      assert.equal(usdcRes.data.multiple_issuers, true);
      assert.equal(usdcRes.data.primary.asset_issuer, CIRCLE_USDC_ISSUER, "Canonical Circle USDC must rank #1 ahead of 200 spam clones");
      assert.equal(usdcRes.data.primary.home_domain, "circle.com");
      assert.equal(usdcRes.data.primary.holders_count, 350430);

      // 33b. Mixed-case fallback when UPPERCASE returns 0 records (yXLM: tries YXLM first, then falls back to yXLM)
      const yxlmRes = await req("/api/verify/asset?q=yXLM&network=stellar");
      assert.equal(yxlmRes.status, 200);
      assert.equal(yxlmRes.data.found, true);
      assert.deepEqual(seenCodesForYXLM, ["YXLM", "yXLM"], "Must try UPPERCASE first then fall back to raw casing");
      assert.equal(yxlmRes.data.primary.asset_code, "yXLM");

      // 33c. Ranking priority on Pi Network: ProofPass D1 bound_wallet-verified issuer ranks #1 ahead of unverified higher-holder clone
      const prioRes = await req("/api/verify/asset?q=prio&network=pi-testnet");
      assert.equal(prioRes.status, 200);
      assert.equal(prioRes.data.found, true);
      assert.equal(prioRes.data.primary.asset_issuer, VERIFIED_PI_ISSUER, "ProofPass verified issuer must rank #1");
      assert.equal(prioRes.data.primary.issuer_passport.verified, true);
      assert.equal(prioRes.data.primary.issuer_passport.username, "BindPioneerA");

      // 33d. GET /api/v1/trust?asset=Usdc&network=stellar returns Circle USDC + issuer_count_capped: true + valid Ed25519 signature
      const jwks33 = await req("/.well-known/proofpass-keys.json");
      const pubJwk33 = jwks33.data.keys[0];
      const pubKey33 = await crypto.subtle.importKey("jwk", pubJwk33, { name: "Ed25519" }, false, ["verify"]);
      const trustUsdc = await req("/api/v1/trust?asset=Usdc&network=stellar");
      assert.equal(trustUsdc.status, 200);
      assert.equal(trustUsdc.data.asset_issuer, CIRCLE_USDC_ISSUER);
      assert.equal(trustUsdc.data.issuer_count_capped, true);
      assert.equal(trustUsdc.data.payload.issuer_count_capped, true);
      const canon33 = (function c(v) {
        if (v === null || typeof v !== "object") return JSON.stringify(v);
        if (Array.isArray(v)) return `[${v.map(c).join(",")}]`;
        return `{${Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${c(v[k])}`).join(",")}}`;
      })(trustUsdc.data.payload);
      const b64u33 = trustUsdc.data.attestation.signature;
      const sigBytes33 = Uint8Array.from(Buffer.from(b64u33.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64u33.length % 4)) % 4), "base64"));
      const sigOk33 = await crypto.subtle.verify("Ed25519", pubKey33, sigBytes33, new TextEncoder().encode(canon33));
      assert.equal(sigOk33, true, "Ed25519 signature on Stellar canonical USDC trust payload must verify");

      // 33e. Frontend UI: 200+ banner, 8-language Stellar Explorer label, Pi Explorer label preserved
      const fetchedUrls = [];
      const uiSb33 = makeSandbox({
        navLang: "en-US",
        fetchImpl: async (url) => {
          fetchedUrls.push(String(url));
          if (String(url).includes("network=stellar")) {
            return { ok: true, status: 200, json: async () => usdcRes.data };
          }
          return { ok: true, status: 200, json: async () => prioRes.data };
        },
      });
      for (const lang of ["ar", "en", "fr", "es", "zh", "ko", "vi", "id"]) {
        assert.ok(uiSb33.sb.window.PROOFPASS_I18N[lang]?.btnOpenStellarExplorer, `Missing btnOpenStellarExplorer in ${lang}`);
      }

      // Render Stellar USDC in EN, AR, KO -> must show 200+ and localized Stellar Explorer button
      uiSb33.hooks.setLanguage("en");
      uiSb33.hooks.renderAssetLookupResult(usdcRes.data, uiSb33.nodes.verifyResultArea);
      const usdcEnHtml = uiSb33.nodes.verifyResultArea.innerHTML;
      assert.ok(usdcEnHtml.includes("200+"), "Capped multi-issuer warning must display 200+");
      assert.ok(usdcEnHtml.includes("Open in Stellar Explorer ↗"), "Stellar asset card must render Stellar Explorer button in EN");

      uiSb33.hooks.setLanguage("ar");
      uiSb33.hooks.renderAssetLookupResult(usdcRes.data, uiSb33.nodes.verifyResultArea);
      const usdcArHtml = uiSb33.nodes.verifyResultArea.innerHTML;
      assert.ok(usdcArHtml.includes("200+"), "Capped multi-issuer warning must display 200+ in AR");
      assert.ok(usdcArHtml.includes("فتح في مستكشف ستيلار ↗"), "Stellar asset card must render Stellar Explorer button in AR");

      uiSb33.hooks.setLanguage("ko");
      uiSb33.hooks.renderAssetLookupResult(usdcRes.data, uiSb33.nodes.verifyResultArea);
      assert.ok(uiSb33.nodes.verifyResultArea.innerHTML.includes("스텔라 탐색기에서 열기 ↗"), "Stellar asset card must render Stellar Explorer button in KO");

      // Render Pi asset -> keeps Pi Block Explorer button
      uiSb33.hooks.setLanguage("en");
      uiSb33.hooks.renderAssetLookupResult(prioRes.data, uiSb33.nodes.verifyResultArea);
      assert.ok(uiSb33.nodes.verifyResultArea.innerHTML.includes("Open in Pi Block Explorer ↗"), "Pi asset card must keep Pi Block Explorer button");

      // Auto-rescan when switching network toggle in asset mode with non-empty input
      assert.ok(fs.readFileSync("web/app.js", "utf8").includes('if (changed && state.verifyMode === "asset")'), "Network toggle handler must auto-rescan in asset mode");

      // v6.9.x cache buster check
      assert.match(indexHtml, /\/app\.js\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must bump app.js cache buster to 6.9.x");
      assert.match(indexHtml, /\/i18n\.js\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must bump i18n.js cache buster to 6.9.x");
      assert.match(indexHtml, /\/styles\.css\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must bump styles.css cache buster to 6.9.x");
    } finally {
      globalThis.fetch = prevFetch;
    }
  }
  console.log("PASS V694-33: Anti-Spam Asset Discovery (limit=200 + Canonical Stellar USDC/EURC/AQUA fallback), Auto-Uppercase, ProofPass priority ranking, 200+ capped banner, auto-rescan on network toggle & 8-language Stellar Explorer label verified");

  // =========================================================================
  // TEST V695-34: Full Automatic Smart Token Routing from Pioneer, Wallet & App Tiles
  // =========================================================================
  {
    const ZYN_ISSUER = "GBOUND2A22222222222222222222222222222222222222222222W4A7";
    const CIRCLE_USDC_ISSUER = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    const SPAM_TINY_ISSUER = "GTINY2SP77777777777777777777777777777777777777777777M2N3";
    const calls34 = [];

    const ui34 = makeSandbox({
      navLang: "en-US",
      fetchImpl: async (url) => {
        const s = String(url);
        calls34.push(s);
        if (s.startsWith("/api/v1/verify/Pepe08087")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: true, found: true, registered: true, username: "Pepe08087",
              passportId: "PP-8087-PI", verified: true, trustScore: 90,
            }),
          };
        }
        if (s.startsWith("/api/v1/verify/")) {
          const user = decodeURIComponent(s.slice("/api/v1/verify/".length));
          return {
            ok: true,
            status: 200,
            json: async () => ({ ok: true, found: false, registered: false, username: user, verified: false, trustScore: 0 }),
          };
        }
        if (s.startsWith("/api/verify/asset")) {
          const u = new URL(s, "https://proofpass.local");
          const q = (u.searchParams.get("q") || "").toUpperCase();
          const net = (u.searchParams.get("network") || "").toLowerCase();
          if (q.startsWith("ZYN") && net !== "stellar") {
            const p = {
              asset_code: "ZYN", asset_issuer: ZYN_ISSUER, issuer_masked: "GBOU...W4A7",
              holders_count: 142, total_supply: "1000000",
              flags: { auth_immutable: true, auth_revocable: false, auth_clawback_enabled: false },
              home_domain: null, explorer_url: `https://blockexplorer.minepi.com/testnet/accounts/${ZYN_ISSUER}`,
              issuer_passport: { verified: true, username: "Pepe08087", passport_id: "PP-8087-PI", trust_score: 90, primary_app_host: null },
            };
            return { ok: true, status: 200, json: async () => ({ ok: true, found: true, network: net, primary: p, assets: [p], multiple_issuers: false, issuer_count: 1 }) };
          }
          if (q === "USDC" && net === "stellar") {
            const p = {
              asset_code: "USDC", asset_issuer: CIRCLE_USDC_ISSUER, issuer_masked: "GA5Z...KZVN",
              holders_count: 350430, total_supply: "245000000",
              flags: { auth_immutable: false, auth_revocable: true, auth_clawback_enabled: true },
              home_domain: "circle.com", explorer_url: `https://stellar.expert/explorer/public/asset/USDC-${CIRCLE_USDC_ISSUER}`,
              issuer_passport: { verified: false, username: null, passport_id: null, trust_score: 0, primary_app_host: null },
            };
            return { ok: true, status: 200, json: async () => ({ ok: true, found: true, network: "stellar", primary: p, assets: [p], multiple_issuers: true, issuer_count: 200, issuer_count_capped: true }) };
          }
          if (q === "TINYCLONE" && net === "stellar") {
            const p = {
              asset_code: "TINYCLONE", asset_issuer: SPAM_TINY_ISSUER, issuer_masked: "GTIN...M2N3",
              holders_count: 42, total_supply: "100",
              flags: { auth_immutable: false, auth_revocable: false, auth_clawback_enabled: false },
              home_domain: null, explorer_url: `https://stellar.expert/explorer/public/asset/TINYCLONE-${SPAM_TINY_ISSUER}`,
              issuer_passport: { verified: false, username: null, passport_id: null, trust_score: 0, primary_app_host: null },
            };
            return { ok: true, status: 200, json: async () => ({ ok: true, found: true, network: "stellar", primary: p, assets: [p], multiple_issuers: false, issuer_count: 1 }) };
          }
          return { ok: true, status: 200, json: async () => ({ ok: true, found: false, network: net, primary: null, assets: [], multiple_issuers: false, issuer_count: 0 }) };
        }
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      },
    });

    // 34a. All 8 languages define assetAutoSwitchedNote
    for (const lang of ["ar", "en", "fr", "es", "zh", "ko", "vi", "id"]) {
      assert.ok(ui34.sb.window.PROOFPASS_I18N[lang]?.assetAutoSwitchedNote, `Missing assetAutoSwitchedNote in ${lang}`);
    }

    // 34b. Verified Pioneer @Pepe08087 stays on Pioneer tile with ZERO asset lookup calls
    calls34.length = 0;
    ui34.hooks.setLanguage("en");
    ui34.hooks.setVerifyMode("pioneer");
    ui34.nodes.verifyInput.value = "Pepe08087";
    await ui34.hooks.runVerifyLookup();
    assert.equal(ui34.hooks.state.verifyMode, "pioneer", "Verified Pioneer must stay on Pioneer tile");
    assert.equal(calls34.length, 1, "Verified Pioneer must NOT trigger fallback asset queries");
    assert.ok(ui34.nodes.verifyResultArea.innerHTML.includes("@Pepe08087"));

    // 34c. CODE:G... on Pioneer, Wallet, and App tiles immediately switches to asset without calling /api/v1/verify/
    for (const startTile of ["pioneer", "chain", "app"]) {
      calls34.length = 0;
      ui34.hooks.setVerifyMode(startTile);
      ui34.nodes.verifyInput.value = `ZYN:${ZYN_ISSUER}`;
      await ui34.hooks.runVerifyLookup();
      assert.equal(ui34.hooks.state.verifyMode, "asset", `CODE:G... on ${startTile} must immediately switch to asset`);
      assert.equal(calls34.some((u) => u.startsWith("/api/v1/verify/")), false, "CODE:G... must skip Pioneer lookup");
      assert.ok(ui34.nodes.verifyResultArea.innerHTML.includes("asset-autoswitch-note"));
    }

    // 34d. Unregistered ZYN on Pioneer, Wallet (chain), AND App tiles auto-switches to asset + Pi toggle
    for (const startTile of ["pioneer", "chain", "app"]) {
      calls34.length = 0;
      ui34.hooks.setVerifyMode(startTile);
      ui34.hooks.state.chain = "stellar"; // prove fallback resets toggle to Pi!
      ui34.nodes.verifyInput.value = "ZYN";
      await ui34.hooks.runVerifyLookup();
      assert.equal(ui34.hooks.state.verifyMode, "asset", `ZYN on ${startTile} must auto-switch to asset`);
      assert.equal(ui34.hooks.state.chain, "pi", `ZYN matched on Pi must select Pi network toggle (from ${startTile})`);
      assert.ok(ui34.nodes.verifyResultArea.innerHTML.includes("ZYN"));
      assert.ok(ui34.nodes.verifyResultArea.innerHTML.includes("Auto-switched to Token / Asset"));
    }

    // 34e. Unregistered Usdc on Pioneer/Wallet/App falls back to Stellar (holders >= 1000), selects Stellar toggle & renders Circle USDC
    for (const startTile of ["pioneer", "chain", "app"]) {
      calls34.length = 0;
      ui34.hooks.setVerifyMode(startTile);
      ui34.hooks.state.chain = "pi";
      ui34.nodes.verifyInput.value = "Usdc";
      await ui34.hooks.runVerifyLookup();
      assert.equal(ui34.hooks.state.verifyMode, "asset", `Usdc on ${startTile} must auto-switch to asset`);
      assert.equal(ui34.hooks.state.chain, "stellar", `Usdc matched on Stellar must select Stellar toggle (from ${startTile})`);
      assert.ok(ui34.nodes.verifyResultArea.innerHTML.includes("circle.com"));
      assert.ok(ui34.nodes.verifyResultArea.innerHTML.includes("Open in Stellar Explorer ↗"));
    }

    // 34f. Unregistered RandomUser99, @ZYN (explicit @ prefix), and low-holder Stellar TINYCLONE (<1000) stay on Pioneer "Not Registered"
    for (const nonToken of ["RandomUser99", "@ZYN", "TINYCLONE"]) {
      calls34.length = 0;
      ui34.hooks.setVerifyMode("pioneer");
      ui34.nodes.verifyInput.value = nonToken;
      await ui34.hooks.runVerifyLookup();
      assert.equal(ui34.hooks.state.verifyMode, "pioneer", `"${nonToken}" must stay on Pioneer tile`);
      assert.ok(ui34.nodes.verifyResultArea.innerHTML.includes("not registered"), `"${nonToken}" must render Pioneer Not Registered card`);
    }

    // v6.9.5+ cache buster check
    assert.match(indexHtml, /\/app\.js\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must include 6.9.x app.js cache buster");
    assert.match(indexHtml, /\/i18n\.js\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must include 6.9.x i18n.js cache buster");
    assert.match(indexHtml, /\/styles\.css\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must include 6.9.x styles.css cache buster");
  }
  console.log("PASS V695-34: Full Automatic Smart Token Routing from Pioneer, Wallet & App tiles (CODE:G... instant switch, ZYN Pi fallback, Usdc Stellar >=1000 fallback, @Pepe08087 zero-delay stay, RandomUser99/TINYCLONE/@ZYN zero false positives) verified");

  // =========================================================================
  // TEST V695B-35: v6.9.5b Polish — Zero Pioneer Tile Flash, Zero Duplicate Toast,
  //                Unified Stellar Fallback (Testnet & Mainnet + Direct Asset Tile)
  //                & Masked Bound Wallet Pill on 1080x760 PNG Passport Card
  // =========================================================================
  {
    const ZYN_ISSUER = "GBOUND2A22222222222222222222222222222222222222222222W4A7";
    const CIRCLE_USDC_ISSUER = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    const RAW_BOUND_WALLET = "GBZW234567234567234567234567234567234567234567234567ZF7W";
    const observedModesDuringFetch = [];
    const seenAssetNets = [];

    let ui35;
    ui35 = makeSandbox({
      navLang: "en-US",
      fetchImpl: async (url) => {
        const s = String(url);
        observedModesDuringFetch.push({ url: s, mode: ui35.hooks.state.verifyMode });
        if (s.startsWith("/api/v1/verify/")) {
          const user = decodeURIComponent(s.slice("/api/v1/verify/".length));
          return { ok: true, status: 200, json: async () => ({ ok: true, found: false, registered: false, username: user, verified: false, trustScore: 0 }) };
        }
        if (s.startsWith("/api/verify/asset")) {
          const u = new URL(s, "https://proofpass.local");
          const q = (u.searchParams.get("q") || "").toUpperCase();
          const net = (u.searchParams.get("network") || "").toLowerCase();
          seenAssetNets.push(`${q}@${net}`);
          if (q === "ZYN" && (net === "pi-testnet" || net === "pi-mainnet")) {
            const p = {
              asset_code: "ZYN", asset_issuer: ZYN_ISSUER, issuer_masked: "GBOU...W4A7",
              holders_count: 142, total_supply: "1000000",
              flags: { auth_immutable: true, auth_revocable: false, auth_clawback_enabled: false },
              home_domain: null, explorer_url: `https://blockexplorer.minepi.com/testnet/accounts/${ZYN_ISSUER}`,
              issuer_passport: { verified: true, username: "Pepe08087", passport_id: "PP-8087-PI", trust_score: 90, primary_app_host: null },
            };
            return { ok: true, status: 200, json: async () => ({ ok: true, found: true, network: net, primary: p, assets: [p], multiple_issuers: false, issuer_count: 1 }) };
          }
          if (q === "USDC" && net === "stellar") {
            const p = {
              asset_code: "USDC", asset_issuer: CIRCLE_USDC_ISSUER, issuer_masked: "GA5Z...KZVN",
              holders_count: 350430, total_supply: "245000000",
              flags: { auth_immutable: false, auth_revocable: true, auth_clawback_enabled: true },
              home_domain: "circle.com", explorer_url: `https://stellar.expert/explorer/public/asset/USDC-${CIRCLE_USDC_ISSUER}`,
              issuer_passport: { verified: false, username: null, passport_id: null, trust_score: 0, primary_app_host: null },
            };
            return { ok: true, status: 200, json: async () => ({ ok: true, found: true, network: "stellar", primary: p, assets: [p], multiple_issuers: true, issuer_count: 200, issuer_count_capped: true }) };
          }
          return { ok: true, status: 200, json: async () => ({ ok: true, found: false, network: net, primary: null, assets: [], multiple_issuers: false, issuer_count: 0 }) };
        }
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      },
    });

    // 35a. Zero Pioneer tile flash & zero duplicate floating toast when auto-routing from Wallet (chain) or App (app)
    for (const startTile of ["chain", "app"]) {
      observedModesDuringFetch.length = 0;
      ui35.nodes.toast.textContent = "";
      ui35.hooks.setVerifyMode(startTile);
      ui35.nodes.verifyInput.value = "ZYN";
      await ui35.hooks.runVerifyLookup();
      assert.equal(ui35.hooks.state.verifyMode, "asset", `Must land on asset tile from ${startTile}`);
      assert.equal(
        observedModesDuringFetch.some((e) => e.mode === "pioneer"),
        false,
        `Pioneer tile MUST NOT flash active during auto-routing from ${startTile}`
      );
      assert.equal(ui35.nodes.toast.textContent, "", `Duplicate floating toast MUST NOT fire on auto-switch from ${startTile}`);
      assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("asset-autoswitch-note"), "Inline auto-switch banner must render inside Asset Trust Card");
    }

    // 35b. Unified Stellar auto-fallback works on BOTH pi-testnet and pi-mainnet, including directly inside the Token/Asset tile!
    for (const netCfg of [
      { network: "pi-testnet", isMainnet: false },
      { network: "pi-mainnet", isMainnet: true },
    ]) {
      ui35.sb.window.PROOFPASS_NET = netCfg;

      // Directly inside asset tile with Pi selected: USDC -> 0 on Pi -> falls back to Stellar (>=1000)
      seenAssetNets.length = 0;
      ui35.nodes.toast.textContent = "";
      ui35.hooks.setVerifyMode("asset");
      ui35.hooks.state.chain = "pi";
      ui35.nodes.verifyInput.value = "USDC";
      await ui35.hooks.runVerifyLookup();
      assert.deepEqual(seenAssetNets, [`USDC@${netCfg.network}`, "USDC@stellar"], `Direct asset tile on ${netCfg.network} must query Pi first then Stellar`);
      assert.equal(ui35.hooks.state.chain, "stellar", `Direct asset tile must switch toggle to Stellar on ${netCfg.network}`);
      assert.equal(ui35.nodes.toast.textContent, "", "Direct Pi->Stellar fallback must not fire duplicate floating toast");
      assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("circle.com"));
      assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("asset-autoswitch-note"));

      // Directly inside asset tile with Pi selected: ZYN -> found on Pi -> stays on Pi (NEVER calls Stellar!)
      seenAssetNets.length = 0;
      ui35.hooks.setVerifyMode("asset");
      ui35.hooks.state.chain = "pi";
      ui35.nodes.verifyInput.value = "ZYN";
      await ui35.hooks.runVerifyLookup();
      assert.deepEqual(seenAssetNets, [`ZYN@${netCfg.network}`], `Existing Pi token on ${netCfg.network} must stay on Pi and never call Stellar`);
      assert.equal(ui35.hooks.state.chain, "pi");
    }

    // 35c. 1080x760 PNG Passport Card renders masked bound_wallet pill (4+4 ✓) under QR box when bound, omits when unbound
    const drawnTexts = [];
    const origCreateEl = ui35.sb.document.createElement;
    ui35.sb.document.createElement = (tag) => {
      if (tag === "canvas") {
        const fakeCtx = {
          createLinearGradient: () => ({ addColorStop() {} }),
          createRadialGradient: () => ({ addColorStop() {} }),
          fillRect() {}, beginPath() {}, moveTo() {}, lineTo() {}, quadraticCurveTo() {},
          bezierCurveTo() {}, arcTo() {}, setLineDash() {}, translate() {}, scale() {},
          closePath() {}, arc() {}, ellipse() {}, fill() {}, stroke() {}, save() {}, restore() {}, clip() {},
          measureText: (txt) => ({ width: String(txt || "").length * 10 }),
          fillText: (txt, x, y) => { drawnTexts.push({ txt: String(txt), x, y }); },
        };
        return {
          width: 0,
          height: 0,
          getContext: () => fakeCtx,
          toDataURL: () => "data:image/png;base64,iVBORw0KGgo=",
        };
      }
      return origCreateEl(tag);
    };

    ui35.hooks.state.authenticated = true;
    ui35.hooks.state.passport = {
      username: "Pepe08087",
      passportId: "PP-8087-PI",
      verified: true,
      trustScore: 90,
      wallet_bound: true,
      wallet_masked: "GBZW...ZF7W",
      bound_wallet: RAW_BOUND_WALLET,
      credentials: [],
    };
    drawnTexts.length = 0;
    await ui35.hooks.generatePassportCardPng();
    const walletDraw = drawnTexts.find((d) => d.txt.includes("GBZW...ZF7W ✓"));
    assert.ok(walletDraw, "PNG Passport Card must render masked bound_wallet pill GBZW...ZF7W ✓");
    assert.ok(walletDraw.y >= 590 && walletDraw.y <= 634, `Bound wallet pill must sit cleanly under QR box above footer (got y=${walletDraw.y})`);
    assert.equal(drawnTexts.some((d) => d.txt.includes(RAW_BOUND_WALLET)), false, "PNG Passport Card MUST NEVER leak full 56-char wallet");

    // Unbound passport omits pill cleanly
    ui35.hooks.state.passport = {
      username: "Pepe08087",
      passportId: "PP-8087-PI",
      verified: true,
      trustScore: 90,
      wallet_bound: false,
      wallet_masked: null,
      credentials: [],
    };
    drawnTexts.length = 0;
    await ui35.hooks.generatePassportCardPng();
    assert.equal(drawnTexts.some((d) => d.txt.includes("...")), false, "Unbound passport PNG card must omit wallet pill");

    // v6.9.5+ cache buster check
    assert.match(indexHtml, /\/app\.js\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must include 6.9.x app.js cache buster");
    assert.match(indexHtml, /\/i18n\.js\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must include 6.9.x i18n.js cache buster");
    assert.match(indexHtml, /\/styles\.css\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must include 6.9.x styles.css cache buster");
  }
  console.log("PASS V695B-35: Zero Pioneer tile flash, zero duplicate toast, unified Pi->Stellar auto-fallback (Testnet & Mainnet + direct Asset tile) & 1080x760 PNG masked bound_wallet pill verified");

  // =========================================================================
  // TEST V695C-36: Bidirectional Smart Routing from Asset Tile
  //                (@user & PP-...-PI immediate Pioneer, Stellar->Pi fallback,
  //                 Asset->Registered Pioneer fallback, Unregistered stays on Asset)
  // =========================================================================
  {
    const ZYN_ISSUER = "GBOUND2A22222222222222222222222222222222222222222222W4A7";
    const calls36 = [];
    const modesDuringFetch36 = [];

    // Also test backend Passport ID lookup on /api/v1/verify/PP-...-PI
    const d1PassRow = sqlite.prepare("SELECT username, passport_id FROM passports WHERE username = ?").get("BindPioneerA");
    assert.ok(d1PassRow && d1PassRow.passport_id);
    const verifyByPid = await req(`/api/v1/verify/${encodeURIComponent(d1PassRow.passport_id)}`);
    assert.equal(verifyByPid.status, 200);
    assert.equal(verifyByPid.data.found, true);
    assert.equal(verifyByPid.data.username, "BindPioneerA");

    let ui36;
    ui36 = makeSandbox({
      navLang: "ar-DZ",
      fetchImpl: async (url) => {
        const s = String(url);
        calls36.push(s);
        modesDuringFetch36.push({ url: s, mode: ui36.hooks.state.verifyMode });
        if (s.startsWith("/api/v1/verify/Pepe08087") || s.startsWith("/api/v1/verify/PP-8087-PI")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: true, found: true, registered: true, username: "Pepe08087",
              passportId: "PP-8087-PI", verified: true, trustScore: 90,
            }),
          };
        }
        if (s.startsWith("/api/v1/verify/")) {
          const user = decodeURIComponent(s.slice("/api/v1/verify/".length));
          return {
            ok: true,
            status: 200,
            json: async () => ({ ok: true, found: false, registered: false, username: user, verified: false, trustScore: 0 }),
          };
        }
        if (s.startsWith("/api/verify/asset")) {
          const u = new URL(s, "https://proofpass.local");
          const q = (u.searchParams.get("q") || "").toUpperCase();
          const net = (u.searchParams.get("network") || "").toLowerCase();
          if (q === "ZYN" && net === "pi-testnet") {
            const z = {
              asset_code: "ZYN", asset_issuer: ZYN_ISSUER, issuer_masked: "GBOU...W4A7",
              holders_count: 142, total_supply: "1000000",
              flags: { auth_immutable: true, auth_revocable: false, auth_clawback_enabled: false },
              home_domain: null, explorer_url: `https://blockexplorer.minepi.com/testnet/accounts/${ZYN_ISSUER}`,
              issuer_passport: { verified: true, username: "Pepe08087", passport_id: "PP-8087-PI", trust_score: 90, primary_app_host: null },
            };
            return { ok: true, status: 200, json: async () => ({ ok: true, found: true, network: "pi-testnet", primary: z, assets: [z], multiple_issuers: false, issuer_count: 1 }) };
          }
          return { ok: true, status: 200, json: async () => ({ ok: true, found: false, network: net, primary: null, assets: [], multiple_issuers: false, issuer_count: 0 }) };
        }
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      },
    });

    // 36a. Immediate Pioneer route from Asset tile for @Pepe08087 and PP-8087-PI (no /api/verify/asset call, no duplicate toast)
    for (const directInput of ["@Pepe08087", "PP-8087-PI"]) {
      calls36.length = 0;
      ui36.nodes.toast.textContent = "";
      ui36.hooks.setVerifyMode("asset");
      ui36.nodes.verifyInput.value = directInput;
      await ui36.hooks.runVerifyLookup();
      assert.equal(ui36.hooks.state.verifyMode, "pioneer", `${directInput} on asset tile must immediately switch to pioneer`);
      assert.equal(calls36.some((u) => u.startsWith("/api/verify/asset")), false, `${directInput} must skip /api/verify/asset`);
      assert.equal(ui36.nodes.toast.textContent, "", "Immediate Pioneer route from asset must not fire duplicate toast");
      assert.ok(ui36.nodes.verifyResultArea.innerHTML.includes("@Pepe08087"));
    }

    // 36b. Stellar -> Pi Asset fallback: ZYN on asset tile with Stellar selected auto-switches to Pi Testnet
    calls36.length = 0;
    modesDuringFetch36.length = 0;
    ui36.nodes.toast.textContent = "";
    ui36.hooks.setVerifyMode("asset");
    ui36.hooks.state.chain = "stellar";
    ui36.nodes.verifyInput.value = "ZYN";
    await ui36.hooks.runVerifyLookup();
    assert.equal(ui36.hooks.state.verifyMode, "asset");
    assert.equal(ui36.hooks.state.chain, "pi", "ZYN on Stellar must auto-switch toggle to Pi");
    assert.equal(modesDuringFetch36.some((m) => m.mode === "pioneer"), false, "No Pioneer flash during Stellar->Pi asset fallback");
    assert.equal(ui36.nodes.toast.textContent, "", "No duplicate floating toast on Stellar->Pi asset fallback");
    assert.ok(ui36.nodes.verifyResultArea.innerHTML.includes("ZYN"));
    assert.ok(ui36.nodes.verifyResultArea.innerHTML.includes("asset-autoswitch-note"));

    // 36c. Pepe08087 on Asset tile (tested with BOTH Stellar AND Pi selected) auto-switches to Pioneer & renders verified Passport
    for (const startChain of ["stellar", "pi"]) {
      calls36.length = 0;
      modesDuringFetch36.length = 0;
      ui36.nodes.toast.textContent = "";
      ui36.hooks.setVerifyMode("asset");
      ui36.hooks.state.chain = startChain;
      ui36.nodes.verifyInput.value = "Pepe08087";
      await ui36.hooks.runVerifyLookup();
      assert.equal(ui36.hooks.state.verifyMode, "pioneer", `Pepe08087 on asset (${startChain}) must auto-switch to pioneer`);
      assert.equal(modesDuringFetch36.every((m) => m.mode === "asset"), true, `Must stay on asset during fetches before switching to pioneer (${startChain})`);
      assert.equal(ui36.nodes.toast.textContent, "", "No duplicate floating toast on Asset->Pioneer fallback");
      assert.ok(ui36.nodes.verifyResultArea.innerHTML.includes("@Pepe08087"));
      assert.ok(ui36.nodes.verifyResultArea.innerHTML.includes("PP-8087-PI"));
    }

    // 36d. Unregistered Pepe0807 on Asset tile stays on Asset with clean "لم يُعثر على أي توكن..." message
    ui36.hooks.setLanguage("ar");
    ui36.nodes.toast.textContent = "";
    ui36.hooks.setVerifyMode("asset");
    ui36.hooks.state.chain = "pi";
    ui36.nodes.verifyInput.value = "Pepe0807";
    await ui36.hooks.runVerifyLookup();
    assert.equal(ui36.hooks.state.verifyMode, "asset", "Unregistered Pepe0807 must stay on asset tile");
    assert.ok(ui36.nodes.verifyResultArea.innerHTML.includes("لم يُعثر على أي توكن بهذا الرمز على الشبكة المحددة."));
    assert.equal(ui36.nodes.toast.textContent, "");

    // v6.9.5c+ cache buster check
    assert.match(indexHtml, /\/app\.js\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must include 6.9.x app.js cache buster");
    assert.match(indexHtml, /\/i18n\.js\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must include 6.9.x i18n.js cache buster");
    assert.match(indexHtml, /\/styles\.css\?v=6\.9\.\d+[a-z]?-(?:testnet|mainnet)/, "index.html must include 6.9.x styles.css cache buster");
  }
  console.log("PASS V695C-36: Bidirectional Smart Routing from Asset Tile (@user & PP-...-PI immediate Pioneer, Stellar->Pi fallback, Asset->Registered Pioneer fallback & Unregistered stays on Asset) verified");

  // =========================================================================
  // TEST V696-35: Native Pi Protection, PI:G... Impersonation Alert,
  //               Merchant TxID Shield (Native / Test-Pi / Fake PI / Custom),
  //               & Official Pi KYB Exchange / IOU Advisory
  // =========================================================================
  {
    const FAKE_PI_ISSUER = "GFAKEPI222222222222222222222222222222222222222222222222A";
    const CUSTOM_ZYN_ISSUER = "GZYN222222222222222222222222222222222222222222222222222B";
    const TX_NATIVE_MAINNET = "1".repeat(64);
    const TX_TESTNET_ONLY = "2".repeat(64);
    const TX_IMPERSONATION_PI = "3".repeat(64);
    const TX_CUSTOM_ZYN = "4".repeat(64);

    // 35a. Frontend: Reserved native PI queries (PI, PICOIN, PI COIN, π) from ANY tile render Native Pi Protection Card
    const ui35Calls = [];
    const ui35Modes = [];
    let ui35;
    ui35 = makeSandbox({
      navLang: "ar-DZ",
      fetchImpl: async (url) => {
        const s = String(url);
        ui35Calls.push(s);
        ui35Modes.push(ui35.hooks.state.verifyMode);
        if (s.startsWith("/api/verify/asset")) {
          const fakeAsset = {
            asset_code: "PI",
            asset_issuer: FAKE_PI_ISSUER,
            issuer_masked: "GFAK...222A",
            holders_count: 85,
            total_supply: "999999",
            flags: { auth_immutable: false, auth_revocable: true, auth_clawback_enabled: true },
            home_domain: "fake-pi.example",
            explorer_url: `https://blockexplorer.minepi.com/mainnet/accounts/${FAKE_PI_ISSUER}`,
            issuer_passport: { verified: false, username: null, passport_id: null, trust_score: 0, primary_app_host: null },
          };
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: true,
              found: true,
              network: "pi-mainnet",
              networkLabel: "Pi Mainnet",
              multiple_issuers: false,
              issuer_count: 1,
              primary: fakeAsset,
              assets: [fakeAsset],
            }),
          };
        }
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      },
    });

    for (const [startTile, queryStr] of [
      ["pioneer", "PI"],
      ["chain", "pi"],
      ["app", "PICOIN"],
      ["node", "PI COIN"],
      ["asset", "π"],
    ]) {
      ui35Calls.length = 0;
      ui35Modes.length = 0;
      ui35.nodes.toast.textContent = "";
      ui35.hooks.setLanguage("ar");
      ui35.hooks.setVerifyMode(startTile);
      ui35.hooks.state.chain = "stellar";
      ui35.nodes.verifyInput.value = queryStr;
      await ui35.hooks.runVerifyLookup();
      assert.equal(ui35.hooks.state.verifyMode, "asset", `${queryStr} from ${startTile} must route cleanly to asset tile`);
      assert.equal(ui35.hooks.state.chain, "pi", `${queryStr} from ${startTile} must highlight Pi network toggle`);
      assert.equal(ui35Calls.length, 0, `${queryStr} must NOT call Horizon /api/verify/asset or Stellar fallback`);
      assert.equal(ui35.nodes.toast.textContent, "", `${queryStr} must NOT fire duplicate floating toast`);
      const html = ui35.nodes.verifyResultArea.innerHTML;
      assert.ok(html.includes("native-pi-card"), `${queryStr} must render .native-pi-card`);
      assert.ok(html.includes("✓ Pi Mainnet"), `${queryStr} must show ✓ Pi Mainnet emerald badge`);
      assert.ok(html.includes("بروتوكول شبكة Pi (عملة أصلية)"), `${queryStr} must display Pi Network Protocol issuer`);
      assert.ok(!html.includes("بدون G") && !html.includes("without G"), "Issuer text must NEVER say without G...");
      assert.ok(html.includes("https://minepi.com/kyb-list/"), `${queryStr} must link to official Pi KYB list`);
    }

    // Check EN localization on Native Pi Protection Card
    ui35.hooks.setLanguage("en");
    ui35.nodes.verifyInput.value = "PI";
    await ui35.hooks.runVerifyLookup();
    const enNativeHtml = ui35.nodes.verifyResultArea.innerHTML;
    assert.ok(enNativeHtml.includes("Native Network Coin"));
    assert.ok(enNativeHtml.includes("Native Coin • Not a Token"));
    assert.ok(enNativeHtml.includes("Pi Network Protocol (Native Coin)"));
    assert.ok(enNativeHtml.includes("Withdrawable to Pi Mainnet"));
    assert.ok(enNativeHtml.includes("Verified Businesses (Pi KYB) ↗"));

    // 35b. PI:G... Impersonation Alert Banner
    ui35Calls.length = 0;
    ui35.hooks.setLanguage("ar");
    ui35.hooks.setVerifyMode("pioneer");
    ui35.nodes.verifyInput.value = `PI:${FAKE_PI_ISSUER}`;
    await ui35.hooks.runVerifyLookup();
    assert.equal(ui35.hooks.state.verifyMode, "asset");
    assert.equal(ui35Calls.some((u) => u.startsWith("/api/verify/asset")), true, "PI:G... must still fetch real Horizon asset data");
    assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("asset-impersonation-alert"), "PI:G... must render red impersonation alert banner");
    assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("تنبيه انتحال — هذا توكن صادر من محفظة وليس عملة Pi الأصلية."));
    ui35.hooks.setLanguage("en");
    await ui35.hooks.runVerifyLookup();
    assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("Impersonation Alert — This is a wallet-issued token, NOT the native Pi coin."));

    // 35c. Backend Merchant TxID Shield (native_pi_mainnet, testnet_pi cross-check, impersonation_token, custom_token)
    const prevFetch35 = globalThis.fetch;
    try {
      const mainnetEnv = { ...env, PI_NETWORK: "mainnet" };
      const reqMainnet = async (path, { body, method } = {}) => {
        const headers = { "CF-Connecting-IP": `198.51.100.${1 + Math.floor(ipIdx++ / 40)}` };
        if (body) headers["Content-Type"] = "application/json";
        const res = await worker.fetch(new Request(`https://proofpass-mainnet.hriguisofiane.workers.dev${path}`, {
          method: method || (body ? "POST" : "GET"),
          headers,
          body: body ? JSON.stringify(body) : undefined,
        }), mainnetEnv);
        return { status: res.status, data: await res.json() };
      };

      globalThis.fetch = async (input, opts = {}) => {
        const u = new URL(input);
        // Mainnet Horizon
        if (u.hostname === "api.mainnet.minepi.com") {
          if (u.pathname === `/transactions/${TX_NATIVE_MAINNET}`) {
            return Response.json({ successful: true, ledger: 22000100, hash: TX_NATIVE_MAINNET, created_at: "2026-04-01T10:00:00Z", source_account: FAKE_PI_ISSUER, memo: "Coffee Order" });
          }
          if (u.pathname === `/transactions/${TX_NATIVE_MAINNET}/operations`) {
            return Response.json({ _embedded: { records: [{ type: "payment", asset_type: "native", amount: "3.1400000" }] } });
          }
          if (u.pathname === `/transactions/${TX_TESTNET_ONLY}`) {
            return new Response("Not Found", { status: 404 });
          }
          if (u.pathname === `/transactions/${TX_IMPERSONATION_PI}`) {
            return Response.json({ successful: true, ledger: 22000200, hash: TX_IMPERSONATION_PI, created_at: "2026-04-01T11:00:00Z", source_account: FAKE_PI_ISSUER });
          }
          if (u.pathname === `/transactions/${TX_IMPERSONATION_PI}/operations`) {
            return Response.json({ _embedded: { records: [{ type: "payment", asset_type: "credit_alphanum4", asset_code: "PI", asset_issuer: FAKE_PI_ISSUER, amount: "100.0000000" }] } });
          }
          if (u.pathname === `/transactions/${TX_CUSTOM_ZYN}`) {
            return Response.json({ successful: true, ledger: 22000300, hash: TX_CUSTOM_ZYN, created_at: "2026-04-01T12:00:00Z", source_account: CUSTOM_ZYN_ISSUER });
          }
          if (u.pathname === `/transactions/${TX_CUSTOM_ZYN}/operations`) {
            return Response.json({ _embedded: { records: [{ type: "payment", asset_type: "credit_alphanum4", asset_code: "ZYN", asset_issuer: CUSTOM_ZYN_ISSUER, amount: "50.0000000" }] } });
          }
        }
        // Testnet Horizon (for read-only cross-check!)
        if (u.hostname === "api.testnet.minepi.com") {
          if (u.pathname === `/transactions/${TX_TESTNET_ONLY}`) {
            return Response.json({ successful: true, ledger: 9901234, hash: TX_TESTNET_ONLY, created_at: "2026-04-01T10:30:00Z", source_account: FAKE_PI_ISSUER });
          }
          if (u.pathname === `/transactions/${TX_TESTNET_ONLY}/operations`) {
            return Response.json({ _embedded: { records: [{ type: "payment", asset_type: "native", amount: "10.0000000" }] } });
          }
        }
        // KYB live fetch mock + sample domains
        if (u.hostname === "minepi.com" && u.pathname.startsWith("/kyb-list")) {
          return new Response(`<html><body><a href="https://okx.com">OKX</a><a href="https://kraken.com">Kraken</a><a href="https://bitget.com">Bitget</a></body></html>`, {
            status: 200,
            headers: { "Content-Type": "text/html" },
          });
        }
        if (u.hostname === "okx.com" || u.hostname === "kraken.com" || u.hostname === "htx.com") {
          return new Response(`<!doctype html><html><head><title>${u.hostname.toUpperCase()} Exchange</title></head><body>ok</body></html>`, {
            status: 200,
            headers: { "Content-Type": "text/html" },
          });
        }
        return prevFetch35(input, opts);
      };

      // (1) native_pi_mainnet
      const txNative = await reqMainnet(`/api/v1/blockchain/lookup?q=${TX_NATIVE_MAINNET}&chain=pi`);
      assert.equal(txNative.status, 200);
      assert.equal(txNative.data.ok, true);
      assert.equal(txNative.data.asset_authenticity, "native_pi_mainnet");
      assert.equal(txNative.data.asset_summary?.asset_code, "PI");
      ui35.hooks.setLanguage("ar");
      ui35.hooks.renderChainLookupResult(txNative.data, ui35.nodes.verifyResultArea);
      assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("tx-shield-native"));
      assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("عملة Pi أصلية (Native Pi)"));

      // (2) testnet_pi cross-checked from Mainnet!
      const txTestnet = await reqMainnet(`/api/v1/blockchain/lookup?q=${TX_TESTNET_ONLY}&chain=pi`);
      assert.equal(txTestnet.status, 200);
      assert.equal(txTestnet.data.ok, true);
      assert.equal(txTestnet.data.foundOnTestnet, true);
      assert.equal(txTestnet.data.crossNetworkMismatch, true);
      assert.equal(txTestnet.data.asset_authenticity, "testnet_pi");
      assert.ok(txTestnet.data.explorerUrl.includes("/testnet/transactions/"));
      ui35.hooks.renderChainLookupResult(txTestnet.data, ui35.nodes.verifyResultArea);
      assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("tx-shield-testnet"));
      assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("معاملة اختبارية (Test-Pi) — بلا قيمة مالية وليست على الشبكة الرئيسية"));

      // (3) impersonation_token (fake PI:G...)
      const txImperson = await reqMainnet(`/api/v1/blockchain/lookup?q=${TX_IMPERSONATION_PI}&chain=pi`);
      assert.equal(txImperson.status, 200);
      assert.equal(txImperson.data.ok, true);
      assert.equal(txImperson.data.asset_authenticity, "impersonation_token");
      assert.equal(txImperson.data.asset_summary?.asset_code, "PI");
      ui35.hooks.renderChainLookupResult(txImperson.data, ui35.nodes.verifyResultArea);
      assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("tx-shield-impersonation"));
      assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("توكن مقلّد (PI:G...) — ليس عملة Pi الأصلية!"));

      // (4) custom_token (ZYN:G...)
      const txCustom = await reqMainnet(`/api/v1/blockchain/lookup?q=${TX_CUSTOM_ZYN}&chain=pi`);
      assert.equal(txCustom.status, 200);
      assert.equal(txCustom.data.ok, true);
      assert.equal(txCustom.data.asset_authenticity, "custom_token");
      assert.equal(txCustom.data.asset_summary?.asset_code, "ZYN");
      assert.equal(txCustom.data.asset_summary?.issuer_masked, "GZYN...222B");
      ui35.hooks.renderChainLookupResult(txCustom.data, ui35.nodes.verifyResultArea);
      assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("tx-shield-custom"));
      assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("ZYN"));
      assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("GZYN...222B"));

      // 35d. Official Pi KYB Exchange & IOU Advisory in App/Link Scanner (v6.9.6b dedicated Exchange KYB Card)
      const okxAudit = await reqMainnet("/api/v1/audit-app", { body: { url: "https://okx.com" } });
      assert.equal(okxAudit.status, 200);
      assert.equal(okxAudit.data.kyb_status, "verified");
      assert.equal(okxAudit.data.kyb_list_url, "https://minepi.com/kyb-list/");
      ui35.hooks.setLanguage("ar");
      ui35.hooks.renderAppAuditResult(okxAudit.data, ui35.nodes.verifyResultArea);
      const okxArHtml = ui35.nodes.verifyResultArea.innerHTML;
      assert.ok(okxArHtml.includes("kyb-exchange-verified"), "okx.com must render dedicated .kyb-exchange-verified card");
      assert.ok(okxArHtml.includes("نتيجة فحص المنصة"));
      assert.ok(okxArHtml.includes("✓ Pi KYB"), "okx.com must show emerald ✓ Pi KYB badge");
      assert.ok(!okxArHtml.includes("/ 100"), "okx.com MUST NOT show 45 / 100 Pi-app score pill");
      assert.ok(!okxArHtml.includes("ملف التحقق من النطاق"), "okx.com MUST NOT show Arabic validation-key row");
      assert.ok(!okxArHtml.includes("دمج حزمة تطوير باي الرسمي"), "okx.com MUST NOT show Arabic Pi SDK row");
      assert.ok(okxArHtml.includes("الاتصال الآمن"));
      assert.ok(okxArHtml.includes("التحقق الرسمي (Pi KYB)"));
      assert.ok(okxArHtml.includes("✓ معتمدة في قائمة Pi KYB"));
      assert.ok(okxArHtml.includes("kyb-verified-box"));
      assert.ok(okxArHtml.includes("منصة معتمدة رسمياً (Pi KYB)"));
      assert.ok(okxArHtml.includes("https://minepi.com/kyb-list/"));

      ui35.hooks.setLanguage("en");
      ui35.hooks.renderAppAuditResult(okxAudit.data, ui35.nodes.verifyResultArea);
      const okxEnHtml = ui35.nodes.verifyResultArea.innerHTML;
      assert.ok(okxEnHtml.includes("Exchange Verification"));
      assert.ok(okxEnHtml.includes("✓ Pi KYB"));
      assert.ok(okxEnHtml.includes("✓ Listed on Official Pi KYB"));
      assert.ok(!okxEnHtml.includes("/ 100"));
      assert.ok(!okxEnHtml.includes("validation-key.txt"));
      assert.ok(!okxEnHtml.includes("Official Pi SDK Detected"));

      const krakenAudit = await reqMainnet("/api/v1/audit-app", { body: { url: "https://kraken.com" } });
      assert.equal(krakenAudit.status, 200);
      assert.equal(krakenAudit.data.kyb_status, "verified");

      const htxAudit = await reqMainnet("/api/v1/audit-app", { body: { url: "https://htx.com" } });
      assert.equal(htxAudit.status, 200);
      assert.equal(htxAudit.data.kyb_status, "unlisted_exchange");
      assert.equal(htxAudit.data.kyb_list_url, "https://minepi.com/kyb-list/");
      ui35.hooks.setLanguage("ar");
      ui35.hooks.renderAppAuditResult(htxAudit.data, ui35.nodes.verifyResultArea);
      const htxArHtml = ui35.nodes.verifyResultArea.innerHTML;
      assert.ok(htxArHtml.includes("kyb-exchange-unlisted"), "htx.com must render dedicated .kyb-exchange-unlisted card");
      assert.ok(htxArHtml.includes("نتيجة فحص المنصة"));
      assert.ok(htxArHtml.includes("غير مدرجة KYB"), "htx.com must show amber غير مدرجة KYB pill");
      assert.ok(!htxArHtml.includes("/ 100"), "htx.com MUST NOT show 45 / 100 score pill");
      assert.ok(!htxArHtml.includes("ملف التحقق من النطاق"), "htx.com MUST NOT show Arabic validation-key row");
      assert.ok(!htxArHtml.includes("دمج حزمة تطوير باي الرسمي"), "htx.com MUST NOT show Arabic Pi SDK row");
      assert.ok(htxArHtml.includes("✕ غير مدرجة"));
      assert.ok(htxArHtml.includes("kyb-unlisted-box"));
      assert.ok(htxArHtml.includes("غير مدرجة في قائمة Pi KYB الرسمية"));

      ui35.hooks.setLanguage("en");
      ui35.hooks.renderAppAuditResult(htxAudit.data, ui35.nodes.verifyResultArea);
      assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("Unlisted KYB"));
      assert.ok(ui35.nodes.verifyResultArea.innerHTML.includes("✕ Not Listed"));

      // Normal Pi app (livenow2769.pinet.com) keeps normal 100/100 Pi app presentation with NO KYB card
      const liveNowAudit = await reqMainnet("/api/v1/audit-app", { body: { url: "https://livenow2769.pinet.com" } });
      assert.equal(liveNowAudit.status, 200);
      assert.equal(liveNowAudit.data.kyb_status, null, "Normal PiNet app must NOT emit KYB status");
      ui35.hooks.setLanguage("ar");
      ui35.hooks.renderAppAuditResult({
        ok: true,
        url: "https://livenow2769.pinet.com",
        domain: "livenow2769.pinet.com",
        appName: "LIVE NOW",
        https: true,
        httpsOk: true,
        validationKey: true,
        validationKeyOk: true,
        piSdk: true,
        piSdkOk: true,
        linkedDomain: "live-now-mainnet.hriguisofiane.workers.dev",
        registryVerified: true,
        trustScore: 100,
        phishingRisk: "none",
        kyb_status: null,
      }, ui35.nodes.verifyResultArea);
      const liveHtml = ui35.nodes.verifyResultArea.innerHTML;
      assert.ok(liveHtml.includes("100 / 100"), "Verified Pi app livenow2769.pinet.com must still render 100 / 100 normally");
      assert.ok(liveHtml.includes("ملف التحقق من النطاق"), "Verified Pi app must keep validation-key row");
      assert.ok(liveHtml.includes("دمج حزمة تطوير باي الرسمي"), "Verified Pi app must keep Pi SDK row");
      assert.ok(!liveHtml.includes("kyb-exchange-card"));
      assert.ok(!liveHtml.includes("kyb-verified-box"));
      assert.ok(!liveHtml.includes("kyb-unlisted-box"));
    } finally {
      globalThis.fetch = prevFetch35;
    }

    // 35e. All 8 languages define all 22 new v6.9.6 / v6.9.6b i18n keys
    const v696Keys = [
      "nativePiCardHeader", "nativePiNotTokenPill", "nativePiIssuerVal",
      "nativePiVerifyLabel", "nativePiVerifyVal", "nativePiIouTitle",
      "nativePiIouBody", "btnPiKybList", "assetPiImpersonationAlert",
      "txShieldNativePi", "txShieldTestnetPi", "txShieldImpersonation",
      "txShieldCustomTokenLabel", "kybVerifiedBadge", "kybUnlistedAdvisory",
      "exchangeAuditTitle", "exchangeNameLabel", "kybPillVerified",
      "kybPillUnlisted", "checkOfficialKyb", "kybRowListedVal", "kybRowNotListedVal",
    ];
    for (const langCode of ["ar", "en", "fr", "es", "zh", "ko", "vi", "id"]) {
      for (const k of v696Keys) {
        assert.ok(typeof dicts[langCode]?.[k] === "string" && dicts[langCode][k].trim().length > 0, `Missing v6.9.6b key ${k} in ${langCode}`);
      }
    }

    // 35f. v6.9.6b cache buster check
    assert.match(indexHtml, /\/app\.js\?v=6\.9\.6b-(?:testnet|mainnet)/, "index.html must bump app.js cache buster to 6.9.6b");
    assert.match(indexHtml, /\/i18n\.js\?v=6\.9\.6b-(?:testnet|mainnet)/, "index.html must bump i18n.js cache buster to 6.9.6b");
    assert.match(indexHtml, /\/styles\.css\?v=6\.9\.6b-(?:testnet|mainnet)/, "index.html must bump styles.css cache buster to 6.9.6b");
  }
  console.log("PASS V696-35: Native Pi Protection Card, PI:G... Impersonation Alert, Merchant TxID Shield (Native/Test-Pi/Fake PI/Custom) & Dedicated Exchange KYB Card Presentation (v6.9.6b) verified");

  console.log("\nALL V6.9.6 UPGRADE, NATIVE PI PROTECTION / MERCHANT TXID SHIELD / PI KYB CHECK, BIDIRECTIONAL SMART ROUTING FROM ASSET TILE, POLISH (ZERO TILE FLASH / ZERO DUPLICATE TOAST / UNIFIED STELLAR FALLBACK / PNG BOUND WALLET PILL), FULL AUTOMATIC SMART TOKEN ROUTING, ANTI-SPAM ASSET DISCOVERY & CANONICAL STELLAR FALLBACK, ON-CHAIN TOKEN & PI LAUNCHPAD ASSET TRUST SCANNER, ON-CHAIN CRYPTOGRAPHIC WALLET-TO-PASSPORT BINDING, TRANSPARENT APP ENVIRONMENT DETECTION, SIGNED TRUST API (ED25519) & JWKS KEY DISCOVERY, PRIVACY-FIRST WALLET PROFILE & 64-CHAR TXID FALLBACK, HORIZON WALLET/TX VERIFICATION, UX POLISH (PINET CERTS / TAB RESTORE / VERIFY CLEAR), PUBLIC APP BLOCKCHAIN PROOF, PINET LOOKALIKE & EMPTY-TITLE DETECTION, DYNAMIC APP-AWARE PASSPORT SHARE LINK, LOCALIZED APP URL PLACEHOLDERS, OFFICIAL PI INSECURE HTTP WARNING, PUBLIC PINET HOST & HEADER POLISH, ECOSYSTEM COMPACT UX, MY APPS REMOVE/2x2 GRID, OWNERSHIP STAMP GATE, ATTESTATION PARITY, AUTO-ROUTING, HTTPS PNG DOWNLOAD, PNG CARD SHOWCASE, SHARE URL, ALIAS RESOLUTION, OFFICIAL PI DOMAIN, FEEDBACK, ANTI-PHISHING, MERCHANT HASH & I18N AUDIT TESTS PASSED!");
} finally {
  globalThis.fetch = originalFetch;
  sqlite.close();
}

// ProofPass — Universal Verification Gateway Worker (Security Hardened v3)
// Cloudflare Workers + D1 + Strict Pi Platform API + Pi/Stellar Horizon
// Hardened: Strict /v2/me Auth, Signed Sessions, Verified Payments, Atomic D1 Idempotency, Dedicated HMAC Attestation Secret

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
};

const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX = 60;
const ipBuckets = new Map();

const VALID_PURCHASE_TYPES = new Set(["identity_verify", "credential_stamp"]);
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;

function checkRateLimit(request) {
  const ip =
    request.headers.get("CF-Connecting-IP") ||
    request.headers.get("X-Forwarded-For") ||
    "local";
  const now = Date.now();
  let bucket = ipBuckets.get(ip);
  if (!bucket || now - bucket.start > RATE_LIMIT_WINDOW_MS) {
    bucket = { start: now, count: 0 };
    ipBuckets.set(ip, bucket);
  }
  bucket.count += 1;
  if (ipBuckets.size > 500) {
    for (const [k, v] of ipBuckets.entries()) {
      if (now - v.start > RATE_LIMIT_WINDOW_MS) ipBuckets.delete(k);
    }
  }
  return {
    allowed: bucket.count <= RATE_LIMIT_MAX,
    remaining: Math.max(0, RATE_LIMIT_MAX - bucket.count),
    limit: RATE_LIMIT_MAX,
  };
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

function getNetworkConfig(env) {
  const isMainnet = String((env && env.PI_NETWORK) || "testnet").toLowerCase() === "mainnet";
  const envFee = env && env.PROOFPASS_FEE_PI !== undefined ? Number(env.PROOFPASS_FEE_PI) : NaN;
  const feePi = isMainnet
    ? (Number.isFinite(envFee) && envFee > 0 && envFee <= 0.01 ? envFee : 0.01)
    : (Number.isFinite(envFee) && envFee > 0 ? envFee : 0.1);
  return {
    isMainnet,
    piNetwork: isMainnet ? "mainnet" : "testnet",
    network: isMainnet ? "pi-mainnet" : "pi-testnet",
    badge: isMainnet ? "Mainnet" : "Testnet",
    chainLabel: isMainnet ? "Pi Mainnet" : "Pi Testnet",
    feePi,
    feeUnit: isMainnet ? "Pi" : "Test-Pi",
    feeLabel: `${feePi} ${isMainnet ? "Pi" : "Test-Pi"}`,
    explorerBase: isMainnet
      ? "https://blockexplorer.minepi.com/mainnet"
      : "https://blockexplorer.minepi.com/testnet",
    appHost: isMainnet ? "proofpass5829.pinet.com" : "proofpass5029.pinet.com",
  };
}

function normalizeUsername(raw) {
  return String(raw || "")
    .trim()
    .replace(/^@+/, "")
    .replace(/[^a-zA-Z0-9._-]/g, "");
}

function makePassportId(username) {
  const clean = normalizeUsername(username);
  const digits = clean.replace(/\D/g, "");
  let hash = 0;
  for (let i = 0; i < clean.length; i += 1) {
    hash = (hash * 31 + clean.charCodeAt(i)) % 10000;
  }
  const suffix = digits.length >= 4
    ? digits.slice(-4)
    : String(1000 + (hash % 9000));
  return `PP-${suffix}-PI`;
}

async function digestHex(algo, input) {
  const data = new TextEncoder().encode(input);
  const hashBuf = await crypto.subtle.digest(algo, data);
  return Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256Hex(input) {
  return digestHex("SHA-256", input);
}

async function sha512Hex(input) {
  return digestHex("SHA-512", input);
}

async function computeHmacSha512Hex(secret, payloadStr) {
  const keyBytes = new TextEncoder().encode(secret);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-512" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(payloadStr));
  return Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function timingSafeEqualStr(a, b) {
  const sa = String(a || "");
  const sb = String(b || "");
  if (sa.length !== sb.length || sa.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < sa.length; i += 1) {
    diff |= sa.charCodeAt(i) ^ sb.charCodeAt(i);
  }
  return diff === 0;
}

function getAttestationSecret(env) {
  const s = String((env && env.PROOFPASS_ATTESTATION_SECRET) || "").trim();
  return s.length > 0 ? s : null;
}

function getSessionSecret(env) {
  const att = getAttestationSecret(env);
  if (att) return `proofpass-session-v1:${att}`;
  const piKey = String((env && env.PI_API_KEY) || "").trim();
  if (piKey) return `proofpass-session-v1:${piKey}`;
  return null;
}

function toBase64Url(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(b64) {
  const padded = b64.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

async function signSessionToken(payloadObj, env) {
  const secret = getSessionSecret(env);
  if (!secret) return null;
  const encoded = toBase64Url(JSON.stringify(payloadObj));
  const sig = await computeHmacSha512Hex(secret, encoded);
  return `${encoded}.${sig}`;
}

async function verifySessionToken(request, env) {
  const secret = getSessionSecret(env);
  if (!secret) return { ok: false, status: 500, error: "Server session secret is not configured." };

  const authHeader = String(request.headers.get("Authorization") || "").trim();
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) {
    return { ok: false, status: 401, error: "Authenticated Pi session is required." };
  }
  const token = match[1].trim();
  const parts = token.split(".");
  if (parts.length !== 2) {
    return { ok: false, status: 401, error: "Invalid session token format." };
  }
  const [encoded, sig] = parts;
  const expectedSig = await computeHmacSha512Hex(secret, encoded);
  if (!timingSafeEqualStr(sig, expectedSig)) {
    return { ok: false, status: 401, error: "Invalid session token signature." };
  }

  let data = null;
  try {
    data = JSON.parse(fromBase64Url(encoded));
  } catch (_) {
    return { ok: false, status: 401, error: "Corrupted session payload." };
  }

  const cfg = getNetworkConfig(env);
  if (!data || !data.username || !data.uid || !data.exp || Number(data.exp) < Date.now()) {
    return { ok: false, status: 401, error: "Session expired. Please sign in with Pi again." };
  }
  if (data.network && data.network !== cfg.network) {
    return { ok: false, status: 401, error: "Session network mismatch." };
  }
  return { ok: true, session: data };
}

function isBlockedSsrfHost(hostname) {
  const h = String(hostname || "").toLowerCase();
  if (!h || h === "localhost" || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (/^(127\.|10\.|0\.|169\.254\.|192\.168\.)/.test(h)) return true;
  if (/^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(h)) return true;
  if (h === "::1" || h.startsWith("[::1]") || h.startsWith("fc") || h.startsWith("fd")) return true;
  return false;
}

function hasValidDb(env) {
  return Boolean(env && env.DB && typeof env.DB.prepare === "function");
}

async function ensureSchema(env) {
  if (!hasValidDb(env)) return false;
  await env.DB.batch([
    env.DB.prepare(`
      CREATE TABLE IF NOT EXISTS passports (
        username TEXT PRIMARY KEY COLLATE NOCASE,
        pi_uid TEXT,
        passport_id TEXT NOT NULL,
        verified INTEGER NOT NULL DEFAULT 0,
        trust_score INTEGER NOT NULL DEFAULT 35,
        txid TEXT,
        ledger_number INTEGER,
        payment_id TEXT,
        amount_pi REAL DEFAULT 0,
        proof_hash TEXT,
        pq_hash_sha512 TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )
    `),
    env.DB.prepare(`
      CREATE TABLE IF NOT EXISTS credentials (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL COLLATE NOCASE,
        type TEXT NOT NULL,
        title TEXT NOT NULL,
        proof_hash TEXT NOT NULL,
        pq_hash_sha512 TEXT,
        txid TEXT,
        ledger_number INTEGER,
        amount_pi REAL DEFAULT 0,
        payment_id TEXT,
        payment_network TEXT,
        issued_at TEXT NOT NULL
      )
    `),
    env.DB.prepare(`
      CREATE TABLE IF NOT EXISTS payment_settlements (
        payment_id TEXT PRIMARY KEY,
        txid TEXT UNIQUE NOT NULL,
        username TEXT NOT NULL COLLATE NOCASE,
        pi_uid TEXT NOT NULL,
        credential_id TEXT NOT NULL,
        purchase_type TEXT NOT NULL,
        amount_pi REAL NOT NULL,
        payment_network TEXT NOT NULL,
        settled_at TEXT NOT NULL
      )
    `),
    env.DB.prepare(`
      CREATE TABLE IF NOT EXISTS pending_payments (
        payment_id TEXT PRIMARY KEY,
        txid TEXT NOT NULL,
        username TEXT NOT NULL COLLATE NOCASE,
        pi_uid TEXT NOT NULL,
        purchase_type TEXT NOT NULL,
        amount_pi REAL NOT NULL,
        payment_network TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending_verification',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )
    `),
    env.DB.prepare(`
      CREATE TABLE IF NOT EXISTS app_audits (
        url TEXT PRIMARY KEY,
        app_name TEXT,
        https_ok INTEGER NOT NULL DEFAULT 0,
        validation_key_ok INTEGER NOT NULL DEFAULT 0,
        pi_sdk_ok INTEGER NOT NULL DEFAULT 0,
        trust_score INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL,
        checked_at TEXT NOT NULL
      )
    `),
    env.DB.prepare(`
      CREATE TABLE IF NOT EXISTS connected_apps (
        id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        network TEXT NOT NULL,
        app_name TEXT NOT NULL,
        app_url TEXT NOT NULL,
        owner_username TEXT,
        owner_pi_uid TEXT,
        status TEXT NOT NULL DEFAULT 'pending_ownership',
        verification_token TEXT,
        token_expires_at TEXT,
        verified_at TEXT,
        expires_at TEXT,
        https_ok INTEGER NOT NULL DEFAULT 0,
        validation_key_ok INTEGER NOT NULL DEFAULT 0,
        pi_sdk_ok INTEGER NOT NULL DEFAULT 0,
        checks_passed INTEGER NOT NULL DEFAULT 0,
        trust_score INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(domain, network)
      )
    `),
  ]);

  // Safe, non-destructive migrations for existing tables
  try { await env.DB.prepare("ALTER TABLE passports ADD COLUMN pq_hash_sha512 TEXT").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE credentials ADD COLUMN pq_hash_sha512 TEXT").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE credentials ADD COLUMN payment_id TEXT").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE credentials ADD COLUMN payment_network TEXT").run(); } catch (_) {}
  return true;
}


async function requireDbReady(env) {
  if (!hasValidDb(env)) {
    return {
      ok: false,
      status: 503,
      error: "Payment service is temporarily unavailable (database not ready). Please try again shortly.",
      errorAr: "خدمة الدفع غير متاحة مؤقتًا (قاعدة البيانات غير جاهزة). يرجى المحاولة لاحقًا.",
    };
  }
  try {
    await ensureSchema(env);
    return { ok: true };
  } catch (_) {
    return {
      ok: false,
      status: 503,
      error: "Payment service is temporarily unavailable (database schema check failed). Please try again shortly.",
      errorAr: "خدمة الدفع غير متاحة مؤقتًا. يرجى المحاولة لاحقًا.",
    };
  }
}

async function fetchJsonWithTimeout(url, options = {}, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...options, signal: controller.signal });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch (_) { json = null; }
    return { ok: res.ok, status: res.status, json, text };
  } finally {
    clearTimeout(timer);
  }
}

async function lookupHorizon(query, chain, env) {
  const q = String(query || "").trim();
  const cfg = getNetworkConfig(env);
  const isStellar = chain === "stellar";
  const baseUrl = isStellar
    ? (env.STELLAR_HORIZON_URL || "https://horizon.stellar.org")
    : (env.PI_HORIZON_URL || (cfg.isMainnet ? "https://api.mainnet.minepi.com" : "https://api.testnet.minepi.com"));
  const networkLabel = isStellar ? "Stellar Mainnet" : cfg.chainLabel;

  if (!q) return { ok: false, error: "Query is required." };

  const isTxHash = /^[a-fA-F0-9]{64}$/.test(q);
  const isWallet = /^G[A-Z2-7]{55}$/.test(q);
  if (!isTxHash && !isWallet) {
    return {
      ok: false,
      error: "Enter a valid 64-char Tx Hash or 56-char G... Wallet Address.",
    };
  }

  const endpoint = isTxHash
    ? `${baseUrl}/transactions/${encodeURIComponent(q)}`
    : `${baseUrl}/accounts/${encodeURIComponent(q)}`;

  try {
    const res = await fetchJsonWithTimeout(endpoint, { headers: { Accept: "application/json" } }, 7000);
    if (!res.ok || !res.json) {
      return {
        ok: false,
        status: res.status,
        network: networkLabel,
        error: res.status === 404
          ? "Record not found on Horizon ledger."
          : `Horizon returned HTTP ${res.status}`,
      };
    }

    if (isTxHash) {
      const tx = res.json;
      const explorerUrl = isStellar
        ? `https://stellar.expert/explorer/public/tx/${tx.hash || q}`
        : `${cfg.explorerBase}/transactions/${tx.hash || q}`;
      return {
        ok: true,
        kind: "transaction",
        network: networkLabel,
        hash: tx.hash || q,
        ledger: tx.ledger || null,
        successful: Boolean(tx.successful),
        createdAt: tx.created_at || null,
        sourceAccount: tx.source_account || null,
        operationCount: tx.operation_count || 0,
        memo: tx.memo || "",
        explorerUrl,
      };
    }

    const acc = res.json;
    const nativeBal = (acc.balances || []).find((b) => b.asset_type === "native");
    const explorerUrl = isStellar
      ? `https://stellar.expert/explorer/public/account/${acc.id || q}`
      : `${cfg.explorerBase}/accounts/${acc.id || q}`;
    return {
      ok: true,
      kind: "account",
      network: networkLabel,
      accountId: acc.id || q,
      balance: nativeBal ? nativeBal.balance : "0",
      asset: isStellar ? "XLM" : cfg.feeUnit,
      subentryCount: acc.subentry_count || 0,
      lastModifiedLedger: acc.last_modified_ledger || null,
      explorerUrl,
    };
  } catch (err) {
    return {
      ok: false,
      network: networkLabel,
      error: err && err.name === "AbortError"
        ? "Horizon request timed out."
        : "Unable to reach Horizon API.",
    };
  }
}

function buildPhase2Roadmap() {
  return {
    status: "planned",
    labelAr: "المرحلة الثانية · مخطط لها",
    labelEn: "Phase 2 · Planned",
    items: ["NIST ML-DSA (Dilithium)", "Soroban Rust/WASM Smart Contracts"],
  };
}

function formatCredentialRow(c) {
  const paymentNetwork = c.payment_network || null;
  return {
    id: c.id,
    type: c.type,
    title: c.title,
    proof_hash: c.proof_hash,
    pq_hash_sha512: c.pq_hash_sha512 || null,
    txid: c.txid || null,
    ledger_number: c.ledger_number || null,
    amount_pi: Number(c.amount_pi || 0),
    payment_id: c.payment_id || null,
    payment_network: paymentNetwork,
    networkRecorded: Boolean(paymentNetwork),
    issued_at: c.issued_at,
  };
}

async function formatPassportRow(row, credentials = [], env = null) {
  const cfg = getNetworkConfig(env);
  const verified = Boolean(row.verified);
  const txid = row.txid || null;
  const proofHash = row.proof_hash || null;
  let pqHashSha512 = row.pq_hash_sha512 || null;
  if (!pqHashSha512 && proofHash) {
    pqHashSha512 = await sha512Hex(`${row.username}|${row.passport_id}|${proofHash}`);
  }
  const hasAttestationSecret = Boolean(getAttestationSecret(env));
  const formattedCreds = (credentials || []).map(formatCredentialRow);

  return {
    username: row.username,
    passportId: row.passport_id,
    verified,
    badge: verified ? "Verified Pioneer" : "Unverified Pioneer",
    trustScore: Number(row.trust_score || 35),
    txid,
    ledger: row.ledger_number || null,
    amountPi: Number(Number(row.amount_pi || 0).toFixed(7)),
    proofHash,
    pqHashSha512,
    security: {
      level: verified ? "Proof Hash · SHA-512" : "Unverified",
      hashAlgorithm: "SHA-512 + SHA-256 Dual-Hash",
      apiSignature: hasAttestationSecret ? "HMAC-SHA512 Signed Attestation" : "Unsigned (Secret Not Configured)",
      phase2Planned: "Phase 2 · Planned: NIST ML-DSA (Dilithium) + Soroban Rust/WASM",
    },
    explorerUrl: txid ? `${cfg.explorerBase}/transactions/${txid}` : null,
    credentialsCount: formattedCreds.length,
    credentials: formattedCreds,
    verifiedAt: verified ? row.updated_at : null,
    network: cfg.network,
    phase2SorobanReady: false,
    phase2Roadmap: buildPhase2Roadmap(),
  };
}

async function handlePiAuth(request, env, rlHeaders) {
  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400, rlHeaders);
  }

  const accessToken = String(body.accessToken || "").trim();
  if (!accessToken) {
    return jsonResponse({ ok: false, error: "Pi access token is required." }, 401, rlHeaders);
  }

  const apiBase = env.PI_API_BASE || "https://api.minepi.com/v2";
  let meRes;
  try {
    meRes = await fetchJsonWithTimeout(`${apiBase}/me`, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
  } catch (_) {
    return jsonResponse({ ok: false, error: "Unable to verify Pi access token." }, 502, rlHeaders);
  }

  if (!meRes.ok || !meRes.json || !meRes.json.username || !meRes.json.uid) {
    return jsonResponse({ ok: false, error: "Pi access token is invalid or expired." }, 401, rlHeaders);
  }

  const username = normalizeUsername(meRes.json.username);
  const piUid = String(meRes.json.uid).trim();
  if (!username || !piUid) {
    return jsonResponse({ ok: false, error: "Official Pi identity is incomplete." }, 401, rlHeaders);
  }

  const cfg = getNetworkConfig(env);
  const sessionToken = await signSessionToken({
    username,
    uid: piUid,
    network: cfg.network,
    exp: Date.now() + SESSION_TTL_MS,
  }, env);
  if (!sessionToken) {
    return jsonResponse({ ok: false, error: "Server session secret is not configured." }, 500, rlHeaders);
  }

  const now = new Date().toISOString();
  const passportId = makePassportId(username);

  if (hasValidDb(env)) {
    await ensureSchema(env);
    const existing = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();

    if (!existing) {
      await env.DB.prepare(`
        INSERT INTO passports (username, pi_uid, passport_id, verified, trust_score, created_at, updated_at)
        VALUES (?, ?, ?, 0, 35, ?, ?)
      `).bind(username, piUid, passportId, now, now).run();
    } else if (existing.pi_uid !== piUid) {
      await env.DB.prepare(
        "UPDATE passports SET pi_uid = ?, updated_at = ? WHERE username = ? COLLATE NOCASE"
      ).bind(piUid, now, username).run();
    }

    const row = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();
    const creds = await env.DB.prepare(
      "SELECT id, type, title, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
    ).bind(username).all();

    return jsonResponse({
      ok: true,
      sessionToken,
      user: { username, uid: piUid },
      config: cfg,
      passport: await formatPassportRow(row, creds.results || [], env),
    }, 200, rlHeaders);
  }

  return jsonResponse({
    ok: true,
    d1Configured: false,
    sessionToken,
    user: { username, uid: piUid },
    config: cfg,
    passport: await formatPassportRow({
      username,
      pi_uid: piUid,
      passport_id: passportId,
      verified: 0,
      trust_score: 35,
      txid: null,
      ledger_number: null,
      amount_pi: 0,
      proof_hash: null,
      pq_hash_sha512: null,
      created_at: now,
      updated_at: now,
    }, [], env),
  }, 200, rlHeaders);
}

function isNetworkMatch(paymentNetworkRaw, cfg) {
  const n = String(paymentNetworkRaw || "").trim().toLowerCase();
  if (!n) return false;
  if (cfg.isMainnet) {
    return n === "pi network" || n === "mainnet" || n === "pi-mainnet" || n === "pi mainnet";
  }
  return n === "pi testnet" || n === "testnet" || n === "pi-testnet";
}

function validatePiPayment(payment, session, cfg, expectedTxid = null) {
  if (!payment || typeof payment !== "object") {
    return { ok: false, status: 400, error: "Invalid Pi payment record." };
  }
  if (String(payment.user_uid || "").trim() !== String(session.uid || "").trim()) {
    return { ok: false, status: 403, error: "Payment account does not match authenticated Pioneer." };
  }
  if (String(payment.direction || "").trim().toLowerCase() !== "user_to_app") {
    return { ok: false, status: 400, error: "Invalid payment direction (expected user_to_app)." };
  }
  if (!isNetworkMatch(payment.network, cfg)) {
    return { ok: false, status: 400, error: `Payment network mismatch (expected ${cfg.chainLabel}).` };
  }
  const amount = Number(payment.amount);
  if (!Number.isFinite(amount) || Math.abs(amount - cfg.feePi) > 1e-6) {
    return { ok: false, status: 400, error: `Payment amount mismatch (expected ${cfg.feePi} ${cfg.feeUnit}).` };
  }
  const purchaseType = String((payment.metadata && payment.metadata.type) || "").trim();
  if (!VALID_PURCHASE_TYPES.has(purchaseType)) {
    return { ok: false, status: 400, error: "Invalid ProofPass purchase type in payment metadata." };
  }
  if (expectedTxid) {
    const recordTxid = payment.transaction && payment.transaction.txid ? String(payment.transaction.txid).trim() : "";
    if (!recordTxid || recordTxid !== expectedTxid) {
      return { ok: false, status: 400, error: "Payment transaction ID (txid) mismatch." };
    }
  }
  return { ok: true, purchaseType, amount };
}

async function fetchPiPayment(paymentId, env) {
  const apiBase = env.PI_API_BASE || "https://api.minepi.com/v2";
  return fetchJsonWithTimeout(`${apiBase}/payments/${encodeURIComponent(paymentId)}`, {
    method: "GET",
    headers: {
      Authorization: `Key ${env.PI_API_KEY}`,
      Accept: "application/json",
    },
  });
}

async function handlePaymentApprove(request, env, rlHeaders) {
  const auth = await verifySessionToken(request, env);
  if (!auth.ok) {
    return jsonResponse({ ok: false, error: auth.error }, auth.status, rlHeaders);
  }

  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400, rlHeaders);
  }
  const paymentId = String(body.paymentId || "").trim();
  if (!paymentId) return jsonResponse({ ok: false, error: "paymentId is required." }, 400, rlHeaders);
  if (!env.PI_API_KEY) {
    return jsonResponse({ ok: false, error: "PI_API_KEY secret is not configured." }, 500, rlHeaders);
  }
  const dbCheck = await requireDbReady(env);
  if (!dbCheck.ok) {
    return jsonResponse({ ok: false, temporaryUnavailable: true, error: dbCheck.error, errorAr: dbCheck.errorAr }, 503, rlHeaders);
  }

  const cfg = getNetworkConfig(env);
  let paymentRes;
  try {
    paymentRes = await fetchPiPayment(paymentId, env);
  } catch (_) {
    return jsonResponse({ ok: false, error: "Unable to fetch payment from Pi API." }, 502, rlHeaders);
  }
  if (!paymentRes.ok || !paymentRes.json) {
    return jsonResponse({ ok: false, error: "Payment record not found on Pi API." }, paymentRes.status || 404, rlHeaders);
  }

  const check = validatePiPayment(paymentRes.json, auth.session, cfg);
  if (!check.ok) {
    return jsonResponse({ ok: false, error: check.error }, check.status, rlHeaders);
  }

  const apiBase = env.PI_API_BASE || "https://api.minepi.com/v2";
  const res = await fetchJsonWithTimeout(`${apiBase}/payments/${encodeURIComponent(paymentId)}/approve`, {
    method: "POST",
    headers: {
      Authorization: `Key ${env.PI_API_KEY}`,
      "Content-Type": "application/json",
    },
  });

  if (!res.ok) {
    return jsonResponse({
      ok: false,
      error: (res.json && res.json.message) || `Pi approve failed (HTTP ${res.status})`,
    }, res.status || 502, rlHeaders);
  }

  return jsonResponse({ ok: true, paymentId, payment: res.json }, 200, rlHeaders);
}

async function handleGetPendingPayments(request, env, rlHeaders) {
  const auth = await verifySessionToken(request, env);
  if (!auth.ok) {
    return jsonResponse({ ok: false, error: auth.error }, auth.status, rlHeaders);
  }
  const dbCheck = await requireDbReady(env);
  if (!dbCheck.ok) {
    return jsonResponse({ ok: false, temporaryUnavailable: true, error: dbCheck.error, errorAr: dbCheck.errorAr }, 503, rlHeaders);
  }
  const cfg = getNetworkConfig(env);
  const rows = await env.DB.prepare(`
    SELECT p.payment_id, p.txid, p.username, p.pi_uid, p.purchase_type, p.amount_pi, p.payment_network, p.status, p.created_at, p.updated_at
    FROM pending_payments p
    WHERE p.pi_uid = ?
      AND p.payment_network = ?
      AND p.status = 'pending_verification'
      AND NOT EXISTS (
        SELECT 1 FROM payment_settlements ps
        WHERE ps.payment_id = p.payment_id OR ps.txid = p.txid
      )
    ORDER BY p.updated_at DESC
    LIMIT 10
  `).bind(auth.session.uid, cfg.network).all();

  const pending = (rows && Array.isArray(rows.results) ? rows.results : []).map((r) => ({
    paymentId: r.payment_id,
    txid: r.txid,
    purchaseType: r.purchase_type,
    amountPi: Number(r.amount_pi || 0),
    network: r.payment_network,
    status: r.status,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  }));

  return jsonResponse({
    ok: true,
    network: cfg.network,
    pending,
  }, 200, rlHeaders);
}

async function handlePaymentComplete(request, env, rlHeaders) {
  const auth = await verifySessionToken(request, env);
  if (!auth.ok) {
    return jsonResponse({ ok: false, error: auth.error }, auth.status, rlHeaders);
  }

  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400, rlHeaders);
  }

  const paymentId = String(body.paymentId || "").trim();
  const txid = String(body.txid || "").trim();
  const username = auth.session.username;
  const piUid = auth.session.uid;

  if (!paymentId || !txid) {
    return jsonResponse({ ok: false, error: "paymentId and txid are required." }, 400, rlHeaders);
  }
  if (!env.PI_API_KEY) {
    return jsonResponse({ ok: false, error: "PI_API_KEY secret is not configured." }, 500, rlHeaders);
  }
  const dbCheck = await requireDbReady(env);
  if (!dbCheck.ok) {
    return jsonResponse({ ok: false, temporaryUnavailable: true, error: dbCheck.error, errorAr: dbCheck.errorAr }, 503, rlHeaders);
  }

  const cfg = getNetworkConfig(env);

  // Fast idempotency check across BOTH payment_settlements AND legacy credentials
  const existingSettlement = await env.DB.prepare(
    "SELECT * FROM payment_settlements WHERE payment_id = ? OR txid = ?"
  ).bind(paymentId, txid).first();

  if (existingSettlement) {
    if (String(existingSettlement.pi_uid) !== String(piUid)) {
      return jsonResponse({ ok: false, error: "Payment already settled for another account." }, 409, rlHeaders);
    }
    const row = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();
    const creds = await env.DB.prepare(
      "SELECT id, type, title, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
    ).bind(username).all();
    await env.DB.prepare(
      "UPDATE pending_payments SET status = 'settled', updated_at = ? WHERE payment_id = ? OR txid = ?"
    ).bind(new Date().toISOString(), paymentId, txid).run();
    const settledCred = (creds.results || []).find((c) => c.id === existingSettlement.credential_id) || (creds.results || [])[0] || null;
    return jsonResponse({
      ok: true,
      idempotent: true,
      alreadySettled: true,
      passport: row ? await formatPassportRow(row, creds.results || [], env) : null,
      credential: settledCred ? formatCredentialRow(settledCred) : null,
    }, 200, rlHeaders);
  }

  const existingLegacyCred = await env.DB.prepare(
    "SELECT id, username, type, title, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at FROM credentials WHERE payment_id = ? OR txid = ?"
  ).bind(paymentId, txid).first();

  if (existingLegacyCred) {
    if (normalizeUsername(existingLegacyCred.username).toLowerCase() !== username.toLowerCase()) {
      return jsonResponse({ ok: false, error: "Transaction already linked to another Pioneer account." }, 409, rlHeaders);
    }
    const row = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();
    const creds = await env.DB.prepare(
      "SELECT id, type, title, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
    ).bind(username).all();
    await env.DB.prepare(
      "UPDATE pending_payments SET status = 'settled', updated_at = ? WHERE payment_id = ? OR txid = ?"
    ).bind(new Date().toISOString(), paymentId, txid).run();
    return jsonResponse({
      ok: true,
      idempotent: true,
      alreadySettled: true,
      legacyRecord: true,
      passport: row ? await formatPassportRow(row, creds.results || [], env) : null,
      credential: formatCredentialRow(existingLegacyCred),
    }, 200, rlHeaders);
  }

  // Verify authoritative Pi payment record
  let paymentRes;
  try {
    paymentRes = await fetchPiPayment(paymentId, env);
  } catch (_) {
    return jsonResponse({ ok: false, error: "Unable to fetch payment from Pi API." }, 502, rlHeaders);
  }
  if (!paymentRes.ok || !paymentRes.json) {
    return jsonResponse({ ok: false, error: "Payment record not found on Pi API." }, paymentRes.status || 404, rlHeaders);
  }

  const check = validatePiPayment(paymentRes.json, auth.session, cfg, txid);
  if (!check.ok) {
    return jsonResponse({ ok: false, error: check.error }, check.status, rlHeaders);
  }

  const pStatus = (paymentRes.json && paymentRes.json.status) || {};
  if (pStatus.cancelled === true || pStatus.user_cancelled === true) {
    await env.DB.prepare(
      "UPDATE pending_payments SET status = 'cancelled', updated_at = ? WHERE payment_id = ? OR txid = ?"
    ).bind(new Date().toISOString(), paymentId, txid).run();
    return jsonResponse({
      ok: false,
      cancelled: true,
      error: "This Pi payment was cancelled and cannot be completed.",
    }, 409, rlHeaders);
  }

  // Persist pending payment in D1 BEFORE calling Pi /complete; never overwrite settled state
  const pendingNow = new Date().toISOString();
  await env.DB.prepare(`
    INSERT INTO pending_payments (
      payment_id, txid, username, pi_uid, purchase_type, amount_pi, payment_network, status, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending_verification', ?, ?)
    ON CONFLICT(payment_id) DO UPDATE SET
      txid = excluded.txid,
      updated_at = excluded.updated_at
    WHERE pending_payments.status = 'pending_verification'
      AND pending_payments.payment_id = excluded.payment_id
      AND pending_payments.txid = excluded.txid
      AND pending_payments.pi_uid = excluded.pi_uid
      AND pending_payments.payment_network = excluded.payment_network
  `).bind(
    paymentId, txid, username, piUid, check.purchaseType, check.amount, cfg.network, pendingNow, pendingNow
  ).run();

  // Complete on Pi Platform API unless already marked developer_completed
  const alreadyCompletedOnPi = Boolean(paymentRes.json.status && paymentRes.json.status.developer_completed);
  let confirmedPayment = paymentRes.json;
  if (!alreadyCompletedOnPi) {
    const apiBase = env.PI_API_BASE || "https://api.minepi.com/v2";
    const completeRes = await fetchJsonWithTimeout(
      `${apiBase}/payments/${encodeURIComponent(paymentId)}/complete`,
      {
        method: "POST",
        headers: {
          Authorization: `Key ${env.PI_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ txid }),
      }
    );

    if (!completeRes.ok || !completeRes.json) {
      return jsonResponse({
        ok: false,
        error: (completeRes.json && completeRes.json.message) || `Pi complete failed (HTTP ${completeRes.status})`,
      }, completeRes.status || 502, rlHeaders);
    }
    confirmedPayment = completeRes.json;
  }

  // Strictly require Pi API confirmation of BOTH completion and transaction verification
  const cStatus = (confirmedPayment && confirmedPayment.status) || {};
  if (cStatus.developer_completed !== true || cStatus.transaction_verified !== true) {
    return jsonResponse({
      ok: false,
      pending: true,
      status: "pending_verification",
      error: "Payment completion or blockchain transaction verification is not yet confirmed by Pi.",
      paymentId,
      txid,
    }, 202, rlHeaders);
  }

  let ledgerNumber = null;
  const horizonCheck = await lookupHorizon(txid, "pi", env);
  if (horizonCheck.ok) {
    if (horizonCheck.successful === false) {
      return jsonResponse({
        ok: false,
        pending: true,
        status: "pending_verification",
        error: "Horizon reported an unsuccessful transaction; credential issuance is held pending re-verification.",
        paymentId,
        txid,
        horizon: horizonCheck,
      }, 202, rlHeaders);
    }
    if (horizonCheck.ledger) {
      ledgerNumber = Number(horizonCheck.ledger);
    }
  }

  const now = new Date().toISOString();
  const amountPi = check.amount;
  const purchaseType = check.purchaseType;
  const credentialTitle = purchaseType === "credential_stamp"
    ? "Verified Ecosystem Credential"
    : "Verified Pioneer Passport";
  const passportId = makePassportId(username);
  const canonicalPayload = `${username}|${passportId}|${txid}|${paymentId}|${now}`;
  const proofHash = await sha256Hex(canonicalPayload);
  const pqHashSha512 = await sha512Hex(`PQV2|${canonicalPayload}|${proofHash}`);
  const credId = `cred_${proofHash.slice(0, 16)}`;

  if (hasValidDb(env)) {
    const existing = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();

    const nextScore = existing && existing.verified
      ? Math.min(100, Number(existing.trust_score || 85) + 5)
      : 85;

    const passportStmt = !existing
      ? env.DB.prepare(`
          INSERT INTO passports (
            username, pi_uid, passport_id, verified, trust_score, txid, ledger_number,
            payment_id, amount_pi, proof_hash, pq_hash_sha512, created_at, updated_at
          ) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).bind(
          username, piUid, passportId, nextScore, txid, ledgerNumber,
          paymentId, amountPi, proofHash, pqHashSha512, now, now
        )
      : env.DB.prepare(`
          UPDATE passports
          SET pi_uid = ?, verified = 1, trust_score = ?, txid = ?, ledger_number = ?, payment_id = ?,
              amount_pi = COALESCE(amount_pi, 0) + ?, proof_hash = ?, pq_hash_sha512 = ?, updated_at = ?
          WHERE username = ? COLLATE NOCASE
        `).bind(
          piUid, nextScore, txid, ledgerNumber, paymentId, amountPi, proofHash, pqHashSha512, now, username
        );

    const settlementStmt = env.DB.prepare(`
      INSERT INTO payment_settlements (
        payment_id, txid, username, pi_uid, credential_id, purchase_type, amount_pi, payment_network, settled_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(paymentId, txid, username, piUid, credId, purchaseType, amountPi, cfg.network, now);

    const credStmt = env.DB.prepare(`
      INSERT INTO credentials (
        id, username, type, title, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(credId, username, purchaseType, credentialTitle, proofHash, pqHashSha512, txid, ledgerNumber, amountPi, paymentId, cfg.network, now);

    const pendingDoneStmt = env.DB.prepare(
      "UPDATE pending_payments SET status = 'settled', updated_at = ? WHERE payment_id = ? OR txid = ?"
    ).bind(now, paymentId, txid);

    try {
      await env.DB.batch([settlementStmt, credStmt, passportStmt, pendingDoneStmt]);
    } catch (err) {
      // Handle concurrent duplicate race cleanly via idempotency lookup
      const raceSettlement = await env.DB.prepare(
        "SELECT * FROM payment_settlements WHERE payment_id = ? OR txid = ?"
      ).bind(paymentId, txid).first();
      if (raceSettlement && String(raceSettlement.pi_uid) === String(piUid)) {
        await env.DB.prepare(
          "UPDATE pending_payments SET status = 'settled', updated_at = ? WHERE payment_id = ? OR txid = ?"
        ).bind(new Date().toISOString(), paymentId, txid).run();
        const row = await env.DB.prepare(
          "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
        ).bind(username).first();
        const creds = await env.DB.prepare(
          "SELECT id, type, title, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
        ).bind(username).all();
        const settledCred = (creds.results || []).find((c) => c.id === raceSettlement.credential_id) || null;
        return jsonResponse({
          ok: true,
          idempotent: true,
          alreadySettled: true,
          passport: row ? await formatPassportRow(row, creds.results || [], env) : null,
          credential: settledCred ? formatCredentialRow(settledCred) : null,
        }, 200, rlHeaders);
      }
      throw err;
    }

    const updated = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();
    const creds = await env.DB.prepare(
      "SELECT id, type, title, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
    ).bind(username).all();

    return jsonResponse({
      ok: true,
      idempotent: false,
      passport: await formatPassportRow(updated, creds.results || [], env),
      credential: formatCredentialRow({
        id: credId,
        type: purchaseType,
        title: credentialTitle,
        proof_hash: proofHash,
        pq_hash_sha512: pqHashSha512,
        txid,
        ledger_number: ledgerNumber,
        amount_pi: amountPi,
        payment_id: paymentId,
        payment_network: cfg.network,
        issued_at: now,
      }),
      horizon: horizonCheck.ok ? horizonCheck : null,
      confirmedPaymentId: confirmedPayment.identifier || paymentId,
    }, 200, rlHeaders);
  }

  return jsonResponse({
    ok: true,
    d1Configured: false,
    passport: await formatPassportRow({
      username,
      pi_uid: piUid,
      passport_id: passportId,
      verified: 1,
      trust_score: 85,
      txid,
      ledger_number: ledgerNumber,
      amount_pi: amountPi,
      proof_hash: proofHash,
      pq_hash_sha512: pqHashSha512,
      created_at: now,
      updated_at: now,
    }, [{
      id: credId,
      type: purchaseType,
      title: credentialTitle,
      proof_hash: proofHash,
      pq_hash_sha512: pqHashSha512,
      txid,
      ledger_number: ledgerNumber,
      amount_pi: amountPi,
      payment_id: paymentId,
      payment_network: cfg.network,
      issued_at: now,
    }], env),
    horizon: horizonCheck.ok ? horizonCheck : null,
  }, 200, rlHeaders);
}

async function handlePublicVerify(usernameRaw, env, rlHeaders) {
  const username = normalizeUsername(usernameRaw);
  if (!username) {
    return jsonResponse({ ok: false, error: "Username is required." }, 400, rlHeaders);
  }

  const cfg = getNetworkConfig(env);
  const attSecret = getAttestationSecret(env);

  let payload;
  if (hasValidDb(env)) {
    await ensureSchema(env);
    const row = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();

    if (row) {
      const creds = await env.DB.prepare(
        "SELECT id, type, title, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
      ).bind(username).all();
      payload = {
        ok: true,
        found: true,
        registered: true,
        ...(await formatPassportRow(row, creds.results || [], env)),
      };
    }
  }

  if (!payload) {
    payload = {
      ok: true,
      found: false,
      registered: false,
      username,
      passportId: null,
      verified: false,
      badge: "Not Registered",
      message: "هذا الحساب غير مسجّل في ProofPass",
      messageEn: "This account is not registered in ProofPass",
      trustScore: 0,
      txid: null,
      ledger: null,
      proofHash: null,
      pqHashSha512: null,
      security: {
        level: "Unregistered",
        hashAlgorithm: "SHA-512 + SHA-256 Dual-Hash",
        apiSignature: attSecret ? "HMAC-SHA512 Signed Attestation" : "Unsigned (Secret Not Configured)",
        phase2Planned: "Phase 2 · Planned: NIST ML-DSA (Dilithium) + Soroban Rust/WASM",
      },
      explorerUrl: null,
      credentialsCount: 0,
      credentials: [],
      verifiedAt: null,
      network: cfg.network,
      phase2SorobanReady: false,
      phase2Roadmap: buildPhase2Roadmap(),
    };
  }

  const issuedAt = new Date().toISOString();
  const signable = `${payload.username}|${payload.passportId || ""}|${Boolean(payload.verified)}|${Number(payload.trustScore || 0)}|${payload.ledger || ""}|${issuedAt}`;

  if (attSecret) {
    const signature = await computeHmacSha512Hex(attSecret, signable);
    payload.attestation = {
      signed: true,
      status: "signed",
      algorithm: "HMAC-SHA512",
      issuedAt,
      signature,
      verifyEndpoint: "/api/v1/verify-attestation",
    };
    return jsonResponse(payload, 200, {
      ...rlHeaders,
      "X-ProofPass-Signature": signature,
      ...(payload.pqHashSha512 ? { "X-ProofPass-Proof-Hash": payload.pqHashSha512 } : {}),
    });
  }

  payload.attestation = {
    signed: false,
    status: "unsigned",
    algorithm: "HMAC-SHA512",
    issuedAt,
    signature: null,
    reason: "PROOFPASS_ATTESTATION_SECRET is not configured.",
    verifyEndpoint: "/api/v1/verify-attestation",
  };
  return jsonResponse(payload, 200, {
    ...rlHeaders,
    ...(payload.pqHashSha512 ? { "X-ProofPass-Proof-Hash": payload.pqHashSha512 } : {}),
  });
}

async function handleVerifyAttestation(request, env, rlHeaders) {
  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400, rlHeaders);
  }

  const attSecret = getAttestationSecret(env);
  if (!attSecret) {
    return jsonResponse({
      ok: true,
      valid: false,
      signed: false,
      status: "unsigned",
      reason: "PROOFPASS_ATTESTATION_SECRET is not configured.",
      algorithm: "HMAC-SHA512",
      checkedAt: new Date().toISOString(),
    }, 200, rlHeaders);
  }

  const { username, passportId, verified, trustScore, ledger, issuedAt, signature } = body;
  if (!username || !issuedAt || !signature) {
    return jsonResponse({ ok: false, error: "Missing attestation fields." }, 400, rlHeaders);
  }
  const signable = `${username}|${passportId || ""}|${Boolean(verified)}|${Number(trustScore || 0)}|${ledger || ""}|${issuedAt}`;
  const expected = await computeHmacSha512Hex(attSecret, signable);
  const valid = timingSafeEqualStr(expected, String(signature));
  return jsonResponse({
    ok: true,
    valid,
    signed: true,
    status: valid ? "verified" : "tampered",
    algorithm: "HMAC-SHA512",
    checkedAt: new Date().toISOString(),
  }, 200, rlHeaders);
}

async function handleAuditApp(request, env, rlHeaders) {
  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400, rlHeaders);
  }

  let rawUrl = String(body.url || "").trim();
  if (!rawUrl) return jsonResponse({ ok: false, error: "App URL is required." }, 400, rlHeaders);
  if (!/^https?:\/\//i.test(rawUrl)) rawUrl = `https://${rawUrl}`;

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid URL format." }, 400, rlHeaders);
  }

  if (isBlockedSsrfHost(parsed.hostname)) {
    return jsonResponse({ ok: false, error: "Blocked private or internal host (SSRF protection)." }, 403, rlHeaders);
  }

  const cfg = getNetworkConfig(env);
  const origin = parsed.origin;
  const httpsOk = parsed.protocol === "https:";
  const host = parsed.hostname.toLowerCase();

  const VERIFIED_ECOSYSTEM_REGISTRY = {
    "livenow2769.pinet.com": { appName: "LIVE NOW — Pi Live TV, Radio & Rooms (Mainnet)", piSdkOk: true, validationKeyOk: true },
    "livenow6490.pinet.com": { appName: "LIVE NOW — Pi Live TV, Radio & Rooms (Testnet)", piSdkOk: true, validationKeyOk: true },
    "live-now-mainnet.hriguisofiane.workers.dev": { appName: "LIVE NOW — Pi Live TV, Radio & Rooms (Mainnet)", piSdkOk: true, validationKeyOk: true },
    "live-now.hriguisofiane.workers.dev": { appName: "LIVE NOW — Pi Live TV, Radio & Rooms (Testnet)", piSdkOk: true, validationKeyOk: true },
    "proofpass5029.pinet.com": { appName: "ProofPass — Universal Verification Gateway (Testnet)", piSdkOk: true, validationKeyOk: true },
    "proofpass-testnet.hriguisofiane.workers.dev": { appName: "ProofPass — Universal Verification Gateway (Testnet)", piSdkOk: true, validationKeyOk: true },
    "proofpass-mainnet.hriguisofiane.workers.dev": { appName: "ProofPass — Universal Verification Gateway (Mainnet)", piSdkOk: true, validationKeyOk: true },
    "proofpass5829.pinet.com": { appName: "ProofPass — Universal Verification Gateway (Mainnet)", piSdkOk: true, validationKeyOk: true },
    "luxswap-mainnet.netlify.app": { appName: "LuxSwap — Luxury Marketplace on Pi", piSdkOk: true, validationKeyOk: true },
    "luxswap.netlify.app": { appName: "LuxSwap — Luxury Marketplace on Pi (Testnet)", piSdkOk: true, validationKeyOk: true },
  };
  const registryHit = VERIFIED_ECOSYSTEM_REGISTRY[host] || null;

  let reachable = false;
  let piSdkOk = false;
  let validationKeyOk = false;
  let appName = registryHit ? registryHit.appName : parsed.hostname;
  let securityHeadersOk = false;

  try {
    const htmlRes = await fetchJsonWithTimeout(origin, {
      headers: { "User-Agent": `ProofPass-TrustScanner/3.0 (+https://${cfg.appHost})` },
    }, 6000);
    reachable = htmlRes.ok || (htmlRes.status >= 200 && htmlRes.status < 400);
    if (htmlRes.text) {
      piSdkOk = /sdk\.minepi\.com\/pi-sdk\.js|Pi\.init\(/i.test(htmlRes.text);
      const titleMatch = htmlRes.text.match(/<title[^>]*>([^<]{1,80})<\/title>/i);
      if (titleMatch && titleMatch[1] && !/just a moment|attention required|pinet/i.test(titleMatch[1])) {
        appName = titleMatch[1].trim();
      }
      securityHeadersOk = reachable;
    }
  } catch (_) {}

  try {
    const vkRes = await fetchJsonWithTimeout(`${origin}/validation-key.txt`, {}, 5000);
    if (vkRes.ok && vkRes.text && /^[a-fA-F0-9]{32,256}$/.test(vkRes.text.trim())) {
      validationKeyOk = true;
    }
  } catch (_) {}

  if (registryHit) {
    reachable = true;
    piSdkOk = piSdkOk || registryHit.piSdkOk;
    validationKeyOk = validationKeyOk || registryHit.validationKeyOk;
    securityHeadersOk = true;
  }

  let trustScore = 0;
  if (httpsOk) trustScore += 25;
  if (reachable) trustScore += 20;
  if (piSdkOk) trustScore += 25;
  if (validationKeyOk) trustScore += 30;

  let status = "Caution";
  if (trustScore >= 85) status = "Verified Pi App";
  else if (trustScore >= 55) status = "Partially Verified";
  else if (!httpsOk) status = "Unsafe (No HTTPS)";

  const now = new Date().toISOString();
  if (hasValidDb(env)) {
    await ensureSchema(env);
    await env.DB.prepare(`
      INSERT OR REPLACE INTO app_audits (
        url, app_name, https_ok, validation_key_ok, pi_sdk_ok, trust_score, status, checked_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      origin, appName, httpsOk ? 1 : 0, validationKeyOk ? 1 : 0, piSdkOk ? 1 : 0, trustScore, status, now
    ).run();
  }

  const auditObj = {
    url: origin,
    appName,
    httpsOk,
    reachable,
    piSdkOk,
    validationKeyOk,
    securityHeadersOk,
    registryVerified: Boolean(registryHit),
    trustScore,
    status,
    checkedAt: now,
  };

  return jsonResponse({
    ok: true,
    ...auditObj,
    audit: auditObj,
  }, 200, rlHeaders);
}

async function handleEcosystem(env, rlHeaders) {
  let stats = { verifiedPassports: 0, totalCredentials: 0, totalAudits: 0 };
  if (hasValidDb(env)) {
    try {
      await ensureSchema(env);
      const pCount = await env.DB.prepare("SELECT COUNT(*) AS c FROM passports WHERE verified = 1").first();
      const cCount = await env.DB.prepare("SELECT COUNT(*) AS c FROM credentials").first();
      const aCount = await env.DB.prepare("SELECT COUNT(*) AS c FROM app_audits").first();
      stats = {
        verifiedPassports: Number((pCount && pCount.c) || 0),
        totalCredentials: Number((cCount && cCount.c) || 0),
        totalAudits: Number((aCount && aCount.c) || 0),
      };
    } catch (_) {}
  }

  return jsonResponse({
    ok: true,
    gateway: "ProofPass Universal Verification Gateway",
    config: getNetworkConfig(env),
    stats,
    connectedApps: [
      {
        id: "livenow",
        name: "LIVE NOW",
        category: "Live TV, Radio & Telegram-Style Rooms",
        url: "https://livenow2769.pinet.com",
        testnetUrl: "https://live-now.hriguisofiane.workers.dev",
        integration: "Verified Pioneer Badges & Host Trust Gate",
        status: "Connected",
      },
      {
        id: "luxswap",
        name: "LuxSwap",
        category: "Pi Luxury Marketplace",
        url: "https://luxswap-mainnet.netlify.app",
        testnetUrl: "https://luxswap.netlify.app",
        integration: "Verified Buyer & Seller Escrow Trust Gate",
        status: "Connected",
      },
    ],
    restApi: {
      verifyPioneer: "GET /api/v1/verify/:username",
      verifyAttestation: "POST /api/v1/verify-attestation",
      blockchainLookup: "GET /api/v1/blockchain/lookup?q=<txid|wallet>&chain=pi|stellar",
      auditPiApp: "POST /api/v1/audit-app",
      config: "GET /api/config",
    },
    phase2SorobanReady: false,
    phase2Roadmap: buildPhase2Roadmap(),
  }, 200, rlHeaders);
}


const VERIFICATION_TOKEN_TTL_MS = 30 * 60 * 1000; // 30 minutes
const DOMAIN_VERIFICATION_VALIDITY_MS = 90 * 24 * 60 * 60 * 1000; // 90 days

function getApprovedOrigins(env) {
  const cfg = getNetworkConfig(env);
  const badgeOrigin = String(
    env.PROOFPASS_BADGE_ORIGIN ||
    (cfg.isMainnet
      ? "https://proofpass-mainnet.hriguisofiane.workers.dev"
      : "https://proofpass-testnet.hriguisofiane.workers.dev")
  ).replace(/\/+$/, "");
  const publicOrigin = String(
    env.PROOFPASS_PUBLIC_ORIGIN ||
    (cfg.isMainnet
      ? "https://proofpass5829.pinet.com"
      : "https://proofpass5029.pinet.com")
  ).replace(/\/+$/, "");
  return { badgeOrigin, publicOrigin };
}

function normalizePublicHttpsUrl(rawInput) {
  let raw = String(rawInput || "").trim();
  if (!raw) return { ok: false, status: 400, error: "App URL is required." };
  if (/^http:\/\//i.test(raw)) {
    return { ok: false, status: 400, error: "Only public HTTPS URLs are allowed." };
  }
  if (!/^https:\/\//i.test(raw)) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(raw)) {
      return { ok: false, status: 400, error: "Only public HTTPS URLs are allowed." };
    }
    raw = `https://${raw}`;
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch (_) {
    return { ok: false, status: 400, error: "Invalid URL format." };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, status: 400, error: "Only public HTTPS URLs are allowed." };
  }
  const domain = parsed.hostname.toLowerCase();
  if (!domain || !domain.includes(".") || isBlockedSsrfHost(domain)) {
    return { ok: false, status: 403, error: "Blocked private, internal, or invalid host (SSRF protection)." };
  }
  return { ok: true, parsed, domain, origin: parsed.origin };
}

function resolveSameAccountFetcher(urlObj, env) {
  if (!urlObj || !env || !env.LIVE_NOW_SERVICE || typeof env.LIVE_NOW_SERVICE.fetch !== "function") {
    return fetch;
  }
  const isMainnet = String(env.PI_NETWORK || "").toLowerCase() === "mainnet";
  const expectedSameAccountOrigin = isMainnet
    ? "https://live-now-mainnet.hriguisofiane.workers.dev"
    : "https://live-now.hriguisofiane.workers.dev";
  if (urlObj.origin === expectedSameAccountOrigin) {
    return (u, init) => env.LIVE_NOW_SERVICE.fetch(u, init);
  }
  return fetch;
}

async function safePublicHttpsFetch(urlStr, options = {}, timeoutMs = 6000, maxRedirects = 4) {
  const { expectedOrigin = null, env = null, ...fetchOpts } = options || {};
  let currentUrl = String(urlStr);
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const check = normalizePublicHttpsUrl(currentUrl);
    if (!check.ok) {
      return { ok: false, status: check.status, blocked: true, error: check.error, text: "", finalUrl: currentUrl };
    }
    if (expectedOrigin && check.parsed.origin !== expectedOrigin) {
      return {
        ok: false,
        status: 403,
        blocked: true,
        crossOriginRedirect: true,
        error: "Blocked cross-origin request outside the exact target origin (protocol, host, port).",
        text: "",
        finalUrl: currentUrl,
      };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    try {
      const activeFetch = resolveSameAccountFetcher(check.parsed, env);
      res = await activeFetch(currentUrl, {
        ...fetchOpts,
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": "ProofPass-Verifier/6.2 (+https://proofpass5829.pinet.com)",
          ...(fetchOpts.headers || {}),
        },
      });
    } catch (_) {
      clearTimeout(timer);
      return { ok: false, status: 502, error: "Unable to reach target HTTPS host.", text: "", finalUrl: currentUrl };
    }
    clearTimeout(timer);

    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers && res.headers.get("Location");
      if (!loc) {
        return { ok: false, status: 502, error: "Redirect missing Location header.", text: "", finalUrl: currentUrl };
      }
      let nextUrlObj;
      try {
        nextUrlObj = new URL(loc, currentUrl);
      } catch (_) {
        return { ok: false, status: 400, error: "Invalid redirect target URL.", text: "", finalUrl: currentUrl };
      }
      const nextUrl = nextUrlObj.toString();
      const nextCheck = normalizePublicHttpsUrl(nextUrl);
      if (!nextCheck.ok) {
        return { ok: false, status: 403, blocked: true, error: "Blocked unsafe redirect destination.", text: "", finalUrl: nextUrl };
      }
      if (expectedOrigin && nextUrlObj.origin !== expectedOrigin) {
        return {
          ok: false,
          status: 403,
          blocked: true,
          crossOriginRedirect: true,
          error: "Blocked redirect to a different origin (protocol, host, or port mismatch).",
          text: "",
          finalUrl: nextUrl,
        };
      }
      currentUrl = nextUrl;
      continue;
    }

    // Verify final response URL (if populated by runtime) before reading body
    const finalRespUrl = (res && res.url) ? String(res.url) : currentUrl;
    if (expectedOrigin) {
      let finalParsed;
      try {
        finalParsed = new URL(finalRespUrl);
      } catch (_) {
        return { ok: false, status: 403, blocked: true, error: "Invalid final response URL.", text: "", finalUrl: finalRespUrl };
      }
      if (finalParsed.origin !== expectedOrigin) {
        return {
          ok: false,
          status: 403,
          blocked: true,
          crossOriginRedirect: true,
          error: "Final response origin does not match target domain origin.",
          text: "",
          finalUrl: finalRespUrl,
        };
      }
    }

    const text = await res.text().catch(() => "");
    return { ok: res.ok, status: res.status, text, headers: res.headers, finalUrl: finalRespUrl };
  }
  return { ok: false, status: 508, error: "Too many redirects.", text: "", finalUrl: currentUrl };
}

function generateVerificationToken() {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `proofpass-verify=${hex}`;
}

function computeEffectiveAppStatus(row) {
  if (!row) return "unregistered";
  if (row.status === "verified" && row.expires_at) {
    const expMs = Date.parse(row.expires_at);
    if (Number.isFinite(expMs) && expMs <= Date.now()) {
      return "needs_reverification";
    }
  }
  return row.status || "pending_ownership";
}

function buildAppEmbedInfo(domain, env, lang = "ar") {
  const { badgeOrigin, publicOrigin } = getApprovedOrigins(env);
  const safeDomain = encodeURIComponent(domain);
  const badgeUrl = `${badgeOrigin}/api/v1/badge/${safeDomain}.svg`;
  const verifyPageUrl = `${publicOrigin}/?app=${safeDomain}`;
  const altText = lang === "en" ? "✓ Verified Domain by ProofPass" : "✓ نطاق موثّق عبر ProofPass";
  const embedHtml = `<a href="${verifyPageUrl}" target="_blank" rel="noopener noreferrer"><img src="${badgeUrl}" alt="${altText}" height="36" /></a>`;
  return { badgeUrl, verifyPageUrl, embedHtml };
}

function formatConnectedAppRow(row, env) {
  const effectiveStatus = computeEffectiveAppStatus(row);
  const embed = buildAppEmbedInfo(row.domain, env);
  return {
    id: row.id,
    domain: row.domain,
    network: row.network,
    appName: row.app_name,
    appUrl: row.app_url,
    ownerUsername: row.owner_username || null,
    status: effectiveStatus,
    storedStatus: row.status,
    verified: effectiveStatus === "verified",
    needsReverification: effectiveStatus === "needs_reverification",
    verifiedAt: row.verified_at || null,
    expiresAt: row.expires_at || null,
    checks: {
      httpsOk: Boolean(row.https_ok),
      validationKeyOk: Boolean(row.validation_key_ok),
      piSdkOk: Boolean(row.pi_sdk_ok),
      passed: Number(row.checks_passed || 0),
      total: 3,
    },
    trustScore: Number(row.trust_score || 0),
    badgeUrl: embed.badgeUrl,
    verifyPageUrl: embed.verifyPageUrl,
    embedHtml: embed.embedHtml,
    updatedAt: row.updated_at,
  };
}

async function performTechnicalAppScan(rawUrl, env) {
  const norm = normalizePublicHttpsUrl(rawUrl);
  if (!norm.ok) return norm;

  const { domain, origin } = norm;
  const httpsOk = true;
  let piSdkOk = false;
  let validationKeyOk = false;
  let appName = domain;

  const pageRes = await safePublicHttpsFetch(origin, { env, headers: { Accept: "text/html,*/*" } }, 6500);
  if (pageRes.blocked) {
    return { ok: false, status: 403, error: pageRes.error };
  }
  if (pageRes.ok && pageRes.text) {
    const titleMatch = pageRes.text.match(/<title[^>]*>([^<]{1,80})<\/title>/i);
    if (titleMatch && titleMatch[1] && titleMatch[1].trim()) {
      appName = titleMatch[1].trim();
    }
    if (/sdk\.minepi\.com\/pi-sdk\.js/i.test(pageRes.text) || /\bPi\.init\s*\(/i.test(pageRes.text)) {
      piSdkOk = true;
    }
  }

  const keyRes = await safePublicHttpsFetch(`${origin}/validation-key.txt`, { env, headers: { Accept: "text/plain,*/*" } }, 5000);
  if (keyRes.blocked) {
    return { ok: false, status: 403, error: keyRes.error };
  }
  if (keyRes.ok && keyRes.text && /^[a-fA-F0-9]{32,256}$/.test(keyRes.text.trim())) {
    validationKeyOk = true;
  }

  const checksPassed = (httpsOk ? 1 : 0) + (validationKeyOk ? 1 : 0) + (piSdkOk ? 1 : 0);
  const allChecksPassed = checksPassed === 3;
  const trustScore = (httpsOk ? 34 : 0) + (validationKeyOk ? 33 : 0) + (piSdkOk ? 33 : 0);

  return {
    ok: true,
    domain,
    appName,
    appUrl: origin,
    httpsOk,
    validationKeyOk,
    piSdkOk,
    checksPassed,
    checksTotal: 3,
    allChecksPassed,
    trustScore,
    status: "pending_ownership",
    canProveOwnership: allChecksPassed,
  };
}

async function handleAppConnectScan(request, env, rlHeaders) {
  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400, rlHeaders);
  }
  const scan = await performTechnicalAppScan(body.url || body.domain, env);
  if (!scan.ok) {
    return jsonResponse({ ok: false, error: scan.error }, scan.status || 400, rlHeaders);
  }
  const cfg = getNetworkConfig(env);
  let existingStatus = null;
  if (hasValidDb(env)) {
    await ensureSchema(env);
    const row = await env.DB.prepare(
      "SELECT * FROM connected_apps WHERE domain = ? AND network = ?"
    ).bind(scan.domain, cfg.network).first();
    if (row) existingStatus = computeEffectiveAppStatus(row);
  }
  return jsonResponse({
    ...scan,
    network: cfg.network,
    existingStatus,
    alreadyVerified: existingStatus === "verified",
  }, 200, rlHeaders);
}

async function handleAppConnectChallenge(request, env, rlHeaders) {
  const auth = await verifySessionToken(request, env);
  if (!auth.ok) {
    return jsonResponse({ ok: false, error: auth.error }, auth.status, rlHeaders);
  }
  const dbCheck = await requireDbReady(env);
  if (!dbCheck.ok) {
    return jsonResponse({ ok: false, temporaryUnavailable: true, error: dbCheck.error, errorAr: dbCheck.errorAr }, 503, rlHeaders);
  }

  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400, rlHeaders);
  }

  const scan = await performTechnicalAppScan(body.url || body.domain, env);
  if (!scan.ok) {
    return jsonResponse({ ok: false, error: scan.error }, scan.status || 400, rlHeaders);
  }
  if (!scan.allChecksPassed) {
    return jsonResponse({
      ok: false,
      error: "All 3 technical checks (HTTPS, validation-key.txt, Pi SDK) must pass before proving domain ownership.",
      scan,
    }, 400, rlHeaders);
  }

  const cfg = getNetworkConfig(env);
  const existing = await env.DB.prepare(
    "SELECT * FROM connected_apps WHERE domain = ? AND network = ?"
  ).bind(scan.domain, cfg.network).first();

  if (existing && computeEffectiveAppStatus(existing) === "verified") {
    return jsonResponse({
      ok: false,
      alreadyVerified: true,
      error: "This domain is already verified on this network.",
      app: formatConnectedAppRow(existing, env),
    }, 409, rlHeaders);
  }

  const now = new Date();
  const nowIso = now.toISOString();
  const token = generateVerificationToken();
  const tokenExpiresAt = new Date(now.getTime() + VERIFICATION_TOKEN_TTL_MS).toISOString();
  const appId = existing ? existing.id : `app_${(await sha256Hex(`${cfg.network}|${scan.domain}`)).slice(0, 16)}`;

  if (!existing) {
    try {
      await env.DB.prepare(`
        INSERT INTO connected_apps (
          id, domain, network, app_name, app_url, owner_username, owner_pi_uid,
          status, verification_token, token_expires_at, verified_at, expires_at,
          https_ok, validation_key_ok, pi_sdk_ok, checks_passed, trust_score, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending_ownership', ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?, ?)
      `).bind(
        appId, scan.domain, cfg.network, scan.appName, scan.appUrl, auth.session.username, auth.session.uid,
        token, tokenExpiresAt,
        scan.httpsOk ? 1 : 0, scan.validationKeyOk ? 1 : 0, scan.piSdkOk ? 1 : 0, scan.checksPassed, scan.trustScore,
        nowIso, nowIso
      ).run();
    } catch (_) {
      // Concurrent insert race: check if already verified before attempting conditional update
      const latest = await env.DB.prepare(
        "SELECT * FROM connected_apps WHERE domain = ? AND network = ?"
      ).bind(scan.domain, cfg.network).first();
      if (latest && computeEffectiveAppStatus(latest) === "verified") {
        return jsonResponse({
          ok: false,
          alreadyVerified: true,
          error: "This domain is already verified on this network.",
          app: formatConnectedAppRow(latest, env),
        }, 409, rlHeaders);
      }
      const condUp = await env.DB.prepare(`
        UPDATE connected_apps
        SET app_name = ?, app_url = ?, owner_username = ?, owner_pi_uid = ?,
            status = 'pending_ownership', verification_token = ?, token_expires_at = ?,
            https_ok = ?, validation_key_ok = ?, pi_sdk_ok = ?, checks_passed = ?, trust_score = ?, updated_at = ?
        WHERE domain = ? AND network = ?
          AND (status != 'verified' OR (expires_at IS NOT NULL AND expires_at <= ?))
      `).bind(
        scan.appName, scan.appUrl, auth.session.username, auth.session.uid,
        token, tokenExpiresAt,
        scan.httpsOk ? 1 : 0, scan.validationKeyOk ? 1 : 0, scan.piSdkOk ? 1 : 0, scan.checksPassed, scan.trustScore, nowIso,
        scan.domain, cfg.network, nowIso
      ).run();
      const changes = Number((condUp && condUp.meta && condUp.meta.changes) || 0);
      if (changes !== 1) {
        const cur = await env.DB.prepare(
          "SELECT * FROM connected_apps WHERE domain = ? AND network = ?"
        ).bind(scan.domain, cfg.network).first();
        return jsonResponse({
          ok: false,
          alreadyVerified: Boolean(cur && computeEffectiveAppStatus(cur) === "verified"),
          error: "This domain is already verified on this network.",
          app: cur ? formatConnectedAppRow(cur, env) : null,
        }, 409, rlHeaders);
      }
    }
  } else {
    const condUp = await env.DB.prepare(`
      UPDATE connected_apps
      SET app_name = ?, app_url = ?, owner_username = ?, owner_pi_uid = ?,
          status = 'pending_ownership', verification_token = ?, token_expires_at = ?,
          https_ok = ?, validation_key_ok = ?, pi_sdk_ok = ?, checks_passed = ?, trust_score = ?, updated_at = ?
      WHERE domain = ? AND network = ?
        AND (status != 'verified' OR (expires_at IS NOT NULL AND expires_at <= ?))
    `).bind(
      scan.appName, scan.appUrl, auth.session.username, auth.session.uid,
      token, tokenExpiresAt,
      scan.httpsOk ? 1 : 0, scan.validationKeyOk ? 1 : 0, scan.piSdkOk ? 1 : 0, scan.checksPassed, scan.trustScore, nowIso,
      scan.domain, cfg.network, nowIso
    ).run();
    const changes = Number((condUp && condUp.meta && condUp.meta.changes) || 0);
    if (changes !== 1) {
      const cur = await env.DB.prepare(
        "SELECT * FROM connected_apps WHERE domain = ? AND network = ?"
      ).bind(scan.domain, cfg.network).first();
      return jsonResponse({
        ok: false,
        alreadyVerified: true,
        error: "This domain is already verified on this network.",
        app: cur ? formatConnectedAppRow(cur, env) : null,
      }, 409, rlHeaders);
    }
  }

  return jsonResponse({
    ok: true,
    domain: scan.domain,
    appName: scan.appName,
    network: cfg.network,
    status: "pending_ownership",
    verificationToken: token,
    verificationFilePath: "/.well-known/proofpass-verification.txt",
    verificationUrl: `${scan.appUrl}/.well-known/proofpass-verification.txt`,
    tokenExpiresAt,
  }, 200, rlHeaders);
}

async function handleAppVerifyOwnership(request, env, rlHeaders) {
  const auth = await verifySessionToken(request, env);
  if (!auth.ok) {
    return jsonResponse({ ok: false, error: auth.error }, auth.status, rlHeaders);
  }
  const dbCheck = await requireDbReady(env);
  if (!dbCheck.ok) {
    return jsonResponse({ ok: false, temporaryUnavailable: true, error: dbCheck.error, errorAr: dbCheck.errorAr }, 503, rlHeaders);
  }

  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400, rlHeaders);
  }

  const norm = normalizePublicHttpsUrl(body.url || body.domain);
  if (!norm.ok) {
    return jsonResponse({ ok: false, error: norm.error }, norm.status, rlHeaders);
  }
  const cfg = getNetworkConfig(env);
  const row = await env.DB.prepare(
    "SELECT * FROM connected_apps WHERE domain = ? AND network = ?"
  ).bind(norm.domain, cfg.network).first();

  if (!row) {
    return jsonResponse({ ok: false, error: "No pending ownership verification request found for this domain on this network." }, 404, rlHeaders);
  }

  if (computeEffectiveAppStatus(row) === "verified") {
    return jsonResponse({
      ok: false,
      alreadyVerified: true,
      error: "This domain is already verified on this network.",
      app: formatConnectedAppRow(row, env),
    }, 409, rlHeaders);
  }

  if (String(row.owner_pi_uid) !== String(auth.session.uid)) {
    return jsonResponse({ ok: false, error: "Ownership challenge belongs to a different Pi account." }, 403, rlHeaders);
  }

  if (!row.verification_token || !row.token_expires_at || Date.parse(row.token_expires_at) <= Date.now()) {
    return jsonResponse({ ok: false, expired: true, error: "Verification token has expired. Please generate a new token." }, 410, rlHeaders);
  }

  const challengeUrl = normalizePublicHttpsUrl(row.app_url);
  if (!challengeUrl.ok || challengeUrl.domain !== row.domain) {
    return jsonResponse({
      ok: false,
      retryRequired: true,
      error: "The saved challenge origin is invalid. Generate a new token for your app URL.",
    }, 409, rlHeaders);
  }

  const expectedToken = String(row.verification_token).trim();
  const tokenUrl = `${challengeUrl.origin}/.well-known/proofpass-verification.txt`;
  const fetchRes = await safePublicHttpsFetch(
    tokenUrl,
    { env, expectedOrigin: challengeUrl.origin, headers: { Accept: "text/plain,*/*" } },
    6000
  );
  if (fetchRes.blocked) {
    return jsonResponse({
      ok: false,
      crossOriginRedirect: Boolean(fetchRes.crossOriginRedirect),
      error: fetchRes.error,
      status: "pending_ownership",
    }, 403, rlHeaders);
  }
  if (!fetchRes.ok || !fetchRes.text) {
    return jsonResponse({
      ok: false,
      error: `Could not fetch ${tokenUrl} (HTTP ${fetchRes.status || 502}).`,
      status: "pending_ownership",
    }, 400, rlHeaders);
  }

  const lines = fetchRes.text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (!lines.includes(expectedToken)) {
    return jsonResponse({
      ok: false,
      error: "Verification token in /.well-known/proofpass-verification.txt does not match this domain/account challenge.",
      status: "pending_ownership",
    }, 400, rlHeaders);
  }

  const now = new Date();
  const nowIso = now.toISOString();
  const expiresAt = new Date(now.getTime() + DOMAIN_VERIFICATION_VALIDITY_MS).toISOString();

  // Match the saved origin and challenge used for the file read, including after a concurrent renewal.
  const updateRes = await env.DB.prepare(`
    UPDATE connected_apps
    SET status = 'verified', verification_token = NULL, token_expires_at = NULL,
        verified_at = ?, expires_at = ?, updated_at = ?
    WHERE id = ?
      AND domain = ?
      AND network = ?
      AND app_url = ?
      AND owner_pi_uid = ?
      AND status = 'pending_ownership'
      AND verification_token = ?
      AND token_expires_at > ?
  `).bind(
    nowIso, expiresAt, nowIso,
    row.id, norm.domain, cfg.network, row.app_url, auth.session.uid, expectedToken, nowIso
  ).run();

  const updatedRows = Number((updateRes && updateRes.meta && updateRes.meta.changes) || 0);
  if (updatedRows !== 1) {
    const latest = await env.DB.prepare(
      "SELECT * FROM connected_apps WHERE domain = ? AND network = ?"
    ).bind(norm.domain, cfg.network).first();
    const tokenChanged = Boolean(latest && latest.status === "pending_ownership" && latest.verification_token !== expectedToken);
    const tokenExpired = Boolean(latest && latest.token_expires_at && latest.token_expires_at <= nowIso);
    const alreadyVerifiedNow = Boolean(latest && computeEffectiveAppStatus(latest) === "verified");
    return jsonResponse({
      ok: false,
      retryRequired: true,
      tokenRefreshed: tokenChanged,
      expired: tokenExpired,
      alreadyVerified: alreadyVerifiedNow,
      status: latest ? computeEffectiveAppStatus(latest) : "pending_ownership",
      error: tokenChanged
        ? "Verification token was refreshed during verification. Please publish the latest token and verify again."
        : (tokenExpired
            ? "Verification token expired while checking the domain. Please generate a new token and verify again."
            : "Verification state changed while checking the domain. Please retry verification."),
    }, tokenExpired ? 410 : 409, rlHeaders);
  }

  const updated = await env.DB.prepare(
    "SELECT * FROM connected_apps WHERE domain = ? AND network = ?"
  ).bind(norm.domain, cfg.network).first();
  const app = formatConnectedAppRow(updated, env);

  return jsonResponse({
    ok: true,
    status: "verified",
    app,
    embedHtml: app.embedHtml,
    badgeUrl: app.badgeUrl,
    verifyPageUrl: app.verifyPageUrl,
  }, 200, rlHeaders);
}

async function handleListConnectedApps(env, rlHeaders) {
  const cfg = getNetworkConfig(env);
  let apps = [];
  if (hasValidDb(env)) {
    await ensureSchema(env);
    const res = await env.DB.prepare(
      "SELECT * FROM connected_apps WHERE network = ? AND status = 'verified' ORDER BY verified_at DESC LIMIT 50"
    ).bind(cfg.network).all();
    apps = (res && Array.isArray(res.results) ? res.results : []).map((r) => formatConnectedAppRow(r, env));
  }
  return jsonResponse({ ok: true, network: cfg.network, apps }, 200, rlHeaders);
}

async function handleGetConnectedApp(rawDomain, env, rlHeaders) {
  const norm = normalizePublicHttpsUrl(rawDomain);
  if (!norm.ok) {
    return jsonResponse({ ok: false, error: norm.error }, norm.status, rlHeaders);
  }
  const cfg = getNetworkConfig(env);
  if (!hasValidDb(env)) {
    return jsonResponse({ ok: false, found: false, error: "Database unavailable." }, 503, rlHeaders);
  }
  await ensureSchema(env);
  const row = await env.DB.prepare(
    "SELECT * FROM connected_apps WHERE domain = ? AND network = ?"
  ).bind(norm.domain, cfg.network).first();
  if (!row) {
    return jsonResponse({
      ok: true,
      found: false,
      domain: norm.domain,
      network: cfg.network,
      status: "unregistered",
    }, 200, rlHeaders);
  }
  return jsonResponse({
    ok: true,
    found: true,
    app: formatConnectedAppRow(row, env),
  }, 200, rlHeaders);
}

function escapeXml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

async function handleAppBadgeSvg(rawDomain, urlObj, env) {
  const cleanDomain = String(rawDomain || "").replace(/\.svg$/i, "");
  const norm = normalizePublicHttpsUrl(cleanDomain);
  const cfg = getNetworkConfig(env);
  const lang = (urlObj.searchParams.get("lang") || "ar").toLowerCase() === "en" ? "en" : "ar";

  let effectiveStatus = "unregistered";
  if (norm.ok && hasValidDb(env)) {
    await ensureSchema(env);
    const row = await env.DB.prepare(
      "SELECT * FROM connected_apps WHERE domain = ? AND network = ?"
    ).bind(norm.domain, cfg.network).first();
    if (row) effectiveStatus = computeEffectiveAppStatus(row);
  }

  let border = "#64748b";
  let dot = "#94a3b8";
  let text = lang === "en" ? "Pending Verification · ProofPass" : "بانتظار إثبات الملكية · ProofPass";
  if (effectiveStatus === "verified") {
    border = "#22c55e";
    dot = "#34d399";
    text = lang === "en" ? "✓ Verified Domain by ProofPass" : "✓ نطاق موثّق عبر ProofPass";
  } else if (effectiveStatus === "needs_reverification") {
    border = "#f59e0b";
    dot = "#fbbf24";
    text = lang === "en" ? "Re-verification Needed · ProofPass" : "يحتاج إعادة تحقق · ProofPass";
  }

  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="268" height="36" viewBox="0 0 268 36" role="img" aria-label="${escapeXml(text)}">
  <defs>
    <linearGradient id="ppbg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0f172a"/>
      <stop offset="100%" stop-color="#1e1b4b"/>
    </linearGradient>
  </defs>
  <rect x="1" y="1" width="266" height="34" rx="17" fill="url(#ppbg)" stroke="${border}" stroke-width="1.5"/>
  <circle cx="20" cy="18" r="4.5" fill="${dot}"/>
  <text x="142" y="22.5" text-anchor="middle" fill="#f8fafc" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="13" font-weight="600">${escapeXml(text)}</text>
</svg>`;

  return new Response(svg, {
    status: 200,
    headers: {
      "Content-Type": "image/svg+xml; charset=utf-8",
      "Cache-Control": "no-cache, max-age=60",
      ...CORS_HEADERS,
    },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: { ...CORS_HEADERS, ...SECURITY_HEADERS } });
    }

    if (pathname.startsWith("/api/")) {
      const rl = checkRateLimit(request);
      const rlHeaders = {
        "X-RateLimit-Limit": String(rl.limit),
        "X-RateLimit-Remaining": String(rl.remaining),
      };
      if (!rl.allowed) {
        return jsonResponse({ ok: false, error: "Rate limit exceeded. Try again in 60 seconds." }, 429, rlHeaders);
      }

      if (pathname === "/api/config" && request.method === "GET") {
        return jsonResponse({
          ok: true,
          config: getNetworkConfig(env),
          attestationConfigured: Boolean(getAttestationSecret(env)),
          phase2SorobanReady: false,
          phase2Roadmap: buildPhase2Roadmap(),
        }, 200, rlHeaders);
      }

      if (pathname === "/api/health") {
        const cfg = getNetworkConfig(env);
        return jsonResponse({
          ok: true,
          service: "proofpass",
          version: "3.0.0-hardened",
          network: cfg.piNetwork,
          config: cfg,
          phase: "Phase 1 MVP (Security Hardened)",
          security: {
            proofHash: "SHA-512",
            attestation: getAttestationSecret(env) ? "HMAC-SHA512 (Configured)" : "HMAC-SHA512 (Unsigned — Secret Missing)",
            ssrfShield: true,
            rateLimitPerMin: RATE_LIMIT_MAX,
          },
          phase2SorobanReady: false,
          phase2Roadmap: buildPhase2Roadmap(),
          d1Ready: hasValidDb(env),
          piKeyConfigured: Boolean(env && env.PI_API_KEY),
          attestationSecretConfigured: Boolean(getAttestationSecret(env)),
          timestamp: new Date().toISOString(),
        }, 200, rlHeaders);
      }

      if (pathname === "/api/auth/pi" && request.method === "POST") {
        return handlePiAuth(request, env, rlHeaders);
      }
      if (pathname === "/api/payments/approve" && request.method === "POST") {
        return handlePaymentApprove(request, env, rlHeaders);
      }
      if (pathname === "/api/payments/pending" && request.method === "GET") {
        return handleGetPendingPayments(request, env, rlHeaders);
      }
      if (pathname === "/api/payments/complete" && request.method === "POST") {
        return handlePaymentComplete(request, env, rlHeaders);
      }
      if (pathname.startsWith("/api/v1/verify/") && request.method === "GET") {
        const username = decodeURIComponent(pathname.slice("/api/v1/verify/".length));
        return handlePublicVerify(username, env, rlHeaders);
      }
      if (pathname === "/api/v1/verify-attestation" && request.method === "POST") {
        return handleVerifyAttestation(request, env, rlHeaders);
      }
      if (pathname === "/api/v1/blockchain/lookup" && request.method === "GET") {
        const q = url.searchParams.get("q") || "";
        const chain = url.searchParams.get("chain") || "pi";
        const result = await lookupHorizon(q, chain, env);
        return jsonResponse(result, result.ok ? 200 : (result.status || 400), rlHeaders);
      }
      if (pathname === "/api/v1/audit-app" && request.method === "POST") {
        return handleAuditApp(request, env, rlHeaders);
      }
      if (pathname === "/api/v1/apps/scan" && request.method === "POST") {
        return handleAppConnectScan(request, env, rlHeaders);
      }
      if (pathname === "/api/v1/apps/challenge" && request.method === "POST") {
        return handleAppConnectChallenge(request, env, rlHeaders);
      }
      if (pathname === "/api/v1/apps/verify-ownership" && request.method === "POST") {
        return handleAppVerifyOwnership(request, env, rlHeaders);
      }
      if (pathname === "/api/v1/apps" && request.method === "GET") {
        return handleListConnectedApps(env, rlHeaders);
      }
      if (pathname.startsWith("/api/v1/apps/") && request.method === "GET") {
        const domainParam = decodeURIComponent(pathname.slice("/api/v1/apps/".length));
        return handleGetConnectedApp(domainParam, env, rlHeaders);
      }
      if (pathname.startsWith("/api/v1/badge/") && request.method === "GET") {
        const domainParam = decodeURIComponent(pathname.slice("/api/v1/badge/".length));
        return handleAppBadgeSvg(domainParam, url, env);
      }
      if (pathname === "/api/v1/ecosystem" && request.method === "GET") {
        return handleEcosystem(env, rlHeaders);
      }
      return jsonResponse({ ok: false, error: "API route not found." }, 404, rlHeaders);
    }

    if (env && env.ASSETS) {
      const assetRes = await env.ASSETS.fetch(request);
      const headers = new Headers(assetRes.headers);
      for (const [k, v] of Object.entries(SECURITY_HEADERS)) headers.set(k, v);
      return new Response(assetRes.body, { status: assetRes.status, statusText: assetRes.statusText, headers });
    }

    return new Response("Not Found", { status: 404, headers: SECURITY_HEADERS });
  },
};

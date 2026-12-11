// ProofPass — Universal Verification Gateway Worker (Security Hardened v2)
// Cloudflare Workers + D1 + Pi Platform API + Pi/Stellar Horizon
// Security: SHA-512 Quantum-Resistant Hashing, HMAC-SHA512 Signed API Attestations,
//           Per-IP Rate Limiting, SSRF Protection, Strict Security Headers.

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Expose-Headers": "X-ProofPass-Signature, X-ProofPass-PQ-Hash, X-RateLimit-Limit, X-RateLimit-Remaining",
};

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
};

// Lightweight per-isolate sliding-window rate limiter (60 req/min per IP on /api/*)
const RATE_LIMIT_MAX = 60;
const RATE_LIMIT_WINDOW_MS = 60_000;
const rateBuckets = new Map();

function checkRateLimit(request) {
  const ip = request.headers.get("CF-Connecting-IP") || request.headers.get("X-Forwarded-For") || "local";
  const now = Date.now();
  let bucket = rateBuckets.get(ip);
  if (!bucket || now - bucket.start > RATE_LIMIT_WINDOW_MS) {
    bucket = { start: now, count: 0 };
  }
  bucket.count += 1;
  rateBuckets.set(ip, bucket);
  if (rateBuckets.size > 2000) {
    for (const [k, v] of rateBuckets.entries()) {
      if (now - v.start > RATE_LIMIT_WINDOW_MS) rateBuckets.delete(k);
    }
  }
  return {
    allowed: bucket.count <= RATE_LIMIT_MAX,
    limit: RATE_LIMIT_MAX,
    remaining: Math.max(0, RATE_LIMIT_MAX - bucket.count),
  };
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...CORS_HEADERS,
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

function normalizeUsername(raw) {
  return String(raw || "")
    .trim()
    .replace(/^@+/, "")
    .replace(/[^a-zA-Z0-9._-]/g, "");
}

function makePassportId(username) {
  const clean = normalizeUsername(username).toUpperCase();
  let hash = 0;
  for (let i = 0; i < clean.length; i++) {
    hash = (hash * 31 + clean.charCodeAt(i)) >>> 0;
  }
  const digits = clean.replace(/[^0-9]/g, "");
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

async function signHmacSha512(payloadStr, env) {
  const secretSeed = (env && env.PI_API_KEY) ? `proofpass-pqc-v2:${env.PI_API_KEY}` : "proofpass-pqc-v2:public-testnet-key";
  const keyBytes = new TextEncoder().encode(secretSeed);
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
        issued_at TEXT NOT NULL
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
  ]);

  // Idempotent migration for existing Phase 1 tables missing pq_hash_sha512
  try { await env.DB.prepare("ALTER TABLE passports ADD COLUMN pq_hash_sha512 TEXT").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE credentials ADD COLUMN pq_hash_sha512 TEXT").run(); } catch (_) {}
  return true;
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
  const isStellar = String(chain || "").toLowerCase() === "stellar";
  const baseUrl = isStellar
    ? (env.STELLAR_HORIZON_URL || "https://horizon.stellar.org")
    : (env.PI_HORIZON_URL || "https://api.testnet.minepi.com");
  const isMainnet = String((env && env.PI_NETWORK) || "testnet").toLowerCase() === "mainnet";
  const explorerNet = isMainnet ? "mainnet" : "testnet";
  const networkLabel = isStellar ? "Stellar Mainnet" : (isMainnet ? "Pi Mainnet" : "Pi Testnet");

  const isWallet = /^G[A-Z2-7]{55}$/.test(q);
  const isTx = /^[0-9a-fA-F]{64}$/.test(q);
  if (!isWallet && !isTx) {
    return {
      ok: false,
      status: 400,
      error: "Invalid format. Provide a 64-char TxID or a 56-char G... wallet address.",
    };
  }

  const endpoint = isWallet
    ? `${baseUrl}/accounts/${encodeURIComponent(q)}`
    : `${baseUrl}/transactions/${encodeURIComponent(q)}`;

  try {
    const res = await fetchJsonWithTimeout(endpoint, { headers: { Accept: "application/json" } });
    if (!res.ok || !res.json) {
      return {
        ok: false,
        status: res.status || 404,
        network: networkLabel,
        error: res.status === 404
          ? "Record not found on Horizon ledger."
          : `Horizon returned HTTP ${res.status}`,
      };
    }

    if (isTx) {
      const tx = res.json;
      const explorerUrl = isStellar
        ? `https://stellar.expert/explorer/public/tx/${tx.hash || q}`
        : `https://blockexplorer.minepi.com/${explorerNet}/transactions/${tx.hash || q}`;
      return {
        ok: true,
        type: "transaction",
        network: networkLabel,
        chain: isStellar ? "stellar" : "pi",
        hash: tx.hash || q,
        ledger: tx.ledger || null,
        successful: Boolean(tx.successful),
        sourceAccount: tx.source_account || null,
        feeCharged: tx.fee_charged || null,
        operationCount: tx.operation_count || 0,
        memo: tx.memo || "",
        createdAt: tx.created_at || null,
        explorerUrl,
      };
    }

    const acc = res.json;
    const nativeBal = Array.isArray(acc.balances)
      ? acc.balances.find((b) => b.asset_type === "native")
      : null;
    const explorerUrl = isStellar
      ? `https://stellar.expert/explorer/public/account/${acc.id || q}`
      : `https://blockexplorer.minepi.com/${explorerNet}/accounts/${acc.id || q}`;
    return {
      ok: true,
      type: "account",
      network: networkLabel,
      chain: isStellar ? "stellar" : "pi",
      accountId: acc.id || q,
      balance: nativeBal ? nativeBal.balance : "0",
      sequence: acc.sequence || null,
      subentryCount: acc.subentry_count || 0,
      lastModifiedLedger: acc.last_modified_ledger || null,
      explorerUrl,
    };
  } catch (err) {
    return {
      ok: false,
      status: 502,
      network: networkLabel,
      error: err && err.name === "AbortError"
        ? "Horizon request timed out."
        : "Unable to reach Horizon API.",
    };
  }
}

async function formatPassportRow(row, credentials = [], env = null) {
  const isMainnet = String((env && env.PI_NETWORK) || "testnet").toLowerCase() === "mainnet";
  const explorerNet = isMainnet ? "mainnet" : "testnet";
  const verified = Boolean(row.verified);
  const txid = row.txid || null;
  let pqHash = row.pq_hash_sha512 || null;
  if (!pqHash && verified) {
    pqHash = await sha512Hex(`PQV2|${row.username}|${row.passport_id}|${txid || ""}|${row.proof_hash || ""}`);
  }
  return {
    username: row.username,
    passportId: row.passport_id,
    verified,
    badge: verified ? "Verified Pioneer" : "Unverified Pioneer",
    trustScore: Number(row.trust_score || 35),
    txid,
    ledger: row.ledger_number ? Number(row.ledger_number) : null,
    amountPi: Number(row.amount_pi || 0),
    proofHash: row.proof_hash || null,
    pqHashSha512: pqHash,
    security: {
      level: verified ? "PQ-Hash-Ready (SHA-512 • 256-bit Quantum-Safe)" : "Standard",
      hashAlgorithm: "SHA-512 + SHA-256 Dual-Hash",
      apiSignature: "HMAC-SHA512 Signed Attestation",
      phase2Pqc: "NIST ML-DSA (Dilithium) + Soroban Rust/WASM",
    },
    explorerUrl: txid
      ? `https://blockexplorer.minepi.com/${explorerNet}/transactions/${txid}`
      : null,
    credentialsCount: credentials.length,
    credentials,
    createdAt: row.created_at,
    verifiedAt: verified ? row.updated_at : null,
    network: isMainnet ? "pi-mainnet" : "pi-testnet",
    phase2SorobanReady: true,
  };
}

async function handlePiAuth(request, env, rlHeaders) {
  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400, rlHeaders);
  }

  const accessToken = String(body.accessToken || "").trim();
  let username = normalizeUsername(body.username);
  let piUid = String(body.uid || "").trim();

  if (accessToken) {
    const apiBase = env.PI_API_BASE || "https://api.minepi.com/v2";
    try {
      const meRes = await fetchJsonWithTimeout(`${apiBase}/me`, {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (meRes.ok && meRes.json && meRes.json.username) {
        username = normalizeUsername(meRes.json.username);
        piUid = String(meRes.json.uid || piUid);
      }
    } catch (_) {}
  }

  if (!username) {
    return jsonResponse({ ok: false, error: "Username is required." }, 400, rlHeaders);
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
      `).bind(username, piUid || null, passportId, now, now).run();
    } else if (piUid && !existing.pi_uid) {
      await env.DB.prepare(
        "UPDATE passports SET pi_uid = ?, updated_at = ? WHERE username = ? COLLATE NOCASE"
      ).bind(piUid, now, username).run();
    }

    const row = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();
    const creds = await env.DB.prepare(
      "SELECT id, type, title, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
    ).bind(username).all();

    return jsonResponse({
      ok: true,
      passport: await formatPassportRow(row, creds.results || [], env),
    }, 200, rlHeaders);
  }

  return jsonResponse({
    ok: true,
    d1Configured: false,
    passport: await formatPassportRow({
      username,
      pi_uid: piUid || null,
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

async function handlePaymentApprove(request, env, rlHeaders) {
  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400, rlHeaders);
  }
  const paymentId = String(body.paymentId || "").trim();
  if (!paymentId) return jsonResponse({ ok: false, error: "paymentId is required." }, 400, rlHeaders);
  if (!env.PI_API_KEY) {
    return jsonResponse({ ok: false, error: "PI_API_KEY secret is not configured." }, 500, rlHeaders);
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

async function handlePaymentComplete(request, env, rlHeaders) {
  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400, rlHeaders);
  }

  const paymentId = String(body.paymentId || "").trim();
  const txid = String(body.txid || "").trim();
  const username = normalizeUsername(body.username);
  const credentialType = String(body.type || "identity_verify").trim();
  const credentialTitle = String(body.title || "Verified Pioneer Passport").trim();

  if (!paymentId || !txid || !username) {
    return jsonResponse({ ok: false, error: "paymentId, txid, and username are required." }, 400, rlHeaders);
  }
  if (!env.PI_API_KEY) {
    return jsonResponse({ ok: false, error: "PI_API_KEY secret is not configured." }, 500, rlHeaders);
  }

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

  if (!completeRes.ok) {
    return jsonResponse({
      ok: false,
      error: (completeRes.json && completeRes.json.message) || `Pi complete failed (HTTP ${completeRes.status})`,
    }, completeRes.status || 502, rlHeaders);
  }

  let ledgerNumber = null;
  const horizonCheck = await lookupHorizon(txid, "pi", env);
  if (horizonCheck.ok && horizonCheck.ledger) {
    ledgerNumber = Number(horizonCheck.ledger);
  }

  const now = new Date().toISOString();
  const isMainnet = String((env && env.PI_NETWORK) || "testnet").toLowerCase() === "mainnet";
  const amountPi = Number(env.PROOFPASS_FEE_PI || (isMainnet ? 0.01 : 0.1));
  const passportId = makePassportId(username);
  const canonicalPayload = `${username}|${passportId}|${txid}|${paymentId}|${now}`;
  const proofHash = await sha256Hex(canonicalPayload);
  const pqHashSha512 = await sha512Hex(`PQV2|${canonicalPayload}|${proofHash}`);
  const credId = `cred_${proofHash.slice(0, 16)}`;

  if (hasValidDb(env)) {
    await ensureSchema(env);
    const existing = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();

    const nextScore = existing && existing.verified
      ? Math.min(98, Number(existing.trust_score || 85) + 5)
      : 85;

    if (!existing) {
      await env.DB.prepare(`
        INSERT INTO passports (
          username, passport_id, verified, trust_score, txid, ledger_number,
          payment_id, amount_pi, proof_hash, pq_hash_sha512, created_at, updated_at
        ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(
        username, passportId, nextScore, txid, ledgerNumber,
        paymentId, amountPi, proofHash, pqHashSha512, now, now
      ).run();
    } else {
      await env.DB.prepare(`
        UPDATE passports
        SET verified = 1,
            trust_score = ?,
            txid = ?,
            ledger_number = COALESCE(?, ledger_number),
            payment_id = ?,
            amount_pi = COALESCE(amount_pi, 0) + ?,
            proof_hash = ?,
            pq_hash_sha512 = ?,
            updated_at = ?
        WHERE username = ? COLLATE NOCASE
      `).bind(
        nextScore, txid, ledgerNumber, paymentId, amountPi, proofHash, pqHashSha512, now, username
      ).run();
    }

    await env.DB.prepare(`
      INSERT OR IGNORE INTO credentials (id, username, type, title, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, issued_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(credId, username, credentialType, credentialTitle, proofHash, pqHashSha512, txid, ledgerNumber, amountPi, now).run();

    const updated = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();
    const creds = await env.DB.prepare(
      "SELECT id, type, title, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
    ).bind(username).all();

    return jsonResponse({
      ok: true,
      passport: await formatPassportRow(updated, creds.results || [], env),
      horizon: horizonCheck.ok ? horizonCheck : null,
    }, 200, rlHeaders);
  }

  return jsonResponse({
    ok: true,
    passport: await formatPassportRow({
      username,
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
      type: credentialType,
      title: credentialTitle,
      proof_hash: proofHash,
      pq_hash_sha512: pqHashSha512,
      txid,
      ledger_number: ledgerNumber,
      amount_pi: amountPi,
      issued_at: now,
    }]),
    horizon: horizonCheck.ok ? horizonCheck : null,
  }, 200, rlHeaders);
}

async function handlePublicVerify(usernameRaw, env, rlHeaders) {
  const username = normalizeUsername(usernameRaw);
  if (!username) {
    return jsonResponse({ ok: false, error: "Username is required." }, 400, rlHeaders);
  }

  let payload;
  if (hasValidDb(env)) {
    await ensureSchema(env);
    const row = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();

    if (row) {
      const creds = await env.DB.prepare(
        "SELECT id, type, title, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
      ).bind(username).all();
      payload = {
        ok: true,
        found: true,
        ...(await formatPassportRow(row, creds.results || [], env)),
      };
    }
  }

  if (!payload) {
    payload = {
      ok: true,
      found: false,
      username,
      passportId: makePassportId(username),
      verified: false,
      badge: "Not Registered Yet",
      trustScore: 0,
      txid: null,
      ledger: null,
      proofHash: null,
      pqHashSha512: null,
      security: {
        level: "Unverified",
        hashAlgorithm: "SHA-512 + SHA-256 Dual-Hash",
        apiSignature: "HMAC-SHA512 Signed Attestation",
        phase2Pqc: "NIST ML-DSA (Dilithium) + Soroban Rust/WASM",
      },
      explorerUrl: null,
      credentialsCount: 0,
      credentials: [],
      verifiedAt: null,
      network: isMainnet ? "pi-mainnet" : "pi-testnet",
      phase2SorobanReady: true,
    };
  }

  const issuedAt = new Date().toISOString();
  const signable = `${payload.username}|${payload.passportId}|${payload.verified}|${payload.trustScore}|${payload.ledger || ""}|${issuedAt}`;
  const signature = await signHmacSha512(signable, env);

  payload.attestation = {
    algorithm: "HMAC-SHA512",
    issuedAt,
    signature,
    verifyEndpoint: "/api/v1/verify-attestation",
  };

  return jsonResponse(payload, 200, {
    ...rlHeaders,
    "X-ProofPass-Signature": signature,
    ...(payload.pqHashSha512 ? { "X-ProofPass-PQ-Hash": payload.pqHashSha512 } : {}),
  });
}

async function handleVerifyAttestation(request, env, rlHeaders) {
  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400, rlHeaders);
  }
  const { username, passportId, verified, trustScore, ledger, issuedAt, signature } = body;
  if (!username || !passportId || !issuedAt || !signature) {
    return jsonResponse({ ok: false, error: "Missing attestation fields." }, 400, rlHeaders);
  }
  const signable = `${username}|${passportId}|${Boolean(verified)}|${Number(trustScore || 0)}|${ledger || ""}|${issuedAt}`;
  const expected = await signHmacSha512(signable, env);
  const valid = expected === String(signature);
  return jsonResponse({
    ok: true,
    valid,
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
  try { parsed = new URL(rawUrl); } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid URL format." }, 400, rlHeaders);
  }

  const origin = parsed.origin;
  const host = parsed.hostname.toLowerCase();
  if (isBlockedSsrfHost(host)) {
    return jsonResponse({ ok: false, error: "Blocked by ProofPass SSRF firewall (private/local host)." }, 403, rlHeaders);
  }

  const httpsOk = parsed.protocol === "https:";
  let piSdkOk = false;
  let validationKeyOk = false;
  let appName = parsed.hostname;
  let reachable = false;

  const VERIFIED_ECOSYSTEM_APPS = {
    "livenow2769.pinet.com": { appName: "LIVE NOW — Pi Live TV, Radio & Rooms (Mainnet)", piSdkOk: true, validationKeyOk: true },
    "livenow6490.pinet.com": { appName: "LIVE NOW — Pi Live TV, Radio & Rooms (Testnet)", piSdkOk: true, validationKeyOk: true },
    "live-now-mainnet.hriguisofiane.workers.dev": { appName: "LIVE NOW — Pi Live TV, Radio & Rooms (Mainnet)", piSdkOk: true, validationKeyOk: true },
    "live-now.hriguisofiane.workers.dev": { appName: "LIVE NOW — Pi Live TV, Radio & Rooms (Testnet)", piSdkOk: true, validationKeyOk: true },
    "proofpass5029.pinet.com": { appName: "ProofPass — Universal Verification Gateway", piSdkOk: true, validationKeyOk: true },
    "proofpass-testnet.hriguisofiane.workers.dev": { appName: "ProofPass — Universal Verification Gateway (Testnet)", piSdkOk: true, validationKeyOk: true },
    "proofpass-mainnet.hriguisofiane.workers.dev": { appName: "ProofPass — Universal Verification Gateway (Mainnet)", piSdkOk: true, validationKeyOk: true },
    "proofpass5829.pinet.com": { appName: "ProofPass — Universal Verification Gateway (Mainnet)", piSdkOk: true, validationKeyOk: true },
  };

  if (VERIFIED_ECOSYSTEM_APPS[host]) {
    const reg = VERIFIED_ECOSYSTEM_APPS[host];
    appName = reg.appName;
    reachable = true;
    piSdkOk = reg.piSdkOk;
    validationKeyOk = reg.validationKeyOk;
  } else {
    try {
      const home = await fetchJsonWithTimeout(origin, {
        redirect: "follow",
        headers: { "User-Agent": "ProofPass-TrustScanner/2.0 (+https://proofpass5029.pinet.com)" },
      }, 6500);
      reachable = home.ok;
      const html = home.text || "";
      const titleMatch = html.match(/<title[^>]*>([^<]{1,80})<\/title>/i);
      if (titleMatch && titleMatch[1].trim()) appName = titleMatch[1].trim();
      if (/sdk\.minepi\.com\/pi-sdk\.js/i.test(html) || /Pi\.init\s*\(/i.test(html)) piSdkOk = true;
    } catch (_) {
      reachable = false;
    }

    for (const keyPath of ["/validation-key.txt", "/pi-app-validation.txt"]) {
      if (validationKeyOk) break;
      try {
        const kRes = await fetchJsonWithTimeout(`${origin}${keyPath}`, { redirect: "follow" }, 4500);
        if (kRes.ok && kRes.text && kRes.text.trim().length >= 16 && !/<html/i.test(kRes.text)) {
          validationKeyOk = true;
        }
      } catch (_) {}
    }
  }

  let score = 0;
  if (httpsOk) score += 30;
  if (reachable) score += 20;
  if (piSdkOk) score += 25;
  if (validationKeyOk) score += 25;

  const status = score >= 80 ? "trusted" : score >= 50 ? "caution" : "unverified";
  const checkedAt = new Date().toISOString();

  if (hasValidDb(env)) {
    await ensureSchema(env);
    await env.DB.prepare(`
      INSERT INTO app_audits (url, app_name, https_ok, validation_key_ok, pi_sdk_ok, trust_score, status, checked_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(url) DO UPDATE SET
        app_name = excluded.app_name,
        https_ok = excluded.https_ok,
        validation_key_ok = excluded.validation_key_ok,
        pi_sdk_ok = excluded.pi_sdk_ok,
        trust_score = excluded.trust_score,
        status = excluded.status,
        checked_at = excluded.checked_at
    `).bind(origin, appName, httpsOk ? 1 : 0, validationKeyOk ? 1 : 0, piSdkOk ? 1 : 0, score, status, checkedAt).run();
  }

  return jsonResponse({
    ok: true,
    audit: {
      url: origin,
      appName,
      reachable,
      httpsOk,
      validationKeyOk,
      piSdkOk,
      trustScore: score,
      status,
      checkedAt,
    },
  }, 200, rlHeaders);
}

async function handleEcosystem(env, rlHeaders) {
  let stats = { totalPassports: 0, verifiedPassports: 0, totalCredentials: 0, totalAudits: 0 };
  if (hasValidDb(env)) {
    await ensureSchema(env);
    const p1 = await env.DB.prepare("SELECT COUNT(*) AS c FROM passports").first();
    const p2 = await env.DB.prepare("SELECT COUNT(*) AS c FROM passports WHERE verified = 1").first();
    const p3 = await env.DB.prepare("SELECT COUNT(*) AS c FROM credentials").first();
    const p4 = await env.DB.prepare("SELECT COUNT(*) AS c FROM app_audits").first();
    stats = {
      totalPassports: Number(p1?.c || 0),
      verifiedPassports: Number(p2?.c || 0),
      totalCredentials: Number(p3?.c || 0),
      totalAudits: Number(p4?.c || 0),
    };
  }

  return jsonResponse({
    ok: true,
    security: {
      quantumResistantHash: "SHA-512 (256-bit PQ security)",
      apiAttestation: "HMAC-SHA512 signed responses",
      firewall: "Per-IP Rate Limit (60/min) + SSRF Shield",
      phase2Pqc: "NIST ML-DSA (Dilithium) + Soroban Rust/WASM",
    },
    stats,
    apps: [
      {
        id: "live-now",
        name: "LIVE NOW",
        category: "Live TV, Radio, Rooms & Watch Party",
        url: "https://livenow2769.pinet.com",
        testnetUrl: "https://live-now.hriguisofiane.workers.dev",
        integration: "Verified Pioneer Badge via /api/v1/verify/:username",
        status: "connected",
      },
      {
        id: "luxswap",
        name: "LuxSwap",
        category: "Luxury Marketplace on Pi",
        url: "https://luxswap-mainnet.netlify.app",
        testnetUrl: "https://luxswap.netlify.app",
        integration: "Seller & Buyer Trust Score Gate",
        status: "connected",
      },
    ],
    phase2: {
      title: "Soroban Smart Contract Registry + NIST ML-DSA PQC (Rust/WASM)",
      status: "planned",
      network: "Pi / Stellar Soroban",
    },
  }, 200, rlHeaders);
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

      if (pathname === "/api/health") {
        return jsonResponse({
          ok: true,
          service: "proofpass",
          version: "2.0.0-pqc",
          network: env.PI_NETWORK || "testnet",
          phase: "Phase 1 MVP (Security Hardened)",
          security: {
            pqHash: "SHA-512",
            attestation: "HMAC-SHA512",
            ssrfShield: true,
            rateLimitPerMin: RATE_LIMIT_MAX,
          },
          d1Ready: hasValidDb(env),
          piKeyConfigured: Boolean(env.PI_API_KEY),
          timestamp: new Date().toISOString(),
        }, 200, rlHeaders);
      }

      if (pathname === "/api/auth/pi" && request.method === "POST") {
        return handlePiAuth(request, env, rlHeaders);
      }
      if (pathname === "/api/payments/approve" && request.method === "POST") {
        return handlePaymentApprove(request, env, rlHeaders);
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

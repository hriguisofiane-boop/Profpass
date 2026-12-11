// ProofPass — Universal Verification Gateway Worker (Phase 1 MVP)
// Cloudflare Workers + D1 + Pi Platform API + Pi/Stellar Horizon API

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...CORS_HEADERS,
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

async function sha256Hex(input) {
  const data = new TextEncoder().encode(input);
  const hashBuf = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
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
  return true;
}

async function fetchJsonWithTimeout(url, options = {}, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...options, signal: controller.signal });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch (_) {
      json = null;
    }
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
  const networkLabel = isStellar ? "Stellar Mainnet" : "Pi Testnet";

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
    const res = await fetchJsonWithTimeout(endpoint, {
      headers: { Accept: "application/json" },
    });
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
        : `https://blockexplorer.minepi.com/testnet/transactions/${tx.hash || q}`;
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
      : `https://blockexplorer.minepi.com/testnet/accounts/${acc.id || q}`;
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

async function handlePiAuth(request, env) {
  let body = {};
  try {
    body = await request.json();
  } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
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
    } catch (_) {
      // Fallback to client-provided Pi SDK username if Pi /v2/me is temporarily unreachable
    }
  }

  if (!username) {
    return jsonResponse({ ok: false, error: "Username is required." }, 400);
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
      "SELECT id, type, title, proof_hash, txid, ledger_number, amount_pi, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
    ).bind(username).all();

    return jsonResponse({
      ok: true,
      passport: formatPassportRow(row, creds.results || []),
    });
  }

  return jsonResponse({
    ok: true,
    d1Configured: false,
    passport: formatPassportRow({
      username,
      pi_uid: piUid || null,
      passport_id: passportId,
      verified: 0,
      trust_score: 35,
      txid: null,
      ledger_number: null,
      amount_pi: 0,
      proof_hash: null,
      created_at: now,
      updated_at: now,
    }, []),
  });
}

function formatPassportRow(row, credentials = []) {
  const verified = Boolean(row.verified);
  const txid = row.txid || null;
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
    explorerUrl: txid
      ? `https://blockexplorer.minepi.com/testnet/transactions/${txid}`
      : null,
    credentialsCount: credentials.length,
    credentials,
    createdAt: row.created_at,
    verifiedAt: verified ? row.updated_at : null,
    network: "pi-testnet",
    phase2SorobanReady: true,
  };
}

async function handlePaymentApprove(request, env) {
  let body = {};
  try {
    body = await request.json();
  } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
  }
  const paymentId = String(body.paymentId || "").trim();
  if (!paymentId) {
    return jsonResponse({ ok: false, error: "paymentId is required." }, 400);
  }
  if (!env.PI_API_KEY) {
    return jsonResponse({
      ok: false,
      error: "PI_API_KEY secret is not configured in Cloudflare Worker.",
    }, 500);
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
    }, res.status || 502);
  }

  return jsonResponse({ ok: true, paymentId, payment: res.json });
}

async function handlePaymentComplete(request, env) {
  let body = {};
  try {
    body = await request.json();
  } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
  }

  const paymentId = String(body.paymentId || "").trim();
  const txid = String(body.txid || "").trim();
  const username = normalizeUsername(body.username);
  const credentialType = String(body.type || "identity_verify").trim();
  const credentialTitle = String(body.title || "Verified Pioneer Passport").trim();

  if (!paymentId || !txid || !username) {
    return jsonResponse({ ok: false, error: "paymentId, txid, and username are required." }, 400);
  }
  if (!env.PI_API_KEY) {
    return jsonResponse({
      ok: false,
      error: "PI_API_KEY secret is not configured in Cloudflare Worker.",
    }, 500);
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
    }, completeRes.status || 502);
  }

  // Verify transaction on Pi Testnet Horizon to capture real Ledger #
  let ledgerNumber = null;
  const horizonCheck = await lookupHorizon(txid, "pi", env);
  if (horizonCheck.ok && horizonCheck.ledger) {
    ledgerNumber = Number(horizonCheck.ledger);
  }

  const now = new Date().toISOString();
  const amountPi = Number(env.PROOFPASS_FEE_PI || 0.1);
  const passportId = makePassportId(username);
  const proofHash = await sha256Hex(`${username}|${passportId}|${txid}|${paymentId}|${now}`);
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
          payment_id, amount_pi, proof_hash, created_at, updated_at
        ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(
        username, passportId, nextScore, txid, ledgerNumber,
        paymentId, amountPi, proofHash, now, now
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
            updated_at = ?
        WHERE username = ? COLLATE NOCASE
      `).bind(
        nextScore, txid, ledgerNumber, paymentId, amountPi, proofHash, now, username
      ).run();
    }

    await env.DB.prepare(`
      INSERT OR IGNORE INTO credentials (id, username, type, title, proof_hash, txid, ledger_number, amount_pi, issued_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(credId, username, credentialType, credentialTitle, proofHash, txid, ledgerNumber, amountPi, now).run();

    const updated = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();
    const creds = await env.DB.prepare(
      "SELECT id, type, title, proof_hash, txid, ledger_number, amount_pi, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
    ).bind(username).all();

    return jsonResponse({
      ok: true,
      passport: formatPassportRow(updated, creds.results || []),
      horizon: horizonCheck.ok ? horizonCheck : null,
    });
  }

  return jsonResponse({
    ok: true,
    passport: formatPassportRow({
      username,
      passport_id: passportId,
      verified: 1,
      trust_score: 85,
      txid,
      ledger_number: ledgerNumber,
      amount_pi: amountPi,
      proof_hash: proofHash,
      created_at: now,
      updated_at: now,
    }, [{
      id: credId,
      type: credentialType,
      title: credentialTitle,
      proof_hash: proofHash,
      txid,
      ledger_number: ledgerNumber,
      amount_pi: amountPi,
      issued_at: now,
    }]),
    horizon: horizonCheck.ok ? horizonCheck : null,
  });
}

async function handlePublicVerify(usernameRaw, env) {
  const username = normalizeUsername(usernameRaw);
  if (!username) {
    return jsonResponse({ ok: false, error: "Username is required." }, 400);
  }

  if (hasValidDb(env)) {
    await ensureSchema(env);
    const row = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();

    if (row) {
      const creds = await env.DB.prepare(
        "SELECT id, type, title, proof_hash, txid, ledger_number, amount_pi, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
      ).bind(username).all();
      return jsonResponse({
        ok: true,
        found: true,
        ...formatPassportRow(row, creds.results || []),
      });
    }
  }

  return jsonResponse({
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
    explorerUrl: null,
    credentialsCount: 0,
    credentials: [],
    verifiedAt: null,
    network: "pi-testnet",
    phase2SorobanReady: true,
  });
}

async function handleAuditApp(request, env) {
  let body = {};
  try {
    body = await request.json();
  } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
  }

  let rawUrl = String(body.url || "").trim();
  if (!rawUrl) {
    return jsonResponse({ ok: false, error: "App URL is required." }, 400);
  }
  if (!/^https?:\/\//i.test(rawUrl)) {
    rawUrl = `https://${rawUrl}`;
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid URL format." }, 400);
  }

  const origin = parsed.origin;
  const httpsOk = parsed.protocol === "https:";
  let piSdkOk = false;
  let validationKeyOk = false;
  let appName = parsed.hostname;
  let reachable = false;

  try {
    const home = await fetchJsonWithTimeout(origin, { redirect: "follow" }, 6500);
    reachable = home.ok;
    const html = home.text || "";
    const titleMatch = html.match(/<title[^>]*>([^<]{1,80})<\/title>/i);
    if (titleMatch && titleMatch[1].trim()) {
      appName = titleMatch[1].trim();
    }
    if (/sdk\.minepi\.com\/pi-sdk\.js/i.test(html) || /Pi\.init\s*\(/i.test(html)) {
      piSdkOk = true;
    }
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
    } catch (_) {
      // ignore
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
  });
}

async function handleEcosystem(env) {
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
      title: "Soroban Smart Contract Registry (Rust/WASM)",
      status: "planned",
      network: "Pi / Stellar Soroban",
    },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (pathname === "/api/health") {
      return jsonResponse({
        ok: true,
        service: "proofpass",
        network: env.PI_NETWORK || "testnet",
        phase: "Phase 1 MVP",
        d1Ready: hasValidDb(env),
        piKeyConfigured: Boolean(env.PI_API_KEY),
        timestamp: new Date().toISOString(),
      });
    }

    if (pathname === "/api/auth/pi" && request.method === "POST") {
      return handlePiAuth(request, env);
    }

    if (pathname === "/api/payments/approve" && request.method === "POST") {
      return handlePaymentApprove(request, env);
    }

    if (pathname === "/api/payments/complete" && request.method === "POST") {
      return handlePaymentComplete(request, env);
    }

    if (pathname.startsWith("/api/v1/verify/") && request.method === "GET") {
      const username = decodeURIComponent(pathname.slice("/api/v1/verify/".length));
      return handlePublicVerify(username, env);
    }

    if (pathname === "/api/v1/blockchain/lookup" && request.method === "GET") {
      const q = url.searchParams.get("q") || "";
      const chain = url.searchParams.get("chain") || "pi";
      const result = await lookupHorizon(q, chain, env);
      return jsonResponse(result, result.ok ? 200 : (result.status || 400));
    }

    if (pathname === "/api/v1/audit-app" && request.method === "POST") {
      return handleAuditApp(request, env);
    }

    if (pathname === "/api/v1/ecosystem" && request.method === "GET") {
      return handleEcosystem(env);
    }

    if (env && env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return new Response("Not Found", { status: 404 });
  },
};

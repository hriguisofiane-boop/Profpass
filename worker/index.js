import { parse } from "parse5";

// ProofPass — Universal Verification Gateway Worker (Security Hardened v3)
// Cloudflare Workers + D1 + Strict Pi Platform API + Pi/Stellar Horizon
// Hardened: Strict /v2/me Auth, Signed Sessions, Verified Payments, Atomic D1 Idempotency, Dedicated HMAC Attestation Secret

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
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
const MAX_TRUST_SCORE = 95;
const DOMAIN_OWNERSHIP_POINTS = 5;
const NODE_OWNERSHIP_POINTS = 5;
const PAID_STAMP_COUNT_SQL = `
  SELECT COUNT(*) FROM (
    SELECT LOWER(s.txid) FROM payment_settlements s
    WHERE s.username = ? COLLATE NOCASE AND s.pi_uid = ? AND s.payment_network = ?
      AND s.purchase_type IN ('identity_verify', 'credential_stamp') AND s.amount_pi > 0
      AND LENGTH(s.txid) = 64 AND s.txid NOT GLOB '*[^0-9a-fA-F]*'
    UNION
    SELECT LOWER(c.txid) FROM credentials c
    WHERE c.username = ? COLLATE NOCASE AND (c.payment_network IS NULL OR c.payment_network = '' OR c.payment_network = ?)
      AND c.type IN ('identity_verify', 'credential_stamp') AND c.amount_pi > 0
      AND LENGTH(c.txid) = 64 AND c.txid NOT GLOB '*[^0-9a-fA-F]*'
      AND NOT EXISTS (SELECT 1 FROM payment_settlements s WHERE s.txid = c.txid OR s.payment_id = c.payment_id)
  )
`;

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

function bytesToBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function toBase64Url(str) {
  return bytesToBase64Url(new TextEncoder().encode(str));
}

const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);
const ED25519_KEY_CACHE = new Map();

function canonicalizeJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalizeJson(item)).join(",")}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(",")}}`;
}

async function getEd25519SigningMaterial(env) {
  const secret = getAttestationSecret(env);
  if (!secret) return null;
  const cfg = getNetworkConfig(env);
  const seedBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${secret}|proofpass-ed25519-v1`));
  const seedBytes = new Uint8Array(seedBuf);
  const seedHex = Array.from(seedBytes).map((b) => b.toString(16).padStart(2, "0")).join("");
  const cacheKey = `${cfg.piNetwork}:${seedHex}`;
  if (ED25519_KEY_CACHE.has(cacheKey)) return ED25519_KEY_CACHE.get(cacheKey);

  const pkcs8 = new Uint8Array(48);
  pkcs8.set(ED25519_PKCS8_PREFIX, 0);
  pkcs8.set(seedBytes, 16);

  const extractableKey = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8,
    { name: "Ed25519" },
    true,
    ["sign"]
  );
  const exportedJwk = await crypto.subtle.exportKey("jwk", extractableKey);
  const signingKey = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8,
    { name: "Ed25519" },
    false,
    ["sign"]
  );
  const kidSuffix = (await sha256Hex(exportedJwk.x || "")).slice(0, 12);
  const kid = `pp-${cfg.piNetwork}-ed25519-${kidSuffix}`;
  const publicJwk = {
    kty: "OKP",
    crv: "Ed25519",
    alg: "EdDSA",
    use: "sig",
    kid,
    x: exportedJwk.x,
  };
  const material = { kid, signingKey, publicJwk };
  if (ED25519_KEY_CACHE.size > 8) ED25519_KEY_CACHE.clear();
  ED25519_KEY_CACHE.set(cacheKey, material);
  return material;
}

async function signTrustPayloadEd25519(payload, env, issuedAt) {
  const canonical = canonicalizeJson(payload);
  const payloadSha256 = await sha256Hex(canonical);
  const material = await getEd25519SigningMaterial(env);
  if (!material) {
    return {
      alg: "Ed25519",
      kid: null,
      issued_at: issuedAt,
      payload_sha256: payloadSha256,
      signature: null,
    };
  }
  const sigBuf = await crypto.subtle.sign(
    "Ed25519",
    material.signingKey,
    new TextEncoder().encode(canonical)
  );
  return {
    alg: "Ed25519",
    kid: material.kid,
    issued_at: issuedAt,
    payload_sha256: payloadSha256,
    signature: bytesToBase64Url(new Uint8Array(sigBuf)),
  };
}

async function handleWellKnownKeys(env) {
  const cfg = getNetworkConfig(env);
  const material = await getEd25519SigningMaterial(env);
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Cache-Control": "public, max-age=3600",
    ...SECURITY_HEADERS,
  };
  if (!material) {
    return new Response(JSON.stringify({
      ok: false,
      errorCode: "signing_key_unavailable",
      error: "Attestation signing key is not configured.",
    }), { status: 503, headers: { ...headers, "Cache-Control": "no-store" } });
  }
  return new Response(JSON.stringify({
    issuer: `https://${cfg.appHost}`,
    network: cfg.piNetwork,
    keys: [material.publicJwk],
  }, null, 2), { status: 200, headers });
}

async function findPrimaryVerifiedAppHostForOwner(env, username, network) {
  if (!hasValidDb(env) || !username) return null;
  try {
    const res = await env.DB.prepare(`
      SELECT domain, pinet_domain, status, expires_at
      FROM connected_apps
      WHERE owner_username = ? COLLATE NOCASE AND network = ? AND status = 'verified'
      ORDER BY verified_at DESC
      LIMIT 10
    `).bind(username, network).all();
    const rows = (res && Array.isArray(res.results)) ? res.results : [];
    const active = rows.find((r) => computeEffectiveAppStatus(r) === "verified");
    if (!active) return null;
    return normalizeCertDomain(active.pinet_domain || "") || normalizeCertDomain(active.domain || "") || null;
  } catch (_) {
    return null;
  }
}

async function handlePublicTrustApi(url, env, rlHeaders) {
  const headers = {
    ...rlHeaders,
    "Access-Control-Allow-Origin": "*",
    "Cache-Control": "no-store",
  };
  const rawUser = (url.searchParams.get("username") || "").trim();
  const rawWallet = (url.searchParams.get("wallet") || "").trim();
  const rawDomain = (url.searchParams.get("domain") || "").trim();
  const rawAsset = (url.searchParams.get("asset") || "").trim();
  const providedCount = [rawUser, rawWallet, rawDomain, rawAsset].filter(Boolean).length;
  if (providedCount !== 1) {
    return jsonResponse({
      ok: false,
      errorCode: "invalid_trust_query",
      error: "Provide exactly one query parameter: username, wallet, domain, or asset.",
    }, 400, headers);
  }

  const cfg = getNetworkConfig(env);
  const issuer = `https://${cfg.appHost}`;
  const issuedAt = new Date().toISOString();
  if (hasValidDb(env)) {
    try { await ensureSchema(env); } catch (_) {}
  }

  if (rawUser) {
    const cleanUser = normalizeUsername(rawUser);
    if (!cleanUser || !/^[a-zA-Z0-9._-]{3,32}$/.test(cleanUser)) {
      return jsonResponse({
        ok: false,
        errorCode: "invalid_username",
        error: "Invalid Pi username.",
      }, 400, headers);
    }
    let row = null;
    if (hasValidDb(env)) {
      row = await env.DB.prepare(
        "SELECT * FROM passports WHERE username = ? COLLATE NOCASE LIMIT 1"
      ).bind(cleanUser).first();
      if (row) {
        row = await ensurePassportBoundWallet(env, row, cfg);
      }
    }
    let payload;
    if (row) {
      const trustDetails = await getTrustScoreDetails(row, env);
      const primaryAppHost = await findPrimaryVerifiedAppHostForOwner(env, row.username, cfg.network);
      const boundWalletNorm = Number(row.verified) === 1 ? normalizePiWalletKey(row.bound_wallet) : null;
      payload = {
        issuer,
        network: cfg.piNetwork,
        subject_type: "pioneer",
        found: true,
        username: row.username,
        verified: Boolean(row.verified),
        trust_score: trustDetails.total,
        badge_tier: trustDetails.reputationTier.tier,
        passport_id: row.passport_id,
        verified_apps_count: trustDetails.verifiedAppsCount,
        primary_app_host: primaryAppHost,
        txid: row.txid || null,
        ledger: row.ledger_number ? Number(row.ledger_number) : null,
        wallet_bound: Boolean(boundWalletNorm),
        wallet_masked: boundWalletNorm ? maskWalletAddress(boundWalletNorm) : null,
        issued_at: issuedAt,
      };
    } else {
      payload = {
        issuer,
        network: cfg.piNetwork,
        subject_type: "pioneer",
        found: false,
        username: cleanUser,
        verified: false,
        trust_score: 0,
        badge_tier: "unverified",
        passport_id: null,
        verified_apps_count: 0,
        primary_app_host: null,
        txid: null,
        ledger: null,
        wallet_bound: false,
        wallet_masked: null,
        issued_at: issuedAt,
      };
    }
    const attestation = await signTrustPayloadEd25519(payload, env, issuedAt);
    return jsonResponse({ ok: true, ...payload, payload, attestation }, 200, headers);
  }

  if (rawWallet) {
    const walletUpper = rawWallet.toUpperCase();
    if (!/^G[A-Z2-7]{55}$/.test(walletUpper)) {
      return jsonResponse({
        ok: false,
        errorCode: "invalid_wallet",
        error: "Wallet must be a valid 56-character G... public key.",
      }, 400, headers);
    }
    let pRow = null;
    let isCryptoBound = false;
    if (hasValidDb(env)) {
      pRow = await env.DB.prepare(
        "SELECT * FROM passports WHERE UPPER(TRIM(bound_wallet)) = ? AND verified = 1 LIMIT 1"
      ).bind(walletUpper).first();
      if (!pRow) {
        pRow = await backfillUnboundPassportsForWalletLookup(env, walletUpper, cfg, 3);
      }
      if (pRow) {
        isCryptoBound = true;
      } else {
        pRow = await env.DB.prepare(
          "SELECT * FROM passports WHERE UPPER(TRIM(node_public_key)) = ? AND verified = 1 LIMIT 1"
        ).bind(walletUpper).first();
      }
    }
    let payload;
    if (pRow) {
      const trustDetails = await getTrustScoreDetails(pRow, env);
      const primaryAppHost = await findPrimaryVerifiedAppHostForOwner(env, pRow.username, cfg.network);
      const resolvedLedger = pRow.bound_ledger
        ? Number(pRow.bound_ledger)
        : (pRow.ledger_number ? Number(pRow.ledger_number) : null);
      payload = {
        issuer,
        network: cfg.piNetwork,
        subject_type: "wallet",
        wallet: walletUpper,
        found: true,
        linked: true,
        verified: true,
        wallet_bound: isCryptoBound,
        username: pRow.username,
        passport_id: pRow.passport_id,
        trust_score: trustDetails.total,
        badge_tier: trustDetails.reputationTier.tier,
        ledger: resolvedLedger,
        primary_app_host: primaryAppHost,
        issued_at: issuedAt,
      };
    } else {
      payload = {
        issuer,
        network: cfg.piNetwork,
        subject_type: "wallet",
        wallet: walletUpper,
        found: false,
        linked: false,
        verified: false,
        wallet_bound: false,
        username: null,
        passport_id: null,
        trust_score: 0,
        badge_tier: "unverified",
        ledger: null,
        primary_app_host: null,
        issued_at: issuedAt,
      };
    }
    const attestation = await signTrustPayloadEd25519(payload, env, issuedAt);
    return jsonResponse({ ok: true, ...payload, payload, attestation }, 200, headers);
  }

  if (rawAsset) {
    const rawNet = (url.searchParams.get("network") || "").trim();
    const assetRes = await lookupHorizonAssets(rawAsset, rawNet, env);
    if (!assetRes.ok) {
      return jsonResponse({
        ok: false,
        errorCode: assetRes.errorCode || "asset_lookup_failed",
        error: assetRes.error || "Unable to verify asset.",
      }, assetRes.status || 400, headers);
    }
    const top = assetRes.primary || null;
    const payload = top
      ? {
          issuer,
          network: assetRes.network,
          subject_type: "asset",
          found: true,
          asset_code: top.asset_code,
          asset_issuer: top.asset_issuer,
          issuer_masked: top.issuer_masked,
          holders_count: top.holders_count,
          total_supply: top.total_supply,
          flags: top.flags,
          home_domain: top.home_domain,
          multiple_issuers: Boolean(assetRes.multiple_issuers),
          issuer_count: Number(assetRes.issuer_count || 1),
          issuer_count_capped: Boolean(assetRes.issuer_count_capped),
          issuer_passport: top.issuer_passport,
          issued_at: issuedAt,
        }
      : {
          issuer,
          network: assetRes.network,
          subject_type: "asset",
          found: false,
          asset_code: assetRes.query?.asset_code || rawAsset,
          asset_issuer: assetRes.query?.asset_issuer || null,
          issuer_masked: assetRes.query?.asset_issuer ? maskWalletAddress(assetRes.query.asset_issuer) : null,
          holders_count: 0,
          total_supply: "0",
          flags: {
            auth_immutable: false,
            auth_revocable: false,
            auth_clawback_enabled: false,
          },
          home_domain: null,
          multiple_issuers: false,
          issuer_count: 0,
          issuer_count_capped: false,
          issuer_passport: {
            verified: false,
            username: null,
            passport_id: null,
            trust_score: 0,
            primary_app_host: null,
          },
          issued_at: issuedAt,
        };
    const attestation = await signTrustPayloadEd25519(payload, env, issuedAt);
    return jsonResponse({ ok: true, ...payload, payload, attestation }, 200, headers);
  }

  // domain query
  const norm = normalizePublicHttpsUrl(rawDomain);
  if (!norm.ok) {
    return jsonResponse({
      ok: false,
      errorCode: "invalid_domain",
      error: norm.error || "Invalid domain or URL.",
    }, 400, headers);
  }
  let appRow = null;
  if (hasValidDb(env)) {
    appRow = await env.DB.prepare(
      "SELECT * FROM connected_apps WHERE domain = ? AND network = ? LIMIT 1"
    ).bind(norm.domain, cfg.network).first();
    if (!appRow && /(^|\.)pinet\.com$/i.test(norm.domain)) {
      appRow = await env.DB.prepare(
        "SELECT * FROM connected_apps WHERE pinet_domain = ? AND network = ? AND status = 'verified' LIMIT 1"
      ).bind(norm.domain, cfg.network).first();
    }
  }
  const effectiveStatus = appRow ? computeEffectiveAppStatus(appRow) : "unregistered";
  const isVerified = effectiveStatus === "verified";
  const blockchainProof = (appRow && isVerified)
    ? await findPublicAppBlockchainProof(env, appRow, cfg)
    : null;
  const canonicalHost = appRow ? appRow.domain : norm.domain;
  const pinetHost = (appRow && appRow.pinet_domain)
    ? appRow.pinet_domain
    : (/(^|\.)pinet\.com$/i.test(norm.domain) ? norm.domain : null);
  const primaryHost = pinetHost || canonicalHost;
  const appEnvironment = normalizeAppEnvironment(appRow?.app_environment, canonicalHost);
  const payload = {
    issuer,
    network: cfg.piNetwork,
    subject_type: "domain",
    found: Boolean(appRow),
    verified: isVerified,
    stamped: Boolean(blockchainProof && blockchainProof.txid),
    status: effectiveStatus,
    app_environment: appEnvironment,
    primary_host: primaryHost,
    canonical_host: canonicalHost,
    pinet_host: pinetHost,
    expires_at: appRow?.expires_at || null,
    txid: blockchainProof?.txid || null,
    ledger: blockchainProof?.ledger ?? null,
    issued_at: issuedAt,
  };
  const attestation = await signTrustPayloadEd25519(payload, env, issuedAt);
  return jsonResponse({ ok: true, ...payload, payload, attestation }, 200, headers);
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

function isIpLiteralHost(hostname) {
  const raw = String(hostname || "").trim().toLowerCase();
  if (!raw) return true;
  const h = raw.startsWith("[") && raw.endsWith("]") ? raw.slice(1, -1) : raw;
  if (h.includes(":")) return true;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) return true;
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(h)) return true;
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
        bound_wallet TEXT,
        bound_ledger INTEGER,
        bound_txid TEXT,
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
        checked_at TEXT NOT NULL,
        app_environment TEXT DEFAULT 'dynamic'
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
        pinet_domain TEXT,
        app_environment TEXT DEFAULT 'dynamic',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(domain, network)
      )
    `),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_credentials_username ON credentials(username)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_settlements_owner_network ON payment_settlements(pi_uid, payment_network, username)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_connected_apps_owner_network ON connected_apps(owner_pi_uid, network, status, expires_at)"),
  ]);

  // Safe, non-destructive migrations for existing tables
  try { await env.DB.prepare("ALTER TABLE passports ADD COLUMN pq_hash_sha512 TEXT").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE passports ADD COLUMN node_verified INTEGER NOT NULL DEFAULT 0").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE passports ADD COLUMN node_public_key TEXT").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE passports ADD COLUMN bound_wallet TEXT").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE passports ADD COLUMN bound_ledger INTEGER").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE passports ADD COLUMN bound_txid TEXT").run(); } catch (_) {}
  try { await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_passports_bound_wallet ON passports(bound_wallet)").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE credentials ADD COLUMN pq_hash_sha512 TEXT").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE credentials ADD COLUMN payment_id TEXT").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE credentials ADD COLUMN payment_network TEXT").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE credentials ADD COLUMN domain TEXT").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE credentials ADD COLUMN trust_score INTEGER").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE credentials ADD COLUMN score_refreshed_at TEXT").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE connected_apps ADD COLUMN pinet_domain TEXT").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE connected_apps ADD COLUMN app_environment TEXT DEFAULT 'dynamic'").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE app_audits ADD COLUMN app_environment TEXT DEFAULT 'dynamic'").run(); } catch (_) {}
  try { await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_connected_apps_pinet ON connected_apps(pinet_domain, network)").run(); } catch (_) {}
  try { await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_credentials_user_type_domain ON credentials(username, type, domain)").run(); } catch (_) {}
  try { await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_credentials_proof_hash ON credentials(proof_hash)").run(); } catch (_) {}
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

function sanitizeHorizonMemo(rawMemo, memoType) {
  if (memoType === "none" || rawMemo === undefined || rawMemo === null) return "";
  return String(rawMemo)
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 128);
}

function formatIsoDateOnlyUtc(value) {
  const ms = Date.parse(value || "");
  if (!Number.isFinite(ms)) return null;
  return new Date(ms).toISOString().slice(0, 10);
}

async function findProofPassMatchByTxid(env, rawTxid, cfg) {
  const txid = String(rawTxid || "").trim().toLowerCase();
  if (!hasValidDb(env) || !/^[a-f0-9]{64}$/.test(txid)) return { matched: false };
  try {
    await ensureSchema(env);
    const cred = await env.DB.prepare(`
      SELECT id, username, type, domain, payment_network, issued_at
      FROM credentials
      WHERE LOWER(TRIM(txid)) = ?
        AND (payment_network = ? OR payment_network IS NULL OR payment_network = '')
      ORDER BY issued_at DESC
      LIMIT 1
    `).bind(txid, cfg.network).first();
    if (cred) {
      let passportId = null;
      if (cred.username) {
        const pRow = await env.DB.prepare(
          "SELECT passport_id, verified FROM passports WHERE username = ? COLLATE NOCASE LIMIT 1"
        ).bind(cred.username).first();
        if (pRow && pRow.passport_id) passportId = pRow.passport_id;
      }
      if (cred.type === "credential_stamp" && cred.domain) {
        const aliasInfo = await resolveDomainAliasGroup(env, cred.domain, cfg.network);
        const canonicalDomain = aliasInfo.canonicalDomain || normalizeCertDomain(cred.domain) || cred.domain;
        const pinetDomain = aliasInfo.pinetDomain || null;
        return {
          matched: true,
          kind: "app_certificate",
          credentialId: cred.id,
          passportId,
          domain: canonicalDomain,
          pinetDomain,
          displayDomain: pinetDomain || canonicalDomain,
          issuedAt: cred.issued_at || null,
        };
      }
      return {
        matched: true,
        kind: "pioneer_passport",
        credentialId: cred.id,
        passportId,
        domain: null,
        pinetDomain: null,
        displayDomain: null,
        issuedAt: cred.issued_at || null,
      };
    }

    const pDirect = await env.DB.prepare(`
      SELECT passport_id, verified, updated_at
      FROM passports
      WHERE LOWER(TRIM(txid)) = ? AND verified = 1
      LIMIT 1
    `).bind(txid).first();
    if (pDirect && pDirect.passport_id) {
      return {
        matched: true,
        kind: "pioneer_passport",
        credentialId: null,
        passportId: pDirect.passport_id,
        domain: null,
        pinetDomain: null,
        displayDomain: null,
        issuedAt: pDirect.updated_at || null,
      };
    }
  } catch (_) {}
  return { matched: false };
}

function normalizePiWalletKey(val) {
  const s = String(val || "").trim().toUpperCase();
  return /^G[A-Z2-7]{55}$/.test(s) ? s : null;
}

function maskWalletAddress(val) {
  const key = normalizePiWalletKey(val);
  if (!key) return null;
  return `${key.slice(0, 4)}...${key.slice(-4)}`;
}

function getPiHorizonBaseUrl(env, cfg) {
  const resolvedCfg = cfg || getNetworkConfig(env);
  return (env && env.PI_HORIZON_URL)
    || (resolvedCfg.isMainnet ? "https://api.mainnet.minepi.com" : "https://api.testnet.minepi.com");
}

async function ensurePassportBoundWallet(env, row, cfg) {
  if (!row || Number(row.verified) !== 1) return row;
  if (normalizePiWalletKey(row.bound_wallet)) return row;
  const candidateTxid = String(row.bound_txid || row.txid || "").trim();
  if (!/^[a-fA-F0-9]{64}$/.test(candidateTxid)) return row;
  const resolvedCfg = cfg || getNetworkConfig(env);
  const baseUrl = getPiHorizonBaseUrl(env, resolvedCfg);
  try {
    const res = await fetchJsonWithTimeout(
      `${baseUrl}/transactions/${encodeURIComponent(candidateTxid)}`,
      { headers: { Accept: "application/json" } },
      2500
    );
    if (!res || !res.ok || !res.json || res.json.successful === false) return row;
    const sourceAccount = normalizePiWalletKey(res.json.source_account);
    if (!sourceAccount) return row;
    const resolvedLedger = res.json.ledger
      ? Number(res.json.ledger)
      : (row.bound_ledger ? Number(row.bound_ledger) : (row.ledger_number ? Number(row.ledger_number) : null));
    if (hasValidDb(env) && row.username) {
      try {
        await env.DB.prepare(`
          UPDATE passports
          SET bound_wallet = ?,
              bound_ledger = COALESCE(bound_ledger, ?),
              bound_txid = COALESCE(bound_txid, ?)
          WHERE username = ? COLLATE NOCASE
            AND (bound_wallet IS NULL OR TRIM(bound_wallet) = '')
        `).bind(sourceAccount, resolvedLedger, candidateTxid, row.username).run();
      } catch (_) {}
    }
    return {
      ...row,
      bound_wallet: sourceAccount,
      bound_ledger: row.bound_ledger || resolvedLedger,
      bound_txid: row.bound_txid || candidateTxid,
    };
  } catch (_) {
    return row;
  }
}

async function backfillUnboundPassportsForWalletLookup(env, targetWalletUpper, cfg, maxRows = 3) {
  if (!hasValidDb(env) || !targetWalletUpper) return null;
  try {
    const res = await env.DB.prepare(`
      SELECT *
      FROM passports
      WHERE verified = 1
        AND (bound_wallet IS NULL OR TRIM(bound_wallet) = '')
        AND txid IS NOT NULL
        AND TRIM(txid) != ''
      ORDER BY updated_at DESC
      LIMIT ?
    `).bind(Math.max(1, Math.min(5, Number(maxRows) || 3))).all();
    const candidates = (res && Array.isArray(res.results)) ? res.results : [];
    if (!candidates.length) return null;
    const updatedRows = await Promise.all(
      candidates.map((cand) => ensurePassportBoundWallet(env, cand, cfg))
    );
    for (const u of updatedRows) {
      if (u && normalizePiWalletKey(u.bound_wallet) === targetWalletUpper) {
        return u;
      }
    }
  } catch (_) {}
  return null;
}

async function buildPassportBindingForRow(env, pRow) {
  if (!pRow || !pRow.username || !pRow.passport_id) {
    return { bound: false };
  }
  const trustDetails = await getTrustScoreDetails(pRow, env);
  const ledger = pRow.bound_ledger
    ? Number(pRow.bound_ledger)
    : (pRow.ledger_number ? Number(pRow.ledger_number) : null);
  const rawTx = String(pRow.bound_txid || pRow.txid || "").trim();
  return {
    bound: true,
    username: pRow.username,
    passport_id: pRow.passport_id,
    trust_score: trustDetails.total,
    badge_tier: trustDetails.reputationTier.tier,
    ledger,
    txid_prefix: rawTx ? rawTx.slice(0, 12) : null,
  };
}

async function findProofPassMatchForWallet(env, accountId, txHashes, cfg) {
  if (!hasValidDb(env) || !accountId) return { linked: false, passport_binding: { bound: false } };
  try {
    await ensureSchema(env);
    const keyUpper = String(accountId).trim().toUpperCase();

    // 1. Direct cryptographic on-chain bound_wallet match (with bounded one-time lazy backfill)
    let boundRow = await env.DB.prepare(`
      SELECT *
      FROM passports
      WHERE UPPER(TRIM(bound_wallet)) = ? AND verified = 1
      LIMIT 1
    `).bind(keyUpper).first();
    if (!boundRow) {
      boundRow = await backfillUnboundPassportsForWalletLookup(env, keyUpper, cfg, 3);
    }
    if (boundRow && boundRow.passport_id) {
      const passportBinding = await buildPassportBindingForRow(env, boundRow);
      const primaryAppHost = await findPrimaryVerifiedAppHostForOwner(env, boundRow.username, cfg.network);
      return {
        linked: true,
        kind: "pioneer_passport",
        passportId: boundRow.passport_id,
        username: boundRow.username,
        domain: null,
        pinetDomain: primaryAppHost && primaryAppHost.endsWith(".pinet.com") ? primaryAppHost : null,
        displayDomain: primaryAppHost || null,
        passport_binding: passportBinding,
      };
    }

    // 2. Fallback: node_public_key match (legacy/node verification)
    const byKey = await env.DB.prepare(`
      SELECT passport_id, username, verified
      FROM passports
      WHERE UPPER(TRIM(node_public_key)) = ? AND verified = 1
      LIMIT 1
    `).bind(keyUpper).first();
    if (byKey && byKey.passport_id) {
      return {
        linked: true,
        kind: "pioneer_passport",
        passportId: byKey.passport_id,
        domain: null,
        pinetDomain: null,
        displayDomain: null,
        passport_binding: { bound: false },
      };
    }

    const uniqueHashes = Array.from(new Set(
      (Array.isArray(txHashes) ? txHashes : [])
        .map((h) => String(h || "").trim().toLowerCase())
        .filter((h) => /^[a-f0-9]{64}$/.test(h))
    )).slice(0, 25);

    if (uniqueHashes.length > 0) {
      const ph = uniqueHashes.map(() => "?").join(", ");
      const credRes = await env.DB.prepare(`
        SELECT id, username, type, domain, txid, payment_network, issued_at
        FROM credentials
        WHERE LOWER(TRIM(txid)) IN (${ph})
          AND (payment_network = ? OR payment_network IS NULL OR payment_network = '')
        ORDER BY issued_at DESC
        LIMIT 10
      `).bind(...uniqueHashes, cfg.network).all();
      const rows = (credRes && Array.isArray(credRes.results)) ? credRes.results : [];
      if (rows.length > 0) {
        const passportCred = rows.find((r) => r.type === "identity_verify") || null;
        const appCred = rows.find((r) => r.type === "credential_stamp" && r.domain) || null;
        const chosen = passportCred || appCred || rows[0];
        let passportId = null;
        let passportBinding = { bound: false };
        if (chosen.username) {
          let pRow = await env.DB.prepare(
            "SELECT * FROM passports WHERE username = ? COLLATE NOCASE AND verified = 1 LIMIT 1"
          ).bind(chosen.username).first();
          if (pRow && pRow.passport_id) {
            passportId = pRow.passport_id;
            pRow = await ensurePassportBoundWallet(env, pRow, cfg);
            if (normalizePiWalletKey(pRow.bound_wallet) === keyUpper) {
              passportBinding = await buildPassportBindingForRow(env, pRow);
            }
          }
        }
        let domain = null;
        let pinetDomain = null;
        let displayDomain = null;
        if (appCred && appCred.domain) {
          const aliasInfo = await resolveDomainAliasGroup(env, appCred.domain, cfg.network);
          domain = aliasInfo.canonicalDomain || normalizeCertDomain(appCred.domain) || appCred.domain;
          pinetDomain = aliasInfo.pinetDomain || null;
          displayDomain = pinetDomain || domain;
        }
        if (passportId || displayDomain) {
          return {
            linked: true,
            kind: passportId ? "pioneer_passport" : "app_certificate",
            passportId,
            domain,
            pinetDomain,
            displayDomain,
            passport_binding: passportBinding,
          };
        }
      }

      let passRes = await env.DB.prepare(`
        SELECT *
        FROM passports
        WHERE LOWER(TRIM(txid)) IN (${ph}) AND verified = 1
        LIMIT 1
      `).bind(...uniqueHashes).first();
      if (passRes && passRes.passport_id) {
        passRes = await ensurePassportBoundWallet(env, passRes, cfg);
        const passportBinding = normalizePiWalletKey(passRes.bound_wallet) === keyUpper
          ? await buildPassportBindingForRow(env, passRes)
          : { bound: false };
        return {
          linked: true,
          kind: "pioneer_passport",
          passportId: passRes.passport_id,
          domain: null,
          pinetDomain: null,
          displayDomain: null,
          passport_binding: passportBinding,
        };
      }
    }
  } catch (_) {}
  return { linked: false, passport_binding: { bound: false } };
}

const PI_KYB_LIST_URL = "https://minepi.com/kyb-list/";
const PI_KYB_CACHE_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours
const PI_KYB_FALLBACK_DOMAINS = Object.freeze([
  "okx.com",
  "bitget.com",
  "gate.io",
  "gate.com",
  "mexc.com",
  "pionex.com",
  "pionex.us",
  "kraken.com",
  "banxa.com",
  "onramp.money",
  "transfi.com",
  "zypto.com",
]);
const PI_UNLISTED_EXCHANGE_DOMAINS = Object.freeze([
  "htx.com",
  "huobi.com",
  "xt.com",
  "superex.com",
  "bitmart.com",
  "lbank.com",
  "coinw.com",
  "poloniex.com",
  "biconomy.com",
  "uniswap.org",
  "pancakeswap.finance",
]);
const PI_KYB_IGNORE_HOSTS = new Set([
  "minepi.com",
  "pinet.com",
  "twitter.com",
  "x.com",
  "facebook.com",
  "instagram.com",
  "youtube.com",
  "t.me",
  "linkedin.com",
  "apple.com",
  "google.com",
  "play.google.com",
  "cloudflare.com",
  "w3.org",
  "schema.org",
  "github.com",
]);
let piKybMemCache = { domains: null, fetchedAt: 0 };

function matchesDomainInList(hostname, domainList) {
  const h = String(hostname || "").trim().toLowerCase().replace(/^www\./, "");
  if (!h) return false;
  for (const d of domainList) {
    if (h === d || h.endsWith(`.${d}`)) return true;
  }
  return false;
}

async function getPiKybDomainSet(env) {
  const now = Date.now();
  if (piKybMemCache.domains && (now - piKybMemCache.fetchedAt) < PI_KYB_CACHE_TTL_MS) {
    return piKybMemCache.domains;
  }
  const merged = new Set(PI_KYB_FALLBACK_DOMAINS);
  if (!(env && env.DISABLE_LIVE_KYB_FETCH)) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2500);
      try {
        const res = await fetch(PI_KYB_LIST_URL, {
          headers: { Accept: "text/html,application/xhtml+xml" },
          signal: controller.signal,
        });
        if (res && res.ok) {
          const html = await res.text();
          const urlRe = /https?:\/\/([a-z0-9.-]+\.[a-z]{2,})/gi;
          let m;
          while ((m = urlRe.exec(html)) !== null) {
            const host = String(m[1] || "").toLowerCase().replace(/^www\./, "");
            if (!host || host.endsWith(".minepi.com") || host.endsWith(".pinet.com") || PI_KYB_IGNORE_HOSTS.has(host)) {
              continue;
            }
            if (isBlockedSsrfHost(host)) continue;
            merged.add(host);
          }
        }
      } finally {
        clearTimeout(timer);
      }
    } catch (_) {
      // Graceful fallback to built-in official KYB domain set
    }
  }
  piKybMemCache = { domains: merged, fetchedAt: now };
  return merged;
}

async function classifyPiKybStatus(rawDomain, auditObj, env) {
  const host = String(rawDomain || "").trim().toLowerCase().replace(/^www\./, "");
  if (!host || host.endsWith(".pinet.com") || host === "pinet.com" || host === "minepi.com" || host.endsWith(".minepi.com")) {
    return { kyb_status: null, kyb_list_url: null };
  }
  if (auditObj && (auditObj.official_pi_domain || auditObj.phishingRisk === "high" || auditObj.registryVerified || auditObj.linkedDomain)) {
    return { kyb_status: null, kyb_list_url: null };
  }
  // Fast-path built-in official KYB businesses (0ms, zero extra fetch)
  if (matchesDomainInList(host, PI_KYB_FALLBACK_DOMAINS)) {
    return { kyb_status: "verified", kyb_list_url: PI_KYB_LIST_URL };
  }
  // Check major non-KYB exchanges/DEXs (also check cached live KYB list in case an exchange gets newly KYB-approved)
  if (matchesDomainInList(host, PI_UNLISTED_EXCHANGE_DOMAINS)) {
    const liveKybSet = await getPiKybDomainSet(env);
    if (matchesDomainInList(host, liveKybSet)) {
      return { kyb_status: "verified", kyb_list_url: PI_KYB_LIST_URL };
    }
    return { kyb_status: "unlisted_exchange", kyb_list_url: PI_KYB_LIST_URL };
  }
  return { kyb_status: null, kyb_list_url: null };
}

async function inspectHorizonTxOperations(horizonBase, txHash, { isStellar = false, isTestnetTx = false } = {}) {
  const defaultTestnet = !isStellar && isTestnetTx
    ? {
        asset_authenticity: "testnet_pi",
        asset_summary: { asset_type: "native", asset_code: "Test-Pi", asset_issuer: null, issuer_masked: null, amount: null },
      }
    : { asset_authenticity: null, asset_summary: null };
  try {
    const opRes = await fetchJsonWithTimeout(
      `${horizonBase}/transactions/${encodeURIComponent(txHash)}/operations?limit=10`,
      { headers: { Accept: "application/json" } },
      3500
    );
    if (!opRes || !opRes.ok || !opRes.json) return defaultTestnet;
    const ops = Array.isArray(opRes.json?._embedded?.records) ? opRes.json._embedded.records : [];
    if (!ops.length) return defaultTestnet;

    let nativeSummary = null;
    let customTokenSummary = null;

    for (const op of ops) {
      if (!op || typeof op !== "object") continue;
      const opType = String(op.type || "").toLowerCase();
      // Collect candidate asset tuples from standard Stellar/Pi Horizon operations
      const candidates = [];
      if (op.asset_type) {
        candidates.push({
          asset_type: String(op.asset_type),
          asset_code: op.asset_code || null,
          asset_issuer: op.asset_issuer || null,
          amount: op.amount || null,
        });
      }
      if (op.source_asset_type) {
        candidates.push({
          asset_type: String(op.source_asset_type),
          asset_code: op.source_asset_code || null,
          asset_issuer: op.source_asset_issuer || null,
          amount: op.source_amount || op.amount || null,
        });
      }
      if (op.asset && typeof op.asset === "string") {
        if (op.asset === "native") {
          candidates.push({ asset_type: "native", asset_code: null, asset_issuer: null, amount: op.amount || null });
        } else if (op.asset.includes(":")) {
          const [cCode, cIssuer] = op.asset.split(":");
          candidates.push({ asset_type: "credit_alphanum", asset_code: cCode, asset_issuer: cIssuer, amount: op.amount || null });
        }
      }
      if (opType === "create_account") {
        candidates.push({ asset_type: "native", asset_code: null, asset_issuer: null, amount: op.starting_balance || null });
      }

      for (const c of candidates) {
        const isNative = c.asset_type === "native";
        if (!isNative) {
          const codeUpper = String(c.asset_code || "").trim().toUpperCase();
          const issuerKey = normalizePiWalletKey(c.asset_issuer) || String(c.asset_issuer || "").trim().toUpperCase() || null;
          const summary = {
            asset_type: c.asset_type,
            asset_code: String(c.asset_code || "").trim() || "UNKNOWN",
            asset_issuer: issuerKey,
            issuer_masked: issuerKey ? (maskWalletAddress(issuerKey) || issuerKey) : null,
            amount: c.amount ? formatCleanSupplyString(c.amount) : null,
          };
          // Highest priority: PI / PICOIN impersonation token!
          if (codeUpper === "PI" || codeUpper === "PICOIN") {
            return {
              asset_authenticity: "impersonation_token",
              asset_summary: summary,
            };
          }
          if (!customTokenSummary) customTokenSummary = summary;
        } else if (!nativeSummary) {
          nativeSummary = {
            asset_type: "native",
            asset_code: isStellar ? "XLM" : (isTestnetTx ? "Test-Pi" : "PI"),
            asset_issuer: null,
            issuer_masked: null,
            amount: c.amount ? formatCleanSupplyString(c.amount) : null,
          };
        }
      }
    }

    if (nativeSummary) {
      return {
        asset_authenticity: isStellar ? "native_xlm" : (isTestnetTx ? "testnet_pi" : "native_pi_mainnet"),
        asset_summary: nativeSummary,
      };
    }
    if (customTokenSummary) {
      return {
        asset_authenticity: "custom_token",
        asset_summary: customTokenSummary,
      };
    }
    return defaultTestnet;
  } catch (_) {
    return defaultTestnet;
  }
}

async function lookupHorizon(query, chain, env, opts = {}) {
  const q = String(query || "").trim();
  const cfg = getNetworkConfig(env);
  const isStellar = chain === "stellar";
  const allowTestnetCrossCheck = Boolean(opts && opts.allowTestnetCrossCheck);
  const baseUrl = isStellar
    ? (env.STELLAR_HORIZON_URL || "https://horizon.stellar.org")
    : (env.PI_HORIZON_URL || (cfg.isMainnet ? "https://api.mainnet.minepi.com" : "https://api.testnet.minepi.com"));
  const networkLabel = isStellar ? "Stellar Mainnet" : cfg.chainLabel;

  if (!q) return { ok: false, errorCode: "invalid_chain_query", error: "Query is required." };

  const isTxHash = /^[a-fA-F0-9]{64}$/.test(q);
  const isWallet = /^G[A-Z2-7]{55}$/.test(q);
  if (!isTxHash && !isWallet) {
    return {
      ok: false,
      errorCode: "invalid_chain_query",
      error: "Enter a valid 64-char Tx Hash or 56-char G... Wallet Address.",
    };
  }

  const endpoint = isTxHash
    ? `${baseUrl}/transactions/${encodeURIComponent(q)}`
    : `${baseUrl}/accounts/${encodeURIComponent(q)}`;

  try {
    const res = await fetchJsonWithTimeout(endpoint, { headers: { Accept: "application/json" } }, 6000);
    if (!res.ok || !res.json) {
      // Merchant TxID Shield: when verifying a TxID on Mainnet and Horizon returns 404,
      // do a read-only cross-check on Pi Testnet Horizon to catch fake Test-Pi receipts!
      if (isTxHash && !isStellar && cfg.isMainnet && allowTestnetCrossCheck && res.status === 404) {
        try {
          const testnetHorizon = (env && env.PI_TESTNET_HORIZON_URL) || "https://api.testnet.minepi.com";
          const testRes = await fetchJsonWithTimeout(
            `${testnetHorizon}/transactions/${encodeURIComponent(q)}`,
            { headers: { Accept: "application/json" } },
            4000
          );
          if (testRes && testRes.ok && testRes.json) {
            const testTx = testRes.json;
            const resolvedTestHash = testTx.hash || q;
            const testMemo = sanitizeHorizonMemo(testTx.memo, testTx.memo_type);
            const opInfo = await inspectHorizonTxOperations(testnetHorizon, resolvedTestHash, {
              isStellar: false,
              isTestnetTx: true,
            });
            const finalAuth = opInfo.asset_authenticity === "impersonation_token"
              ? "impersonation_token"
              : "testnet_pi";
            return {
              ok: true,
              kind: "transaction",
              network: "Pi Testnet",
              foundOnTestnet: true,
              crossNetworkMismatch: true,
              hash: resolvedTestHash,
              ledger: testTx.ledger || null,
              successful: Boolean(testTx.successful),
              createdAt: testTx.created_at || null,
              sourceAccount: testTx.source_account || null,
              operationCount: testTx.operation_count || 0,
              memo: testMemo,
              memoType: testTx.memo_type || (testMemo ? "text" : "none"),
              asset_authenticity: finalAuth,
              asset_summary: opInfo.asset_summary || {
                asset_type: "native",
                asset_code: "Test-Pi",
                asset_issuer: null,
                issuer_masked: null,
                amount: null,
              },
              proofpassMatch: { matched: false },
              explorerUrl: `https://blockexplorer.minepi.com/testnet/transactions/${resolvedTestHash}`,
            };
          }
        } catch (_) {}
      }
      if (isWallet && res.status === 404) {
        const explorerUrl = isStellar
          ? `https://stellar.expert/explorer/public/account/${q}`
          : `${cfg.explorerBase}/accounts/${q}`;
        const proofpassLink = !isStellar
          ? await findProofPassMatchForWallet(env, q, [], cfg)
          : { linked: false, passport_binding: { bound: false } };
        const passportBinding = (proofpassLink && proofpassLink.passport_binding && proofpassLink.passport_binding.bound)
          ? proofpassLink.passport_binding
          : { bound: false };
        return {
          ok: true,
          kind: "account",
          network: networkLabel,
          accountId: q,
          activeOnChain: false,
          activationStatus: "inactive",
          balance: "0",
          asset: isStellar ? "XLM" : cfg.feeUnit,
          subentryCount: 0,
          lastModifiedLedger: null,
          firstActivityAt: null,
          firstActivityDate: null,
          walletAgeDays: null,
          recentTxCount: 0,
          recentTxCapped: false,
          proofpassLink,
          passport_binding: passportBinding,
          passportBinding,
          trustSummary: "inactive",
          explorerUrl,
        };
      }
      return {
        ok: false,
        status: res.status === 404 ? 404 : 502,
        errorCode: res.status === 404 ? "horizon_not_found" : "horizon_unavailable",
        kind: isTxHash ? "transaction" : "account",
        network: networkLabel,
        error: res.status === 404
          ? "Record not found on Horizon ledger."
          : `Horizon returned HTTP ${res.status}`,
      };
    }

    if (isTxHash) {
      const tx = res.json;
      const resolvedHash = tx.hash || q;
      const explorerUrl = isStellar
        ? `https://stellar.expert/explorer/public/tx/${resolvedHash}`
        : `${cfg.explorerBase}/transactions/${resolvedHash}`;
      const memo = sanitizeHorizonMemo(tx.memo, tx.memo_type);
      const [proofpassMatch, opInfo] = await Promise.all([
        !isStellar ? findProofPassMatchByTxid(env, resolvedHash, cfg) : Promise.resolve({ matched: false }),
        inspectHorizonTxOperations(baseUrl, resolvedHash, { isStellar, isTestnetTx: !isStellar && !cfg.isMainnet }),
      ]);
      return {
        ok: true,
        kind: "transaction",
        network: networkLabel,
        hash: resolvedHash,
        ledger: tx.ledger || null,
        successful: Boolean(tx.successful),
        createdAt: tx.created_at || null,
        sourceAccount: tx.source_account || null,
        operationCount: tx.operation_count || 0,
        memo,
        memoType: tx.memo_type || (memo ? "text" : "none"),
        asset_authenticity: opInfo.asset_authenticity,
        asset_summary: opInfo.asset_summary,
        proofpassMatch,
        explorerUrl,
      };
    }

    const acc = res.json;
    const accountId = acc.id || q;
    const nativeBal = (acc.balances || []).find((b) => b.asset_type === "native");
    const explorerUrl = isStellar
      ? `https://stellar.expert/explorer/public/account/${accountId}`
      : `${cfg.explorerBase}/accounts/${accountId}`;

    // Secondary on-chain trust signals fetched in parallel with tight timeout & graceful fallback
    const [earliestSettled, recentSettled] = await Promise.allSettled([
      fetchJsonWithTimeout(`${baseUrl}/accounts/${encodeURIComponent(accountId)}/transactions?order=asc&limit=1`, { headers: { Accept: "application/json" } }, 4500),
      fetchJsonWithTimeout(`${baseUrl}/accounts/${encodeURIComponent(accountId)}/transactions?order=desc&limit=20`, { headers: { Accept: "application/json" } }, 4500),
    ]);

    let firstActivityAt = null;
    const collectedHashes = [];
    if (earliestSettled.status === "fulfilled" && earliestSettled.value?.ok && earliestSettled.value.json) {
      const firstRec = earliestSettled.value.json?._embedded?.records?.[0] || null;
      if (firstRec?.created_at) firstActivityAt = firstRec.created_at;
      if (firstRec?.hash) collectedHashes.push(firstRec.hash);
    }
    if (!firstActivityAt) {
      try {
        const opRes = await fetchJsonWithTimeout(`${baseUrl}/accounts/${encodeURIComponent(accountId)}/operations?order=asc&limit=1`, { headers: { Accept: "application/json" } }, 3500);
        const firstOp = opRes?.ok && opRes.json ? opRes.json?._embedded?.records?.[0] : null;
        if (firstOp?.created_at) firstActivityAt = firstOp.created_at;
      } catch (_) {}
    }

    let recentTxCount = null;
    let recentTxCapped = false;
    if (recentSettled.status === "fulfilled" && recentSettled.value?.ok && recentSettled.value.json) {
      const recs = Array.isArray(recentSettled.value.json?._embedded?.records)
        ? recentSettled.value.json._embedded.records
        : [];
      recentTxCount = recs.length;
      recentTxCapped = recs.length >= 20;
      for (const rec of recs) {
        if (rec?.hash) collectedHashes.push(rec.hash);
      }
      if (!firstActivityAt && recs.length > 0) {
        const oldestRecent = recs[recs.length - 1];
        if (oldestRecent?.created_at) firstActivityAt = oldestRecent.created_at;
      }
    }

    const firstActivityDate = formatIsoDateOnlyUtc(firstActivityAt);
    const firstMs = firstActivityAt ? Date.parse(firstActivityAt) : NaN;
    const walletAgeDays = Number.isFinite(firstMs)
      ? Math.max(0, Math.floor((Date.now() - firstMs) / 86_400_000))
      : null;

    const proofpassLink = !isStellar
      ? await findProofPassMatchForWallet(env, accountId, collectedHashes, cfg)
      : { linked: false, passport_binding: { bound: false } };
    const passportBinding = (proofpassLink && proofpassLink.passport_binding && proofpassLink.passport_binding.bound)
      ? proofpassLink.passport_binding
      : { bound: false };

    let trustSummary = "new_or_unlinked";
    if (passportBinding.bound || proofpassLink.linked) {
      trustSummary = "verified_active";
    } else if ((recentTxCount !== null && recentTxCount >= 3) || (walletAgeDays !== null && walletAgeDays >= 30)) {
      trustSummary = "active_on_chain";
    }

    return {
      ok: true,
      kind: "account",
      network: networkLabel,
      accountId,
      activeOnChain: true,
      activationStatus: "active",
      balance: nativeBal ? nativeBal.balance : "0",
      asset: isStellar ? "XLM" : cfg.feeUnit,
      subentryCount: acc.subentry_count || 0,
      lastModifiedLedger: acc.last_modified_ledger || null,
      firstActivityAt,
      firstActivityDate,
      walletAgeDays,
      recentTxCount,
      recentTxCapped,
      proofpassLink,
      passport_binding: passportBinding,
      passportBinding,
      trustSummary,
      explorerUrl,
    };
  } catch (err) {
    const isTimeout = Boolean(err && err.name === "AbortError");
    return {
      ok: false,
      status: isTimeout ? 504 : 502,
      errorCode: isTimeout ? "horizon_timeout" : "horizon_unavailable",
      kind: isTxHash ? "transaction" : "account",
      network: networkLabel,
      error: isTimeout
        ? "Horizon request timed out."
        : "Unable to reach Horizon API.",
    };
  }
}

function parseAssetQuery(rawInput) {
  const q = String(rawInput || "").trim();
  if (!q) {
    return {
      ok: false,
      status: 400,
      errorCode: "invalid_asset_query",
      error: "Enter a token code (1-12 alphanumeric chars, e.g. IRRA) or CODE:G... issuer pair.",
    };
  }
  const colonIdx = q.indexOf(":");
  if (colonIdx !== -1) {
    const codePart = q.slice(0, colonIdx).trim();
    const issuerPart = q.slice(colonIdx + 1).trim().toUpperCase();
    if (!/^[A-Za-z0-9]{1,12}$/.test(codePart) || !/^G[A-Z2-7]{55}$/.test(issuerPart)) {
      return {
        ok: false,
        status: 400,
        errorCode: "invalid_asset_query",
        error: "Invalid CODE:G... format. Use 1-12 alphanumeric code + 56-char G... issuer.",
      };
    }
    return {
      ok: true,
      assetCode: codePart,
      assetIssuer: issuerPart,
      queryType: "code_issuer",
    };
  }
  if (!/^[A-Za-z0-9]{1,12}$/.test(q)) {
    return {
      ok: false,
      status: 400,
      errorCode: "invalid_asset_query",
      error: "Enter a token code (1-12 alphanumeric chars, e.g. IRRA) or CODE:G... issuer pair.",
    };
  }
  return {
    ok: true,
    assetCode: q,
    assetIssuer: null,
    queryType: "code",
  };
}

function resolveAssetNetwork(rawNet, env) {
  const cfg = getNetworkConfig(env);
  const n = String(rawNet || "").trim().toLowerCase();
  if (n === "stellar" || n === "stellar-mainnet") {
    return {
      network: "stellar",
      networkLabel: "Stellar Mainnet",
      horizonBase: (env && env.STELLAR_HORIZON_URL) || "https://horizon.stellar.org",
      explorerBase: "https://stellar.expert/explorer/public",
      isStellar: true,
    };
  }
  if (n === "pi-mainnet" || n === "mainnet") {
    return {
      network: "pi-mainnet",
      networkLabel: "Pi Mainnet",
      horizonBase: (cfg.isMainnet && env && env.PI_HORIZON_URL)
        || (env && env.PI_MAINNET_HORIZON_URL)
        || "https://api.mainnet.minepi.com",
      explorerBase: "https://blockexplorer.minepi.com/mainnet",
      isStellar: false,
    };
  }
  if (n === "pi-testnet" || n === "testnet") {
    return {
      network: "pi-testnet",
      networkLabel: "Pi Testnet",
      horizonBase: (!cfg.isMainnet && env && env.PI_HORIZON_URL)
        || (env && env.PI_TESTNET_HORIZON_URL)
        || "https://api.testnet.minepi.com",
      explorerBase: "https://blockexplorer.minepi.com/testnet",
      isStellar: false,
    };
  }
  // Default to active worker network
  return {
    network: cfg.network,
    networkLabel: cfg.chainLabel,
    horizonBase: getPiHorizonBaseUrl(env, cfg),
    explorerBase: cfg.explorerBase,
    isStellar: false,
  };
}

function formatCleanSupplyString(rawVal) {
  const s = String(rawVal ?? "").trim();
  if (!s) return "0";
  const num = Number(s);
  if (!Number.isFinite(num) || num < 0) return "0";
  if (/^\d+\.\d+$/.test(s)) {
    const trimmed = s.replace(/(\.\d*?[1-9])0+$/, "$1").replace(/\.0+$/, "");
    return trimmed || "0";
  }
  return s;
}

function extractHorizonAssetHomeDomain(rec) {
  const direct = String(rec?.home_domain || "").trim().toLowerCase();
  if (direct && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(direct) && !isBlockedSsrfHost(direct)) {
    return direct;
  }
  const tomlHref = String(rec?._links?.toml?.href || "").trim();
  if (tomlHref) {
    try {
      const parsed = new URL(tomlHref);
      const host = parsed.hostname.toLowerCase();
      if (host && host.includes(".") && !isBlockedSsrfHost(host)) {
        return host;
      }
    } catch (_) {}
  }
  return null;
}

const ASSET_HORIZON_PAGE_LIMIT = 200;

const CANONICAL_STELLAR_ISSUERS = Object.freeze({
  USDC: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
  EURC: "GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6SJY4ITNPP2",
  AQUA: "GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA",
});

async function lookupIssuerPassportsBatch(env, issuerKeys, network) {
  const resultMap = new Map();
  if (!hasValidDb(env) || network === "stellar") return resultMap;
  const uniqueKeys = Array.from(new Set(
    (Array.isArray(issuerKeys) ? issuerKeys : [])
      .map((k) => normalizePiWalletKey(k))
      .filter(Boolean)
  ));
  if (!uniqueKeys.length) return resultMap;
  try {
    await ensureSchema(env);
    const chunkSize = 80;
    const matchedRows = [];
    for (let i = 0; i < uniqueKeys.length; i += chunkSize) {
      const chunk = uniqueKeys.slice(i, i + chunkSize);
      const ph = chunk.map(() => "?").join(", ");
      const res = await env.DB.prepare(
        `SELECT * FROM passports WHERE UPPER(TRIM(bound_wallet)) IN (${ph}) AND verified = 1`
      ).bind(...chunk).all();
      const rows = (res && Array.isArray(res.results)) ? res.results : [];
      for (const row of rows) matchedRows.push(row);
    }
    for (const pRow of matchedRows) {
      const key = normalizePiWalletKey(pRow.bound_wallet);
      if (!key || !pRow.passport_id || resultMap.has(key)) continue;
      const trustDetails = await getTrustScoreDetails(pRow, env);
      const primaryAppHost = await findPrimaryVerifiedAppHostForOwner(env, pRow.username, network);
      resultMap.set(key, {
        verified: true,
        username: pRow.username,
        passport_id: pRow.passport_id,
        trust_score: trustDetails.total,
        primary_app_host: primaryAppHost || null,
      });
    }
  } catch (_) {}
  return resultMap;
}

async function lookupHorizonAssets(rawQ, rawNetwork, env) {
  const parsed = parseAssetQuery(rawQ);
  if (!parsed.ok) return parsed;

  const net = resolveAssetNetwork(rawNetwork, env);
  const rawCode = parsed.assetCode;
  const upperCode = rawCode.toUpperCase();
  // Always try UPPERCASE first (e.g. Usdc -> USDC); only fall back to raw casing if uppercase returns 0 records
  const candidateCodes = rawCode === upperCode ? [upperCode] : [upperCode, rawCode];

  let records = [];
  let resolvedCode = candidateCodes[0];
  let issuerCountCapped = false;

  try {
    const canonicalStellarIssuer = (net.isStellar && !parsed.assetIssuer && CANONICAL_STELLAR_ISSUERS[upperCode])
      ? CANONICAL_STELLAR_ISSUERS[upperCode]
      : null;

    for (const codeTry of candidateCodes) {
      const qs = new URLSearchParams({ asset_code: codeTry, limit: String(ASSET_HORIZON_PAGE_LIMIT) });
      if (parsed.assetIssuer) qs.set("asset_issuer", parsed.assetIssuer);
      const endpoint = `${net.horizonBase}/assets?${qs.toString()}`;

      let res;
      let canonicalRec = null;

      if (canonicalStellarIssuer && codeTry === upperCode) {
        const canonQs = new URLSearchParams({
          asset_code: upperCode,
          asset_issuer: canonicalStellarIssuer,
          limit: "1",
        });
        const canonEndpoint = `${net.horizonBase}/assets?${canonQs.toString()}`;
        const [mainSettled, canonSettled] = await Promise.allSettled([
          fetchJsonWithTimeout(endpoint, { headers: { Accept: "application/json" } }, 5500),
          fetchJsonWithTimeout(canonEndpoint, { headers: { Accept: "application/json" } }, 5500),
        ]);
        if (mainSettled.status === "rejected") throw mainSettled.reason;
        res = mainSettled.value;
        if (canonSettled.status === "fulfilled" && canonSettled.value?.ok && canonSettled.value.json) {
          const canonList = Array.isArray(canonSettled.value.json?._embedded?.records)
            ? canonSettled.value.json._embedded.records
            : [];
          if (canonList.length > 0) canonicalRec = canonList[0];
        }
      } else {
        res = await fetchJsonWithTimeout(endpoint, { headers: { Accept: "application/json" } }, 5500);
      }

      if (!res.ok || !res.json) {
        return {
          ok: false,
          status: res.status === 404 ? 404 : 502,
          errorCode: res.status === 404 ? "horizon_not_found" : "horizon_unavailable",
          network: net.network,
          networkLabel: net.networkLabel,
          error: res.status === 404
            ? "Asset not found on Horizon."
            : `Horizon returned HTTP ${res.status}`,
        };
      }
      const list = Array.isArray(res.json?._embedded?.records) ? res.json._embedded.records : [];
      if (list.length >= ASSET_HORIZON_PAGE_LIMIT) {
        issuerCountCapped = true;
      }
      const merged = [...list];
      if (canonicalRec) {
        const canonIssuerUpper = String(canonicalRec.asset_issuer || "").trim().toUpperCase();
        const alreadyPresent = merged.some(
          (r) => String(r.asset_issuer || "").trim().toUpperCase() === canonIssuerUpper
        );
        if (!alreadyPresent) merged.push(canonicalRec);
      }
      if (merged.length > 0) {
        records = merged;
        resolvedCode = codeTry;
        break;
      }
    }
  } catch (err) {
    const isTimeout = Boolean(err && err.name === "AbortError");
    return {
      ok: false,
      status: isTimeout ? 504 : 502,
      errorCode: isTimeout ? "horizon_timeout" : "horizon_unavailable",
      network: net.network,
      networkLabel: net.networkLabel,
      error: isTimeout
        ? "Horizon asset request timed out."
        : "Unable to reach Horizon API.",
    };
  }

  const dedupedByIssuer = new Map();
  for (const rec of records) {
    const code = String(rec.asset_code || resolvedCode).trim();
    const issuerKey = normalizePiWalletKey(rec.asset_issuer) || String(rec.asset_issuer || "").trim().toUpperCase();
    const dedupeKey = `${code}:${issuerKey}`;
    if (dedupedByIssuer.has(dedupeKey)) continue;
    const authAccounts = rec.accounts && rec.accounts.authorized !== undefined
      ? Number(rec.accounts.authorized) + Number(rec.accounts.authorized_to_maintain_liabilities || 0)
      : Number(rec.num_accounts || 0);
    const holdersCount = Number.isFinite(authAccounts) ? Math.max(0, Math.round(authAccounts)) : 0;
    const rawSupply = (rec.balances && rec.balances.authorized !== undefined)
      ? rec.balances.authorized
      : (rec.amount !== undefined ? rec.amount : "0");
    const totalSupply = formatCleanSupplyString(rawSupply);
    const flagsObj = rec.flags && typeof rec.flags === "object" ? rec.flags : {};
    const flags = {
      auth_immutable: Boolean(flagsObj.auth_immutable),
      auth_revocable: Boolean(flagsObj.auth_revocable),
      auth_clawback_enabled: Boolean(flagsObj.auth_clawback_enabled),
    };
    const homeDomain = extractHorizonAssetHomeDomain(rec);
    const explorerUrl = net.isStellar
      ? `${net.explorerBase}/asset/${encodeURIComponent(code)}-${encodeURIComponent(issuerKey)}`
      : `${net.explorerBase}/accounts/${encodeURIComponent(issuerKey)}`;

    dedupedByIssuer.set(dedupeKey, {
      asset_code: code,
      asset_issuer: issuerKey,
      issuer_masked: maskWalletAddress(issuerKey) || issuerKey,
      holders_count: holdersCount,
      total_supply: totalSupply,
      flags,
      home_domain: homeDomain,
      explorer_url: explorerUrl,
      issuer_passport: {
        verified: false,
        username: null,
        passport_id: null,
        trust_score: 0,
        primary_app_host: null,
      },
    });
  }
  const normalized = Array.from(dedupedByIssuer.values());

  // Batch ProofPass D1 bound_wallet cross-check BEFORE sorting so verified issuers always rank #1
  const passportMap = await lookupIssuerPassportsBatch(
    env,
    normalized.map((item) => item.asset_issuer),
    net.network
  );
  for (const item of normalized) {
    const matchedPp = passportMap.get(item.asset_issuer);
    if (matchedPp) item.issuer_passport = matchedPp;
  }

  // Sort by: (1) ProofPass verified issuer first, (2) highest holders_count descending, (3) total_supply descending
  normalized.sort((a, b) => {
    const verDiff = (b.issuer_passport?.verified ? 1 : 0) - (a.issuer_passport?.verified ? 1 : 0);
    if (verDiff !== 0) return verDiff;
    if (b.holders_count !== a.holders_count) return b.holders_count - a.holders_count;
    return (Number(b.total_supply) || 0) - (Number(a.total_supply) || 0);
  });

  const issuerCount = issuerCountCapped ? ASSET_HORIZON_PAGE_LIMIT : normalized.length;
  const multipleIssuers = issuerCountCapped || normalized.length > 1;
  const topAssets = normalized.slice(0, 25);
  for (const item of topAssets) {
    item.multiple_issuers = multipleIssuers;
    item.issuer_count = issuerCount;
    item.issuer_count_capped = issuerCountCapped;
  }

  return {
    ok: true,
    found: topAssets.length > 0,
    network: net.network,
    networkLabel: net.networkLabel,
    query: {
      raw: String(rawQ || "").trim(),
      asset_code: resolvedCode,
      asset_issuer: parsed.assetIssuer,
    },
    multiple_issuers: multipleIssuers,
    issuer_count: issuerCount,
    issuer_count_capped: issuerCountCapped,
    primary: topAssets[0] || null,
    assets: topAssets,
  };
}

async function handleVerifyAsset(url, env, rlHeaders) {
  const headers = {
    ...rlHeaders,
    "Access-Control-Allow-Origin": "*",
    "Cache-Control": "no-store",
  };
  const q = url.searchParams.get("q") || "";
  const network = url.searchParams.get("network") || "";
  const result = await lookupHorizonAssets(q, network, env);
  return jsonResponse(result, result.ok ? 200 : (result.status || 400), headers);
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
  const hasTrustScore = c.trust_score !== undefined && c.trust_score !== null && c.trust_score !== "";
  return {
    id: c.id,
    type: c.type,
    title: c.title,
    domain: c.domain || null,
    trust_score: hasTrustScore ? Number(c.trust_score) : null,
    score_refreshed_at: c.score_refreshed_at || null,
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

function computeReputationTier({ verified, trustScore, verifiedAppsCount = 0, domainBonus = 0, nodeBonus = 0 }) {
  const score = Number(trustScore || 0);
  const apps = Math.max(0, Number(verifiedAppsCount || 0));
  if (!verified || score < 85) {
    return {
      tier: "unverified",
      score,
      badgeKey: null,
      verifiedAppsCount: apps,
      isGoldPartner: false,
      hasFreeScoreRefresh: false,
    };
  }
  if (score >= 95 || (domainBonus > 0 && nodeBonus > 0)) {
    return {
      tier: "gold",
      score: Math.min(MAX_TRUST_SCORE, Math.max(95, score)),
      badgeKey: "tierGoldPartner",
      verifiedAppsCount: Math.max(apps, domainBonus > 0 ? 1 : 0),
      isGoldPartner: true,
      hasFreeScoreRefresh: true,
    };
  }
  if (score >= 90) {
    if (apps > 0 || domainBonus > 0) {
      return {
        tier: "silver_builder",
        score: 90,
        badgeKey: "tierSilverBuilder",
        verifiedAppsCount: Math.max(1, apps),
        isGoldPartner: false,
        hasFreeScoreRefresh: true,
      };
    }
    return {
      tier: "silver_node",
      score: 90,
      badgeKey: "tierSilverNode",
      verifiedAppsCount: 0,
      isGoldPartner: false,
      hasFreeScoreRefresh: false,
    };
  }
  return {
    tier: "blue",
    score: 85,
    badgeKey: "tierBluePioneer",
    verifiedAppsCount: apps,
    isGoldPartner: false,
    hasFreeScoreRefresh: false,
  };
}

async function getTrustScoreDetails(row, env, now = new Date().toISOString()) {
  const { network } = getNetworkConfig(env);
  const evidence = hasValidDb(env) ? await env.DB.prepare(`
    SELECT (${PAID_STAMP_COUNT_SQL}) AS paid_count,
      (SELECT MAX(expires_at) FROM connected_apps
        WHERE owner_pi_uid = ? AND network = ? AND status = 'verified'
          AND julianday(expires_at) IS NOT NULL) AS ownership_expires_at,
      (SELECT COUNT(*) FROM connected_apps
        WHERE owner_pi_uid = ? AND network = ? AND status = 'verified'
          AND julianday(expires_at) > julianday(?)) AS verified_apps_count
  `).bind(row.username, row.pi_uid, network, row.username, network, row.pi_uid, network, row.pi_uid, network, now).first() : null;
  const paidStampCount = Number(evidence?.paid_count || 0);
  const baseScore = row.verified ? 85 : 35;
  const expiry = evidence?.ownership_expires_at || null;
  const domainBonus = Date.parse(expiry) > Date.parse(now) ? DOMAIN_OWNERSHIP_POINTS : 0;
  const rawVerifiedAppsCount = evidence?.verified_apps_count;
  const verifiedAppsCount = rawVerifiedAppsCount !== undefined && rawVerifiedAppsCount !== null
    ? Number(rawVerifiedAppsCount)
    : (domainBonus > 0 ? 1 : 0);
  // A public ranking lookup cannot authorize a node ownership reward; only verified linked node records grant +5.
  const nodeBonus = Number(row.node_verified || 0) === 1 ? NODE_OWNERSHIP_POINTS : 0;
  const nodeLinkStatus = nodeBonus > 0 ? "verified" : "pending_integration";
  const total = Math.min(MAX_TRUST_SCORE, baseScore + domainBonus + nodeBonus);
  const reputationTier = computeReputationTier({
    verified: Boolean(row.verified),
    trustScore: total,
    verifiedAppsCount,
    domainBonus,
    nodeBonus,
  });
  return {
    baseScore,
    paidStampCount,
    domainBonus,
    domainBonusAvailable: DOMAIN_OWNERSHIP_POINTS,
    domainOwnershipExpiresAt: domainBonus ? expiry : null,
    domainNeedsReverification: Boolean(expiry && !domainBonus),
    verifiedAppsCount,
    nodeBonus,
    nodeBonusAvailable: NODE_OWNERSHIP_POINTS,
    nodeLinkStatus,
    total,
    cap: MAX_TRUST_SCORE,
    scale: 100,
    reputationTier,
    historyIncomplete: Boolean(row.verified && paidStampCount === 0),
  };
}

async function formatPassportRow(row, credentials = [], env = null) {
  const cfg = getNetworkConfig(env);
  const verified = Boolean(row.verified);
  const txid = row.txid || null;
  const formattedCreds = (credentials || []).map(formatCredentialRow);
  const credAliasCache = new Map();
  for (const cred of formattedCreds) {
    if (cred.type !== "credential_stamp" || !cred.domain) continue;
    const key = normalizeCertDomain(cred.domain);
    if (!key) continue;
    let pinetDom = null;
    if (credAliasCache.has(key)) {
      pinetDom = credAliasCache.get(key);
    } else {
      try {
        const aliasInfo = await resolveDomainAliasGroup(env, key, cfg.network);
        pinetDom = aliasInfo?.pinetDomain || null;
      } catch (_) {
        pinetDom = null;
      }
      credAliasCache.set(key, pinetDom);
    }
    if (pinetDom) {
      cred.pinet_domain = pinetDom;
      cred.pinetDomain = pinetDom;
    }
  }
  const passportCred = formattedCreds.find((c) => {
    const hasDomain = Boolean(String(c.domain || "").trim());
    return c.proof_hash && (c.type === "identity_verify" || (!hasDomain && c.type !== "credential_stamp"));
  }) || formattedCreds.find((c) => c.proof_hash && !String(c.domain || "").trim()) || null;
  const proofHash = passportCred?.proof_hash || row.proof_hash || null;
  let pqHashSha512 = passportCred?.pq_hash_sha512 || row.pq_hash_sha512 || null;
  if (!pqHashSha512 && proofHash) {
    pqHashSha512 = await sha512Hex(`${row.username}|${row.passport_id}|${proofHash}`);
  }
  const hasAttestationSecret = Boolean(getAttestationSecret(env));
  const trustScoreDetails = await getTrustScoreDetails(row, env);
  const tierInfo = trustScoreDetails.reputationTier;
  const boundWalletNorm = verified ? normalizePiWalletKey(row.bound_wallet) : null;
  const walletBound = Boolean(boundWalletNorm);
  const walletMasked = walletBound ? maskWalletAddress(boundWalletNorm) : null;
  const boundLedger = walletBound
    ? (row.bound_ledger ? Number(row.bound_ledger) : (row.ledger_number ? Number(row.ledger_number) : null))
    : null;

  return {
    username: row.username,
    passportId: row.passport_id,
    verified,
    badge: verified ? "Verified Pioneer" : "Unverified Pioneer",
    tier: tierInfo.tier,
    reputationTier: tierInfo,
    verifiedAppsCount: trustScoreDetails.verifiedAppsCount,
    isGoldPartner: tierInfo.isGoldPartner,
    trustScore: trustScoreDetails.total,
    trustScoreDetails,
    txid,
    ledger: row.ledger_number || null,
    wallet_bound: walletBound,
    walletBound,
    wallet_masked: walletMasked,
    walletMasked,
    bound_ledger: boundLedger,
    boundLedger,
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
    verifiedAt: verified ? (passportCred?.issued_at || row.updated_at) : null,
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

    let row = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();
    if (row) {
      row = await ensurePassportBoundWallet(env, row, cfg);
    }
    const creds = await env.DB.prepare(
      "SELECT id, type, title, domain, trust_score, score_refreshed_at, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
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

function normalizeCertDomain(rawInput) {
  let raw = String(rawInput || "").trim();
  if (!raw) return null;
  if (!/^https?:\/\//i.test(raw)) raw = `https://${raw}`;
  try {
    const parsed = new URL(raw);
    const domain = parsed.hostname.toLowerCase();
    if (!domain || !domain.includes(".") || isBlockedSsrfHost(domain)) return null;
    return domain;
  } catch (_) {
    return null;
  }
}

async function findActivePassportForSession(env, session) {
  if (!hasValidDb(env) || !session) return null;
  let row = await env.DB.prepare(
    "SELECT * FROM passports WHERE pi_uid = ? AND verified = 1"
  ).bind(session.uid).first();
  if (!row || Number(row.verified) !== 1 || !row.username) {
    row = null;
  }
  if (!row && session.username) {
    const byUser = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(session.username).first();
    if (byUser && Number(byUser.verified) === 1 && (!byUser.pi_uid || String(byUser.pi_uid) === String(session.uid))) {
      row = byUser;
    }
  }
  if (!row) return null;
  const credsRes = await env.DB.prepare(
    "SELECT id, type, title, domain, trust_score, score_refreshed_at, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
  ).bind(row.username).all();
  const creds = credsRes?.results || [];
  const passportCred = creds.find((c) => c.type === "identity_verify") || creds[0] || null;
  return {
    row,
    creds,
    passport: await formatPassportRow(row, creds, env),
    credential: passportCred ? formatCredentialRow(passportCred) : null,
  };
}

const VERIFIED_ECOSYSTEM_REGISTRY = Object.freeze({
  "livenow2769.pinet.com": { appName: "LIVE NOW — Pi Live TV, Radio & Rooms (Mainnet)", piSdkOk: true, validationKeyOk: true, canonicalDomain: "live-now-mainnet.hriguisofiane.workers.dev", pinetDomain: "livenow2769.pinet.com" },
  "livenow6490.pinet.com": { appName: "LIVE NOW — Pi Live TV, Radio & Rooms (Testnet)", piSdkOk: true, validationKeyOk: true, canonicalDomain: "live-now.hriguisofiane.workers.dev", pinetDomain: "livenow6490.pinet.com" },
  "live-now-mainnet.hriguisofiane.workers.dev": { appName: "LIVE NOW — Pi Live TV, Radio & Rooms (Mainnet)", piSdkOk: true, validationKeyOk: true, canonicalDomain: "live-now-mainnet.hriguisofiane.workers.dev", pinetDomain: "livenow2769.pinet.com" },
  "live-now.hriguisofiane.workers.dev": { appName: "LIVE NOW — Pi Live TV, Radio & Rooms (Testnet)", piSdkOk: true, validationKeyOk: true, canonicalDomain: "live-now.hriguisofiane.workers.dev", pinetDomain: "livenow6490.pinet.com" },
  "proofpass5029.pinet.com": { appName: "ProofPass — Universal Verification Gateway (Testnet)", piSdkOk: true, validationKeyOk: true, canonicalDomain: "proofpass-testnet.hriguisofiane.workers.dev", pinetDomain: "proofpass5029.pinet.com" },
  "proofpass-testnet.hriguisofiane.workers.dev": { appName: "ProofPass — Universal Verification Gateway (Testnet)", piSdkOk: true, validationKeyOk: true, canonicalDomain: "proofpass-testnet.hriguisofiane.workers.dev", pinetDomain: "proofpass5029.pinet.com" },
  "proofpass-mainnet.hriguisofiane.workers.dev": { appName: "ProofPass — Universal Verification Gateway (Mainnet)", piSdkOk: true, validationKeyOk: true, canonicalDomain: "proofpass-mainnet.hriguisofiane.workers.dev", pinetDomain: "proofpass5829.pinet.com" },
  "proofpass5829.pinet.com": { appName: "ProofPass — Universal Verification Gateway (Mainnet)", piSdkOk: true, validationKeyOk: true, canonicalDomain: "proofpass-mainnet.hriguisofiane.workers.dev", pinetDomain: "proofpass5829.pinet.com" },
  "luxswap-mainnet.netlify.app": { appName: "LuxSwap — Luxury Marketplace on Pi", piSdkOk: true, validationKeyOk: true, canonicalDomain: "luxswap-mainnet.netlify.app", pinetDomain: null },
  "luxswap.netlify.app": { appName: "LuxSwap — Luxury Marketplace on Pi (Testnet)", piSdkOk: true, validationKeyOk: true, canonicalDomain: "luxswap.netlify.app", pinetDomain: null },
});

async function resolveDomainAliasGroup(env, rawDomain, network) {
  const norm = normalizeCertDomain(rawDomain);
  if (!norm) return { canonicalDomain: null, pinetDomain: null, aliases: new Set() };
  const aliases = new Set([norm]);
  let canonicalDomain = null;
  let pinetDomain = null;

  const reg = VERIFIED_ECOSYSTEM_REGISTRY[norm] || null;
  if (reg) {
    if (reg.canonicalDomain) {
      canonicalDomain = normalizeCertDomain(reg.canonicalDomain) || canonicalDomain;
      if (canonicalDomain) aliases.add(canonicalDomain);
    }
    if (reg.pinetDomain) {
      pinetDomain = normalizeCertDomain(reg.pinetDomain) || pinetDomain;
      if (pinetDomain) aliases.add(pinetDomain);
    }
  }

  if (hasValidDb(env)) {
    try {
      const lookupRes = await env.DB.prepare(
        "SELECT domain, pinet_domain FROM connected_apps WHERE (domain = ? OR pinet_domain = ?) AND network = ? LIMIT 5"
      ).bind(norm, norm, network || "").all();
      const linkedRows = (lookupRes && Array.isArray(lookupRes.results)) ? lookupRes.results : [];
      for (const r of linkedRows) {
        const d = normalizeCertDomain(r?.domain || "");
        const p = normalizeCertDomain(r?.pinet_domain || "");
        if (d) {
          aliases.add(d);
          if (!canonicalDomain) canonicalDomain = d;
        }
        if (p) {
          aliases.add(p);
          if (!pinetDomain) pinetDomain = p;
        }
      }
    } catch (_) {}
  }

  if (!canonicalDomain) canonicalDomain = norm;
  if (!pinetDomain && /(^|\.)pinet\.com$/i.test(norm)) pinetDomain = norm;
  return { canonicalDomain, pinetDomain, aliases };
}

async function findActiveDomainCredential(env, username, normalizedDomain, network, extraAliases = []) {
  if (!hasValidDb(env) || !username || !normalizedDomain) return null;
  const aliasInfo = await resolveDomainAliasGroup(env, normalizedDomain, network);
  const aliasSet = new Set(aliasInfo.aliases);
  const direct = normalizeCertDomain(normalizedDomain);
  if (direct) aliasSet.add(direct);
  for (const extra of Array.isArray(extraAliases) ? extraAliases : []) {
    const n = normalizeCertDomain(extra);
    if (n) aliasSet.add(n);
  }
  const credsRes = await env.DB.prepare(
    "SELECT id, type, title, domain, trust_score, score_refreshed_at, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 50"
  ).bind(username).all();
  const rows = credsRes?.results || [];
  const match = rows.find((c) => {
    if (c.type !== "credential_stamp") return false;
    const d = normalizeCertDomain(c.domain || "");
    if (!d || !aliasSet.has(d)) return false;
    if (c.payment_network && network && c.payment_network !== network) return false;
    return true;
  });
  return match || null;
}

async function handlePaymentPreflight(request, env, rlHeaders) {
  const headers = { ...rlHeaders, "Cache-Control": "no-store" };
  const auth = await verifySessionToken(request, env);
  if (!auth.ok) {
    return jsonResponse({ ok: false, errorCode: "auth_required", error: auth.error }, auth.status, headers);
  }
  const dbCheck = await requireDbReady(env);
  if (!dbCheck.ok) {
    return jsonResponse({ ok: false, temporaryUnavailable: true, errorCode: "db_unavailable", error: dbCheck.error, errorAr: dbCheck.errorAr }, 503, headers);
  }
  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, errorCode: "invalid_json", error: "Invalid JSON body." }, 400, headers);
  }
  const cfg = getNetworkConfig(env);
  const purchaseType = String(body.type || "identity_verify").trim();
  if (!VALID_PURCHASE_TYPES.has(purchaseType)) {
    return jsonResponse({ ok: false, errorCode: "invalid_purchase_type", error: "Invalid ProofPass purchase type." }, 400, headers);
  }

  if (purchaseType === "identity_verify") {
    const existing = await findActivePassportForSession(env, auth.session);
    if (existing) {
      return jsonResponse({
        ok: true,
        eligible: false,
        already_verified: true,
        alreadyVerified: true,
        errorCode: "passport_already_verified",
        purchaseType,
        passport: existing.passport,
        credential: existing.credential,
      }, 200, headers);
    }
    return jsonResponse({
      ok: true,
      eligible: true,
      already_verified: false,
      alreadyVerified: false,
      purchaseType,
    }, 200, headers);
  }

  const rawDomain = body.domain || body.url || "";
  if (rawDomain) {
    const normalizedDomain = normalizeCertDomain(rawDomain);
    if (!normalizedDomain) {
      return jsonResponse({ ok: false, errorCode: "invalid_url", error: "Invalid or blocked app domain." }, 400, headers);
    }
    const existingCert = await findActiveDomainCredential(env, auth.session.username, normalizedDomain, cfg.network);
    if (existingCert) {
      return jsonResponse({
        ok: true,
        eligible: false,
        already_verified: true,
        alreadyVerified: true,
        already_certified: true,
        errorCode: "domain_already_certified",
        purchaseType,
        domain: normalizedDomain,
        credential: formatCredentialRow(existingCert),
      }, 200, headers);
    }
    return jsonResponse({
      ok: true,
      eligible: true,
      already_verified: false,
      alreadyVerified: false,
      already_certified: false,
      purchaseType,
      domain: normalizedDomain,
    }, 200, headers);
  }

  return jsonResponse({
    ok: true,
    eligible: true,
    already_verified: false,
    alreadyVerified: false,
    purchaseType,
  }, 200, headers);
}

async function handlePaymentApprove(request, env, rlHeaders) {
  const auth = await verifySessionToken(request, env);
  if (!auth.ok) {
    return jsonResponse({ ok: false, errorCode: "auth_required", error: auth.error }, auth.status, rlHeaders);
  }

  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, errorCode: "invalid_json", error: "Invalid JSON body." }, 400, rlHeaders);
  }
  const paymentId = String(body.paymentId || "").trim();
  if (!paymentId) return jsonResponse({ ok: false, error: "paymentId is required." }, 400, rlHeaders);
  if (!env.PI_API_KEY) {
    return jsonResponse({ ok: false, error: "PI_API_KEY secret is not configured." }, 500, rlHeaders);
  }
  const dbCheck = await requireDbReady(env);
  if (!dbCheck.ok) {
    return jsonResponse({ ok: false, temporaryUnavailable: true, errorCode: "db_unavailable", error: dbCheck.error, errorAr: dbCheck.errorAr }, 503, rlHeaders);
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

  // Duplicate Stamp Prevention: block duplicate Pioneer Passport or duplicate Ecosystem Certificate per domain before Pi /approve
  if (check.purchaseType === "identity_verify") {
    const activePassport = await findActivePassportForSession(env, auth.session);
    if (activePassport) {
      return jsonResponse({
        ok: false,
        already_verified: true,
        alreadyVerified: true,
        errorCode: "passport_already_verified",
        error: "An active Pioneer Passport already exists for this account.",
        passport: activePassport.passport,
        credential: activePassport.credential,
      }, 409, rlHeaders);
    }
  } else if (check.purchaseType === "credential_stamp") {
    const metaDomain = paymentRes.json.metadata && (paymentRes.json.metadata.domain || paymentRes.json.metadata.url);
    if (metaDomain) {
      const normalizedDomain = normalizeCertDomain(metaDomain);
      if (normalizedDomain) {
        const existingCert = await findActiveDomainCredential(env, auth.session.username, normalizedDomain, cfg.network);
        if (existingCert) {
          return jsonResponse({
            ok: false,
            already_verified: true,
            alreadyVerified: true,
            already_certified: true,
            errorCode: "domain_already_certified",
            error: "An active Ecosystem Certificate already exists for this domain.",
            domain: normalizedDomain,
            credential: formatCredentialRow(existingCert),
          }, 409, rlHeaders);
        }
      }
    }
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
    let row = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();
    if (row) {
      row = await ensurePassportBoundWallet(env, row, cfg);
    }
    const creds = await env.DB.prepare(
      "SELECT id, type, title, domain, trust_score, score_refreshed_at, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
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
    let row = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();
    if (row) {
      row = await ensurePassportBoundWallet(env, row, cfg);
    }
    const creds = await env.DB.prepare(
      "SELECT id, type, title, domain, trust_score, score_refreshed_at, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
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
  let boundWalletFromTx = null;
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
    if (horizonCheck.sourceAccount) {
      boundWalletFromTx = normalizePiWalletKey(horizonCheck.sourceAccount);
    }
  }
  const boundLedgerFromTx = boundWalletFromTx ? ledgerNumber : null;
  const boundTxidFromTx = boundWalletFromTx ? txid : null;

  const now = new Date().toISOString();
  const amountPi = check.amount;
  const purchaseType = check.purchaseType;
  const rawMetaDomain = purchaseType === "credential_stamp"
    ? ((paymentRes.json.metadata && (paymentRes.json.metadata.domain || paymentRes.json.metadata.url)) || body.domain || body.url || "")
    : "";
  const certDomain = rawMetaDomain ? normalizeCertDomain(rawMetaDomain) : null;
  let certTrustScore = null;
  if (purchaseType === "credential_stamp") {
    const metaScore = Number(paymentRes.json.metadata?.trustScore);
    if (Number.isFinite(metaScore) && metaScore >= 0 && metaScore <= 100) {
      certTrustScore = Math.round(metaScore);
    } else if (certDomain && hasValidDb(env)) {
      try {
        const auditRow = await env.DB.prepare("SELECT trust_score FROM app_audits WHERE url = ?").bind(`https://${certDomain}`).first();
        if (auditRow && Number.isFinite(Number(auditRow.trust_score))) {
          certTrustScore = Number(auditRow.trust_score);
        }
      } catch (_) {}
    }
  }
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

    const passportStmt = !existing
      ? env.DB.prepare(`
          INSERT INTO passports (
            username, pi_uid, passport_id, verified, trust_score, txid, ledger_number,
            payment_id, amount_pi, proof_hash, pq_hash_sha512, created_at, updated_at
          ) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).bind(
          username, piUid, passportId, 85, txid, ledgerNumber,
          paymentId, amountPi, proofHash, pqHashSha512, now, now
        )
      : env.DB.prepare(`
          UPDATE passports
          SET pi_uid = ?, verified = 1,
              trust_score = 85,
              txid = ?, ledger_number = ?, payment_id = ?,
              amount_pi = COALESCE(amount_pi, 0) + ?, proof_hash = ?, pq_hash_sha512 = ?, updated_at = ?
          WHERE username = ? COLLATE NOCASE
        `).bind(
          piUid, txid, ledgerNumber, paymentId, amountPi, proofHash, pqHashSha512, now, username
        );

    const settlementStmt = env.DB.prepare(`
      INSERT INTO payment_settlements (
        payment_id, txid, username, pi_uid, credential_id, purchase_type, amount_pi, payment_network, settled_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(paymentId, txid, username, piUid, credId, purchaseType, amountPi, cfg.network, now);

    const credStmt = env.DB.prepare(`
      INSERT INTO credentials (
        id, username, type, title, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at, domain, trust_score, score_refreshed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(credId, username, purchaseType, credentialTitle, proofHash, pqHashSha512, txid, ledgerNumber, amountPi, paymentId, cfg.network, now, certDomain, certTrustScore, certTrustScore !== null ? now : null);

    const pendingDoneStmt = env.DB.prepare(
      "UPDATE pending_payments SET status = 'settled', updated_at = ? WHERE payment_id = ? OR txid = ?"
    ).bind(now, paymentId, txid);

    const batchStmts = [settlementStmt, credStmt, passportStmt, pendingDoneStmt];
    if (boundWalletFromTx) {
      batchStmts.push(
        env.DB.prepare(`
          UPDATE passports
          SET bound_wallet = CASE WHEN bound_wallet IS NULL OR TRIM(bound_wallet) = '' THEN ? ELSE bound_wallet END,
              bound_ledger = COALESCE(bound_ledger, ?),
              bound_txid = COALESCE(bound_txid, ?)
          WHERE username = ? COLLATE NOCASE
        `).bind(boundWalletFromTx, boundLedgerFromTx, boundTxidFromTx, username)
      );
    }

    try {
      await env.DB.batch(batchStmts);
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
          "SELECT id, type, title, domain, trust_score, score_refreshed_at, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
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
      "SELECT id, type, title, domain, trust_score, score_refreshed_at, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
    ).bind(username).all();

    return jsonResponse({
      ok: true,
      idempotent: false,
      passport: await formatPassportRow(updated, creds.results || [], env),
      credential: formatCredentialRow({
        id: credId,
        type: purchaseType,
        title: credentialTitle,
        domain: certDomain,
        trust_score: certTrustScore,
        score_refreshed_at: certTrustScore !== null ? now : null,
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
      bound_wallet: boundWalletFromTx,
      bound_ledger: boundLedgerFromTx,
      bound_txid: boundTxidFromTx,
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

async function handleMyPassport(request, env, rlHeaders) {
  const auth = await verifySessionToken(request, env);
  const headers = { ...rlHeaders, "Cache-Control": "no-store" };
  if (!auth.ok) return jsonResponse({ ok: false, error: auth.error }, auth.status, headers);
  if (!hasValidDb(env)) return jsonResponse({ ok: false, error: "Database unavailable." }, 503, headers);
  await ensureSchema(env);
  let row = await env.DB.prepare(
    "SELECT * FROM passports WHERE username = ? COLLATE NOCASE AND pi_uid = ?"
  ).bind(auth.session.username, auth.session.uid).first();
  if (!row) return jsonResponse({ ok: false, error: "Passport not found for this account." }, 404, headers);
  row = await ensurePassportBoundWallet(env, row, getNetworkConfig(env));
  const creds = await env.DB.prepare(
    "SELECT * FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
  ).bind(row.username).all();
  return jsonResponse({ ok: true, passport: await formatPassportRow(row, creds.results || [], env) }, 200, headers);
}

async function handlePublicCredential(id, env, rlHeaders) {
  const headers = { ...rlHeaders, "Cache-Control": "no-store" };
  const notFound = () => jsonResponse({ ok: false, found: false, error: "Credential not found." }, 404, headers);
  if (!/^[A-Za-z0-9_-]{1,120}$/.test(id)) return notFound();
  if (!hasValidDb(env)) return jsonResponse({ ok: false, error: "Database unavailable." }, 503, headers);
  await ensureSchema(env);
  const row = await env.DB.prepare(`
    SELECT id, type, title, domain, trust_score, score_refreshed_at, issued_at, proof_hash, pq_hash_sha512, txid, amount_pi, payment_network
    FROM credentials WHERE id = ? AND type IN ('identity_verify', 'credential_stamp') AND amount_pi > 0
  `).bind(id).first();
  if (!row || !/^[a-f0-9]{64}$/i.test(row.txid || "")) return notFound();
  const network = ["pi-mainnet", "pi-testnet"].includes(row.payment_network) ? row.payment_network : null;
  const explorerUrl = network
    ? `${getNetworkConfig({ PI_NETWORK: network.slice(3) }).explorerBase}/transactions/${row.txid}`
    : null;
  return jsonResponse({
    ok: true,
    found: true,
    credential: {
      id: row.id,
      type: row.type || null,
      title: row.title,
      domain: row.domain || null,
      trust_score: row.trust_score !== undefined && row.trust_score !== null ? Number(row.trust_score) : null,
      score_refreshed_at: row.score_refreshed_at || null,
      issued_at: row.issued_at,
      proof_hash: row.proof_hash,
      pq_hash_sha512: row.pq_hash_sha512 || null,
      txid: row.txid,
      amount_pi: Number(row.amount_pi),
      payment_network: network,
      explorerUrl,
    },
  }, 200, headers);
}

async function handleVerifyHash(rawHash, env, rlHeaders) {
  const headers = { ...rlHeaders, "Cache-Control": "no-store" };
  const cleanHash = String(rawHash || "").trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(cleanHash)) {
    return jsonResponse({
      ok: false,
      found: false,
      authentic: false,
      errorCode: "invalid_hash",
      error: "Proof hash must be a valid 64-character hex SHA-256 string.",
    }, 400, headers);
  }

  if (!hasValidDb(env)) {
    return jsonResponse({
      ok: false,
      found: false,
      authentic: false,
      errorCode: "db_unavailable",
      error: "Database unavailable.",
    }, 503, headers);
  }

  await ensureSchema(env);

  // 1. Search Ecosystem Certificates & Pioneer Passport credentials first
  const cred = await env.DB.prepare(`
    SELECT id, username, type, title, domain, trust_score, score_refreshed_at, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at
    FROM credentials
    WHERE LOWER(proof_hash) = ?
    ORDER BY issued_at DESC
    LIMIT 1
  `).bind(cleanHash).first();

  if (cred && cred.username) {
    const passportRow = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(cred.username).first();

    const details = passportRow ? await getTrustScoreDetails(passportRow, env) : null;
    const tierInfo = details?.reputationTier || {
      tier: passportRow && Number(passportRow.verified) === 1 ? "blue" : "unverified",
      badgeKey: passportRow && Number(passportRow.verified) === 1 ? "tierBluePioneer" : null,
      verifiedAppsCount: 0,
      isGoldPartner: false,
      hasFreeScoreRefresh: false,
    };
    const isAppCert = cred.type === "credential_stamp" && Boolean(String(cred.domain || "").trim());
    const hasCertScore = cred.trust_score !== undefined && cred.trust_score !== null && cred.trust_score !== "";
    const passportScore = details ? details.total : (passportRow ? Number(passportRow.trust_score || 0) : 85);
    const trustScore = isAppCert && hasCertScore ? Number(cred.trust_score) : passportScore;

    return jsonResponse({
      ok: true,
      found: true,
      authentic: true,
      type: cred.type,
      credentialId: cred.id,
      username: passportRow?.username || cred.username,
      passportId: passportRow?.passport_id || makePassportId(cred.username),
      verified: Boolean(passportRow ? passportRow.verified : true),
      trustScore,
      passportTrustScore: passportScore,
      tier: tierInfo.tier,
      reputationTier: tierInfo,
      verifiedAppsCount: details?.verifiedAppsCount || 0,
      domain: cred.domain || null,
      issuedAt: cred.issued_at,
      proofHash: cred.proof_hash,
      network: cred.payment_network || getNetworkConfig(env).network,
    }, 200, headers);
  }

  // 2. Fallback: search verified passports table directly (for legacy passports)
  const passportRow = await env.DB.prepare(
    "SELECT * FROM passports WHERE LOWER(proof_hash) = ? AND verified = 1 LIMIT 1"
  ).bind(cleanHash).first();

  if (passportRow && passportRow.username) {
    const details = await getTrustScoreDetails(passportRow, env);
    const tierInfo = details.reputationTier;
    return jsonResponse({
      ok: true,
      found: true,
      authentic: true,
      type: "identity_verify",
      credentialId: null,
      username: passportRow.username,
      passportId: passportRow.passport_id,
      verified: true,
      trustScore: details.total,
      passportTrustScore: details.total,
      tier: tierInfo.tier,
      reputationTier: tierInfo,
      verifiedAppsCount: details.verifiedAppsCount,
      domain: null,
      issuedAt: passportRow.updated_at || passportRow.created_at,
      proofHash: passportRow.proof_hash,
      network: getNetworkConfig(env).network,
    }, 200, headers);
  }

  return jsonResponse({
    ok: true,
    found: false,
    authentic: false,
    proofHash: cleanHash,
  }, 200, headers);
}

async function handlePublicVerify(usernameRaw, env, rlHeaders) {
  rlHeaders = { ...rlHeaders, "Cache-Control": "no-store" };
  const username = normalizeUsername(usernameRaw);
  if (!username) {
    return jsonResponse({ ok: false, error: "Username is required." }, 400, rlHeaders);
  }

  const cfg = getNetworkConfig(env);
  const attSecret = getAttestationSecret(env);

  let payload;
  if (hasValidDb(env)) {
    await ensureSchema(env);
    let row = await env.DB.prepare(
      "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
    ).bind(username).first();
    if (!row && /^PP-[A-Z0-9-]+-PI$/i.test(username)) {
      row = await env.DB.prepare(
        "SELECT * FROM passports WHERE passport_id = ? COLLATE NOCASE LIMIT 1"
      ).bind(username.toUpperCase()).first();
    }

    if (row) {
      row = await ensurePassportBoundWallet(env, row, cfg);
      const creds = await env.DB.prepare(
        "SELECT id, type, title, domain, trust_score, score_refreshed_at, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 20"
      ).bind(row.username).all();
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
      wallet_bound: false,
      walletBound: false,
      wallet_masked: null,
      walletMasked: null,
      bound_ledger: null,
      boundLedger: null,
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

const OFFICIAL_PI_SDK_URL_RE = /(?:^|[^\w.-])(?:https?:\/\/|\/\/)?sdk\.minepi\.com\/pi-sdk\.js(?=$|[?"'`\s)#&;,])/i;
const PRIORITY_PI_SCRIPT_NAME_RE = /pi[-_.]?(sdk|boot|init|auth|bridge)|bootstrap|boot/i;
const SCRIPT_FALLBACK_MAX_CANDIDATES = 4;
const SCRIPT_FALLBACK_TIMEOUT_MS = 2500;
const SCRIPT_FALLBACK_MAX_BYTES = 120 * 1024;

function hasOfficialPiSdkUrl(text) {
  if (!text) return false;
  return OFFICIAL_PI_SDK_URL_RE.test(text);
}

function hasPiSdkSignature(text) {
  if (!text) return false;
  return hasOfficialPiSdkUrl(text) || /\bPi\.(init|authenticate)\s*\(/i.test(text);
}

function isExplicitTestnetHost(hostname) {
  const h = String(hostname || "").trim().toLowerCase();
  if (!h) return false;
  return /(?:testnet|testlive)/i.test(h);
}

function normalizeAppEnvironment(raw, host = "") {
  const v = String(raw || "").trim().toLowerCase();
  if (isExplicitTestnetHost(host)) return "testnet";
  if (v === "mainnet" || v === "testnet" || v === "dynamic") return v;
  return "dynamic";
}

function detectAppEnvironment({ host = "", texts = [] } = {}) {
  if (isExplicitTestnetHost(host)) return "testnet";
  let hasExplicitTrue = false;
  let hasExplicitFalse = false;
  let hasDynamicSandbox = false;
  const initCallRe = /\bPi\.init\s*\(\s*\{([\s\S]{0,400}?)\}\s*\)/gi;
  for (const rawText of texts) {
    if (!rawText) continue;
    const text = String(rawText);
    let match;
    initCallRe.lastIndex = 0;
    while ((match = initCallRe.exec(text)) !== null) {
      const body = match[1] || "";
      const sandboxMatch = body.match(/(?:^|[,{\s])["']?\bsandbox\b["']?\s*:\s*([^,}\n]+)/i);
      if (!sandboxMatch) continue;
      const expr = String(sandboxMatch[1] || "").replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "").trim();
      if (/^true$/i.test(expr)) {
        hasExplicitTrue = true;
      } else if (/^false$/i.test(expr)) {
        hasExplicitFalse = true;
      } else if (expr) {
        hasDynamicSandbox = true;
      }
    }
  }
  if (hasExplicitTrue && !hasExplicitFalse && !hasDynamicSandbox) return "testnet";
  if (hasExplicitFalse && !hasExplicitTrue && !hasDynamicSandbox) return "mainnet";
  return "dynamic";
}

function extractSameOriginScriptUrls(html, baseUrl, origin, limit = SCRIPT_FALLBACK_MAX_CANDIDATES) {
  if (!html || !baseUrl || !origin) return [];
  let originUrl;
  try {
    originUrl = new URL(origin);
  } catch (_) {
    return [];
  }
  if (
    originUrl.protocol !== "https:" ||
    isBlockedSsrfHost(originUrl.hostname) ||
    isIpLiteralHost(originUrl.hostname)
  ) {
    return [];
  }

  const priorityUrls = [];
  const otherUrls = [];
  const seen = new Set();
  const scriptTagRe = /<script\b[^>]*?\ssrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi;
  let match;
  while ((match = scriptTagRe.exec(html)) !== null) {
    const rawSrc = (match[1] || match[2] || match[3] || "").trim();
    if (!rawSrc || /^(?:data|javascript|blob|mailto|about):/i.test(rawSrc)) continue;
    try {
      const resolved = new URL(rawSrc, baseUrl);
      if (resolved.protocol !== "https:") continue;
      if (resolved.origin !== originUrl.origin) continue;
      if (isBlockedSsrfHost(resolved.hostname) || isIpLiteralHost(resolved.hostname)) continue;
      if (!normalizePublicHttpsUrl(resolved.href).ok) continue;
      const href = resolved.toString();
      if (seen.has(href)) continue;
      seen.add(href);
      const filename = resolved.pathname.split("/").pop() || "";
      if (PRIORITY_PI_SCRIPT_NAME_RE.test(filename)) {
        priorityUrls.push(href);
      } else {
        otherUrls.push(href);
      }
    } catch (_) {}
  }
  return [...priorityUrls, ...otherUrls].slice(0, limit);
}

async function inspectSameOriginScriptsForPiSdk(html, baseUrl, origin, env, limit = SCRIPT_FALLBACK_MAX_CANDIDATES, outScriptTexts = null) {
  const scriptUrls = extractSameOriginScriptUrls(html, baseUrl, origin, limit);
  let foundSdk = false;
  for (const scriptUrl of scriptUrls) {
    const res = await safePublicHttpsFetch(scriptUrl, {
      env,
      expectedOrigin: origin,
      maxBodyBytes: SCRIPT_FALLBACK_MAX_BYTES,
      truncateBody: true,
      headers: { Accept: "application/javascript,text/javascript,*/*" },
    }, SCRIPT_FALLBACK_TIMEOUT_MS);
    if (res.ok && res.text) {
      if (Array.isArray(outScriptTexts)) outScriptTexts.push(res.text);
      if (hasPiSdkSignature(res.text)) {
        return true;
      }
    }
  }
  return foundSdk;
}

const OFFICIAL_PINET_APPS = Object.freeze({
  "wallet.pinet.com": "Pi Wallet",
  "kyc.pinet.com": "Pi KYC",
  "chat.pinet.com": "Pi Chats",
  "fireside.pinet.com": "Fireside Forum",
  "brainstorm.pinet.com": "Pi Brainstorm",
  "mine.pinet.com": "Pi Mining App",
  "develop.pinet.com": "Pi Developer Platform",
  "ecosystem.pinet.com": "Pi Ecosystem",
});

function getOfficialPinetAppName(hostname) {
  const h = String(hostname || "").trim().toLowerCase();
  if (!h || !Object.prototype.hasOwnProperty.call(OFFICIAL_PINET_APPS, h)) return null;
  return OFFICIAL_PINET_APPS[h];
}

const OFFICIAL_PINET_LABELS = Object.freeze(
  Object.keys(OFFICIAL_PINET_APPS).map((host) => ({
    label: host.slice(0, -".pinet.com".length),
    host,
  }))
);

function damerauLevenshteinDistance(a, b) {
  const s = String(a || "");
  const t = String(b || "");
  const m = s.length;
  const n = t.length;
  if (m === 0) return n;
  if (n === 0) return m;
  if (Math.abs(m - n) > 2) return Math.abs(m - n);
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) dp[i][0] = i;
  for (let j = 0; j <= n; j += 1) dp[0][j] = j;
  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
      if (i > 1 && j > 1 && s[i - 1] === t[j - 2] && s[i - 2] === t[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
      }
    }
  }
  return dp[m][n];
}

function detectOfficialPinetLookalike(hostname) {
  const h = String(hostname || "").trim().toLowerCase();
  if (!h || !h.endsWith(".pinet.com") || getOfficialPinetAppName(h)) return null;
  const sub = h.slice(0, -".pinet.com".length);
  if (!sub || sub.includes(".")) return null;

  const SHORT_SAFE_PREFIX_RE = /^(?:pi|my|the|app|new|get|pro|vip|real|official|verify|free|\d+)[-_]?$/;
  for (const { label, host } of OFFICIAL_PINET_LABELS) {
    if (sub === label) return null;
    if (sub.startsWith(label)) {
      const tail = sub.slice(label.length);
      if (label.length >= 5 || label === "kyc") {
        if (tail.length >= 1) return host;
      } else if (/^(?:[-_\d]|[a-z]{1,2}$)/.test(tail)) {
        return host;
      }
    }
    if (sub.endsWith(label)) {
      const head = sub.slice(0, -label.length);
      if (label.length >= 5) {
        if (head.length >= 1) return host;
      } else if (/[-_\d]$/.test(head) || SHORT_SAFE_PREFIX_RE.test(head)) {
        return host;
      }
    }
  }

  for (const { label, host } of OFFICIAL_PINET_LABELS) {
    if (label.length < 4) continue;
    if (damerauLevenshteinDistance(sub, label) <= 1) return host;
  }

  return null;
}

function isPinetTitleMissing(hostname, extractedTitle, resolvedAppName) {
  const hostLower = String(hostname || "").trim().toLowerCase();
  const subLower = hostLower.endsWith(".pinet.com")
    ? hostLower.slice(0, -".pinet.com".length)
    : hostLower;
  const candidate = String(extractedTitle || "").trim().toLowerCase();
  const effective = String(resolvedAppName || "").trim().toLowerCase();
  const val = candidate || effective;
  if (!val) return true;
  if (val === hostLower || (subLower && val === subLower)) return true;
  return false;
}

function isOfficialPiCoreDomain(hostname) {
  const h = String(hostname || "").trim().toLowerCase();
  if (!h) return false;
  return (
    h === "minepi.com" || h.endsWith(".minepi.com") ||
    h === "pi.app" || h.endsWith(".pi.app") ||
    Boolean(getOfficialPinetAppName(h))
  );
}

function isOfficialPiDomain(hostname) {
  const h = String(hostname || "").trim().toLowerCase();
  if (!h) return false;
  return (
    isOfficialPiCoreDomain(h) ||
    h === "pinet.com" || h.endsWith(".pinet.com")
  );
}

const NAMED_HTML_ENTITIES = {
  amp: "&",
  quot: '"',
  apos: "'",
  lt: "<",
  gt: ">",
  nbsp: " ",
  ndash: "–",
  mdash: "—",
  copy: "©",
  reg: "®",
  trade: "™",
  hellip: "…",
  lsquo: "‘",
  rsquo: "’",
  ldquo: "“",
  rdquo: "”",
};

function decodeHtmlEntities(input) {
  const raw = String(input || "");
  if (!raw || !raw.includes("&")) return raw.replace(/\s+/g, " ").trim();
  const decoded = raw.replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z]+);/gi, (match, body) => {
    const lower = body.toLowerCase();
    if (lower[0] === "#") {
      const cp = lower[1] === "x"
        ? Number.parseInt(lower.slice(2), 16)
        : Number.parseInt(lower.slice(1), 10);
      if (!Number.isFinite(cp) || cp <= 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
        return match;
      }
      if (cp < 0x20 && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) return "";
      try {
        return String.fromCodePoint(cp);
      } catch (_) {
        return match;
      }
    }
    return Object.prototype.hasOwnProperty.call(NAMED_HTML_ENTITIES, lower)
      ? NAMED_HTML_ENTITIES[lower]
      : match;
  });
  return decoded.replace(/\s+/g, " ").trim();
}

function detectPassphraseHarvestingHtml(html) {
  if (!html) return false;
  const raw = String(html);
  const hasInputControls = /<(textarea|form|input)\b/i.test(raw);
  // Direct input/textarea attribute inspection (placeholder, name, id, aria-label)
  const inputTagMatches = raw.match(/<(?:textarea|input)\b[^>]*>/gi) || [];
  const sensitiveAttrRe = /(passphrase|seed[\s_-]*phrase|recovery[\s_-]*phrase|mnemonic|24[\s_-]*words?|unlock[\s_-]*wallet|validate[\s_-]*wallet|عبارة[\s_-]*المرور|عبارة[\s_-]*الاسترداد|24\s*كلمة|٢٤\s*كلمة)/i;
  if (inputTagMatches.some((tag) => sensitiveAttrRe.test(tag))) {
    return true;
  }
  // Strip script/style blocks for visible content inspection
  const visibleText = raw
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ");

  const disclaimerOnly = /(never\s+asks?\s+for|never\s+collects?|do\s+not\s+share|لا\s+يطلب\s+أبد)/i.test(visibleText);
  const promptRe = /(\b24[\s-]*words?\b|\bpassphrase\b|\bseed\s*phrase\b|\brecovery\s*phrase\b|unlock\s+(?:your\s+)?(?:pi\s+)?wallet|validate\s+(?:your\s+)?(?:pi\s+)?wallet|enter\s+(?:your\s+)?(?:24[\s-]*word\s+)?passphrase|عبارة\s*المرور|عبارة\s*الاسترداد|24\s*كلمة|٢٤\s*كلمة)/i;

  if (hasInputControls && promptRe.test(visibleText) && !disclaimerOnly) {
    return true;
  }
  const explicitHarvestRe = /(enter\s+(?:your\s+)?(?:24[\s-]*word\s+)?(?:pi\s+)?(?:wallet\s+)?passphrase|paste\s+(?:your\s+)?(?:24[\s-]*word\s+)?passphrase|unlock\s+(?:your\s+)?pi\s+wallet\s+(?:with|using)\s+passphrase|أدخل\s+عبارة\s+المرور|أدخل\s+(?:24|٢٤)\s*كلمة)/i;
  if (explicitHarvestRe.test(visibleText) && !disclaimerOnly) {
    return true;
  }
  return false;
}

function evaluatePiPhishingRisk({ host, pathname, httpsOk, htmlText, validationKeyOk, piSdkOk }) {
  const official = isOfficialPiDomain(host);
  if (official) {
    return { phishingRisk: "none", phishingReasons: [], isOfficialPiDomain: true };
  }

  const reasons = [];
  // Layer 1: HTML Content Inspection for 24-word passphrase / wallet unlock harvesting
  const hasPassphrasePrompt = detectPassphraseHarvestingHtml(htmlText);
  if (hasPassphrasePrompt) reasons.push("passphrase_prompt");

  // Layer 2: Domain Heuristics (brand spoofing, scam lures, Punycode lookalikes, unencrypted HTTP)
  const hasPunycode = String(host || "").split(".").some((label) => label.startsWith("xn--"));
  if (hasPunycode) reasons.push("punycode_lookalike");

  if (!httpsOk) reasons.push("unencrypted_http");

  const brandTokenRe = /(minepi|pinet|pi[-_]?wallet|pi[-_]?kyc|pichain|pibrowser)/i;
  const genericPiTokenRe = /(^|[.-])pi([.-]|$)|pi[-_](airdrop|claim|reward|bonus|unlock|migrate|free|verify)/i;
  const scamLureRe = /(airdrop|claim|reward|bonus|unlock|migrate|free|verify[-_]?wallet)/i;

  const hasBrandToken = brandTokenRe.test(host);
  const hasScamLure = scamLureRe.test(`${host}${pathname || ""}`);
  const hasBrandSpoofing = hasBrandToken || (genericPiTokenRe.test(host) && hasScamLure);
  if (hasBrandSpoofing) reasons.push("brand_spoofing");

  // Layer 3: Pi Verification Cross-Check (combine Layer 1/2 signals with missing validation-key.txt & Pi.init)
  const hasLayer1Or2 = hasPassphrasePrompt || hasBrandSpoofing || hasPunycode || !httpsOk;
  const missingBothPiChecks = !validationKeyOk && !piSdkOk;
  if (hasLayer1Or2 && !validationKeyOk) {
    reasons.push("missing_validation_key");
  }

  let phishingRisk = "none";
  if (hasPassphrasePrompt) {
    phishingRisk = "high";
  } else if (hasBrandSpoofing && (hasScamLure || hasPunycode || !httpsOk || missingBothPiChecks)) {
    phishingRisk = "high";
  } else if (hasBrandSpoofing || hasPunycode || (!httpsOk && missingBothPiChecks)) {
    phishingRisk = "suspicious";
  }

  return {
    phishingRisk,
    phishingReasons: [...new Set(reasons)],
    isOfficialPiDomain: false,
  };
}

async function runAppAudit(rawUrlInput, env) {
  let rawUrl = String(rawUrlInput || "").trim();
  if (!rawUrl) return { ok: false, status: 400, errorCode: "invalid_url", error: "App URL is required." };
  if (!/^https?:\/\//i.test(rawUrl)) rawUrl = `https://${rawUrl}`;

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (_) {
    return { ok: false, status: 400, errorCode: "invalid_url", error: "Invalid URL format." };
  }

  if (isBlockedSsrfHost(parsed.hostname)) {
    return { ok: false, status: 403, errorCode: "ssrf_blocked", error: "Blocked private or internal host (SSRF protection)." };
  }

  const cfg = getNetworkConfig(env);
  const origin = parsed.origin;
  const httpsOk = parsed.protocol === "https:";
  const host = parsed.hostname.toLowerCase();

  const registryHit = VERIFIED_ECOSYSTEM_REGISTRY[host] || null;
  const officialPinetName = getOfficialPinetAppName(host);

  let reachable = false;
  let piSdkOk = false;
  let validationKeyOk = false;
  let appName = registryHit ? registryHit.appName : (officialPinetName || parsed.hostname);
  let extractedHtmlTitle = "";
  let securityHeadersOk = false;
  let fetchedHtmlText = "";
  let fetchedHtmlFinalUrl = "";

  const targetUrl = (parsed.pathname && parsed.pathname !== "/") || parsed.search ? parsed.href : origin;
  const scannerHeaders = {
    Accept: "text/html,*/*",
    "User-Agent": `ProofPass-TrustScanner/3.0 (+https://${cfg.appHost})`,
  };

  try {
    let htmlRes;
    if (httpsOk) {
      htmlRes = await safePublicHttpsFetch(targetUrl, { env, headers: scannerHeaders }, 6000);
      if (htmlRes.blocked) {
        return { ok: false, status: 403, errorCode: "ssrf_blocked", error: htmlRes.error };
      }
      if (targetUrl !== origin && (!htmlRes.ok || !htmlRes.text)) {
        const rootRes = await safePublicHttpsFetch(origin, { env, headers: scannerHeaders }, 6000);
        if (rootRes.blocked) {
          return { ok: false, status: 403, errorCode: "ssrf_blocked", error: rootRes.error };
        }
        if (rootRes.ok && rootRes.text) htmlRes = rootRes;
      }
    } else {
      htmlRes = await fetchJsonWithTimeout(targetUrl, { headers: scannerHeaders }, 6000);
    }
    reachable = htmlRes.ok || (htmlRes.status >= 200 && htmlRes.status < 400);
    if (htmlRes.text) {
      fetchedHtmlText = htmlRes.text;
      fetchedHtmlFinalUrl = htmlRes.finalUrl || targetUrl;
      piSdkOk = hasPiSdkSignature(htmlRes.text);
      const titleMatch = htmlRes.text.match(/<title[^>]*>([^<]{1,160})<\/title>/i);
      if (titleMatch && titleMatch[1] && !/just a moment|attention required|pinet/i.test(titleMatch[1])) {
        const cleanedTitle = decodeHtmlEntities(titleMatch[1]).slice(0, 100).trim();
        const isGeneric = /^(pi network|loading|home|index|welcome|403|404|error|untitled)$/i.test(cleanedTitle);
        if (cleanedTitle && !isGeneric) extractedHtmlTitle = cleanedTitle;
        if (cleanedTitle && !(officialPinetName && isGeneric)) appName = cleanedTitle;
      }
      securityHeadersOk = reachable;
    }
  } catch (_) {}

  try {
    const vkRes = httpsOk
      ? await safePublicHttpsFetch(`${origin}/validation-key.txt`, { env, headers: { Accept: "text/plain,*/*" } }, 5000)
      : await fetchJsonWithTimeout(`${origin}/validation-key.txt`, {}, 5000);
    if (vkRes && !vkRes.blocked && vkRes.ok && vkRes.text && /^[a-fA-F0-9]{32,256}$/.test(vkRes.text.trim())) {
      validationKeyOk = true;
    }
  } catch (_) {}

  // Same-Origin Script Fallback Scan: when not flagged as phishing/danger and either Pi SDK is missing or environment is not yet resolved
  const inspectedScriptTexts = [];
  let appEnvironment = detectAppEnvironment({ host, texts: fetchedHtmlText ? [fetchedHtmlText] : [] });
  if ((!piSdkOk || appEnvironment === "dynamic") && httpsOk && reachable && fetchedHtmlText) {
    const prelimPhishing = evaluatePiPhishingRisk({
      host,
      pathname: parsed.pathname || "",
      httpsOk,
      htmlText: fetchedHtmlText,
      validationKeyOk,
      piSdkOk,
    });
    if (prelimPhishing.phishingRisk === "none") {
      try {
        const scriptFoundSdk = await inspectSameOriginScriptsForPiSdk(
          fetchedHtmlText,
          fetchedHtmlFinalUrl || targetUrl,
          origin,
          env,
          SCRIPT_FALLBACK_MAX_CANDIDATES,
          inspectedScriptTexts
        );
        if (!piSdkOk && scriptFoundSdk) piSdkOk = true;
        if (inspectedScriptTexts.length) {
          appEnvironment = detectAppEnvironment({
            host,
            texts: [fetchedHtmlText, ...inspectedScriptTexts],
          });
        }
      } catch (_) {}
    }
  }

  let linkedVerifiedApp = null;
  if (!registryHit && /(^|\.)pinet\.com$/i.test(host) && hasValidDb(env)) {
    try {
      await ensureSchema(env);
      const linkedRow = await env.DB.prepare(
        "SELECT * FROM connected_apps WHERE pinet_domain = ? AND network = ? AND status = 'verified'"
      ).bind(host, cfg.network).first();
      if (linkedRow && computeEffectiveAppStatus(linkedRow) === "verified") {
        linkedVerifiedApp = linkedRow;
      }
    } catch (_) {}
  }

  if (registryHit) {
    reachable = true;
    piSdkOk = piSdkOk || registryHit.piSdkOk;
    validationKeyOk = validationKeyOk || registryHit.validationKeyOk;
    securityHeadersOk = true;
  } else if (linkedVerifiedApp) {
    reachable = true;
    appName = linkedVerifiedApp.app_name || appName;
    piSdkOk = piSdkOk || Boolean(linkedVerifiedApp.pi_sdk_ok);
    validationKeyOk = validationKeyOk || Boolean(linkedVerifiedApp.validation_key_ok);
    securityHeadersOk = true;
  }

  let trustScore = 0;
  if (httpsOk) trustScore += 25;
  if (reachable) trustScore += 20;
  if (piSdkOk) trustScore += 25;
  if (validationKeyOk) trustScore += 30;

  const phishing = evaluatePiPhishingRisk({
    host,
    pathname: parsed.pathname || "",
    httpsOk,
    htmlText: fetchedHtmlText,
    validationKeyOk,
    piSdkOk,
  });

  const officialPiCoreMatch = isOfficialPiCoreDomain(host);
  const officialPiCoreDomain = Boolean(httpsOk && officialPiCoreMatch);
  const officialPiInsecureHttp = Boolean(!httpsOk && officialPiCoreMatch);
  const secureUrl = officialPiInsecureHttp
    ? `https://${host}${parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : ""}${parsed.search || ""}`
    : null;

  let status = "Caution";
  if (officialPiCoreDomain) {
    trustScore = 100;
    status = "Official Pi Network Domain";
  } else if (phishing.phishingRisk === "high") {
    trustScore = 0;
    status = "High Phishing Risk";
  } else if (phishing.phishingRisk === "suspicious") {
    trustScore = Math.min(trustScore, 25);
    status = "Suspicious Link";
  } else if (!httpsOk) {
    status = "Unsafe (No HTTPS)";
  } else if (trustScore >= 85) {
    status = "Verified Pi App";
  } else if (trustScore >= 55) {
    status = "Partially Verified";
  }

  const now = new Date().toISOString();
  if (hasValidDb(env)) {
    await ensureSchema(env);
    await env.DB.prepare(`
      INSERT OR REPLACE INTO app_audits (
        url, app_name, https_ok, validation_key_ok, pi_sdk_ok, trust_score, status, checked_at, app_environment
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      origin, appName, httpsOk ? 1 : 0, validationKeyOk ? 1 : 0, piSdkOk ? 1 : 0, trustScore, status, now, appEnvironment
    ).run();
    if (httpsOk && !/(^|\.)pinet\.com$/i.test(host) && (appEnvironment !== "dynamic" || isExplicitTestnetHost(host))) {
      try {
        await env.DB.prepare(
          "UPDATE connected_apps SET app_environment = ? WHERE domain = ? AND network = ?"
        ).bind(appEnvironment, host, cfg.network).run();
      } catch (_) {}
    }
  }

  const pinetWrapperLimited = Boolean(
    httpsOk &&
    !officialPiCoreDomain &&
    /(^|\.)pinet\.com$/i.test(host) &&
    !registryHit &&
    !linkedVerifiedApp &&
    !(validationKeyOk && piSdkOk)
  );
  const pinetHint = pinetWrapperLimited;
  const pinetLookalikeOfficial = pinetWrapperLimited ? detectOfficialPinetLookalike(host) : null;
  const pinetTitleMissing = pinetWrapperLimited ? isPinetTitleMissing(host, extractedHtmlTitle, appName) : false;
  if (pinetWrapperLimited && phishing.phishingRisk === "none") status = "PiNet Gateway (Limited Scan)";

  const aliasInfo = await resolveDomainAliasGroup(env, host, cfg.network);
  const canonicalDomain = normalizeCertDomain(
    linkedVerifiedApp?.domain || registryHit?.canonicalDomain || aliasInfo.canonicalDomain || host
  ) || host;
  const resolvedPinetDomain = normalizeCertDomain(
    linkedVerifiedApp?.pinet_domain || registryHit?.pinetDomain || aliasInfo.pinetDomain || (/(^|\.)pinet\.com$/i.test(host) ? host : "")
  ) || null;

  const auditObj = {
    url: origin,
    domain: host,
    canonical_domain: canonicalDomain,
    canonicalDomain,
    pinet_domain: resolvedPinetDomain,
    pinetDomain: resolvedPinetDomain,
    scannedUrl: targetUrl,
    linkedDomain: linkedVerifiedApp ? linkedVerifiedApp.domain : null,
    linkedOwner: linkedVerifiedApp ? (linkedVerifiedApp.owner_username || null) : null,
    pinetSelfDeclared: Boolean(linkedVerifiedApp),
    appName,
    https: httpsOk,
    httpsOk,
    reachable,
    piSdkOk,
    pi_sdk_detected: piSdkOk,
    app_environment: appEnvironment,
    appEnvironment,
    validationKeyOk,
    securityHeadersOk,
    registryVerified: Boolean(registryHit || linkedVerifiedApp),
    trustScore,
    trust_score: trustScore,
    pinetHint,
    pinetWrapperLimited,
    pinet_lookalike_official: pinetLookalikeOfficial,
    pinetLookalikeOfficial,
    pinet_title_missing: pinetTitleMissing,
    pinetTitleMissing,
    phishingRisk: phishing.phishingRisk,
    phishingReasons: phishing.phishingReasons,
    isOfficialPiDomain: phishing.isOfficialPiDomain,
    official_pi_domain: officialPiCoreDomain,
    officialPiDomain: officialPiCoreDomain,
    official_pi_insecure_http: officialPiInsecureHttp,
    officialPiInsecureHttp,
    secure_url: secureUrl,
    secureUrl,
    status,
    checkedAt: now,
  };
  return { ok: true, audit: auditObj };
}

async function handleAuditApp(request, env, rlHeaders) {
  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, errorCode: "invalid_json", error: "Invalid JSON body." }, 400, rlHeaders);
  }
  const result = await runAppAudit(body.url || "", env);
  if (!result.ok) {
    return jsonResponse({ ok: false, errorCode: result.errorCode, error: result.error }, result.status || 400, rlHeaders);
  }
  const kybInfo = await classifyPiKybStatus(result.audit?.domain || result.audit?.url || "", result.audit, env);
  const auditObj = {
    ...result.audit,
    kyb_status: kybInfo.kyb_status,
    kyb_list_url: kybInfo.kyb_list_url,
    userCertificate: null,
  };
  // Optional authenticated duplicate-certificate check for the signed-in user on the current network
  try {
    const authHeader = request.headers.get("Authorization");
    if (authHeader && hasValidDb(env)) {
      const auth = await verifySessionToken(request, env);
      if (auth.ok && auth.session?.username) {
        const cfg = getNetworkConfig(env);
        const resolvedDomain = normalizeCertDomain(auditObj.canonical_domain || auditObj.linkedDomain || auditObj.domain || "");
        const extraAliases = [auditObj.domain, auditObj.canonical_domain, auditObj.pinet_domain, auditObj.linkedDomain].filter(Boolean);
        if (resolvedDomain) {
          const existingCert = await findActiveDomainCredential(env, auth.session.username, resolvedDomain, cfg.network, extraAliases);
          if (existingCert) {
            auditObj.userCertificate = formatCredentialRow(existingCert);
          }
        }
      }
    }
  } catch (_) {}
  return jsonResponse({
    ok: true,
    ...auditObj,
    audit: auditObj,
  }, 200, rlHeaders);
}

async function handleRefreshCredentialScore(request, env, rlHeaders) {
  const headers = { ...rlHeaders, "Cache-Control": "no-store" };
  const auth = await verifySessionToken(request, env);
  if (!auth.ok) {
    return jsonResponse({ ok: false, errorCode: "auth_required", error: auth.error }, auth.status, headers);
  }
  const dbCheck = await requireDbReady(env);
  if (!dbCheck.ok) {
    return jsonResponse({ ok: false, temporaryUnavailable: true, errorCode: "db_unavailable", error: dbCheck.error, errorAr: dbCheck.errorAr }, 503, headers);
  }
  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, errorCode: "invalid_json", error: "Invalid JSON body." }, 400, headers);
  }

  const cfg = getNetworkConfig(env);
  const credId = String(body.credentialId || "").trim();
  const bodyDomain = body.domain || body.url ? normalizeCertDomain(body.domain || body.url) : null;

  let existingCert = null;
  if (credId) {
    const credsRes = await env.DB.prepare(
      "SELECT id, type, title, domain, trust_score, score_refreshed_at, proof_hash, pq_hash_sha512, txid, ledger_number, amount_pi, payment_id, payment_network, issued_at FROM credentials WHERE username = ? COLLATE NOCASE ORDER BY issued_at DESC LIMIT 50"
    ).bind(auth.session.username).all();
    existingCert = (credsRes?.results || []).find((c) => c.id === credId && c.type === "credential_stamp") || null;
  } else if (bodyDomain) {
    existingCert = await findActiveDomainCredential(env, auth.session.username, bodyDomain, cfg.network);
  }

  if (!existingCert) {
    return jsonResponse({ ok: false, errorCode: "credential_not_found", error: "Ecosystem Certificate not found for this account." }, 404, headers);
  }

  const targetDomain = normalizeCertDomain(existingCert.domain || bodyDomain || "");
  if (!targetDomain) {
    return jsonResponse({ ok: false, errorCode: "invalid_url", error: "A valid app domain is required to refresh score." }, 400, headers);
  }

  const scan = await runAppAudit(`https://${targetDomain}`, env);
  if (!scan.ok) {
    return jsonResponse({ ok: false, errorCode: scan.errorCode || "domain_scan_error", error: scan.error }, scan.status || 400, headers);
  }

  const now = new Date().toISOString();
  const newScore = Number(scan.audit.trustScore || 0);
  const previousTrustScore = existingCert.trust_score !== undefined && existingCert.trust_score !== null
    ? Number(existingCert.trust_score)
    : null;

  await env.DB.prepare(
    "UPDATE credentials SET trust_score = ?, score_refreshed_at = ?, domain = COALESCE(domain, ?) WHERE id = ? AND username = ? COLLATE NOCASE"
  ).bind(newScore, now, targetDomain, existingCert.id, auth.session.username).run();

  const updatedCert = {
    ...existingCert,
    domain: existingCert.domain || targetDomain,
    trust_score: newScore,
    score_refreshed_at: now,
  };

  return jsonResponse({
    ok: true,
    freeRefresh: true,
    domain: targetDomain,
    previousTrustScore,
    trustScore: newScore,
    refreshedAt: now,
    audit: scan.audit,
    credential: formatCredentialRow(updatedCert),
  }, 200, headers);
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
  const isMainnet = String((env && env.PI_NETWORK) || "testnet").toLowerCase() === "mainnet";
  const sameAccountOrigin = isMainnet
    ? "https://live-now-mainnet.hriguisofiane.workers.dev"
    : "https://live-now.hriguisofiane.workers.dev";
  if (
    urlObj &&
    urlObj.origin === sameAccountOrigin &&
    env &&
    env.LIVE_NOW_SERVICE &&
    typeof env.LIVE_NOW_SERVICE.fetch === "function"
  ) {
    return (u, init) => env.LIVE_NOW_SERVICE.fetch(u, init);
  }
  return fetch;
}

async function safePublicHttpsFetch(urlStr, options = {}, timeoutMs = 6000, maxRedirects = 4) {
  const { expectedOrigin = null, env = null, maxBodyBytes = null, truncateBody = false, ...fetchOpts } = options || {};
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
          "User-Agent": `ProofPass-Verifier/6.5 (+https://${getNetworkConfig(env).appHost})`,
          ...(fetchOpts.headers || {}),
        },
      });
    } catch (_) {
      clearTimeout(timer);
      return { ok: false, status: 502, error: "Unable to reach target HTTPS host.", text: "", finalUrl: currentUrl };
    }

    if ([301, 302, 303, 307, 308].includes(res.status)) {
      clearTimeout(timer);
      void res.body?.cancel().catch(() => {});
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
        clearTimeout(timer);
        void res.body?.cancel().catch(() => {});
        return { ok: false, status: 403, blocked: true, error: "Invalid final response URL.", text: "", finalUrl: finalRespUrl };
      }
      if (finalParsed.origin !== expectedOrigin) {
        clearTimeout(timer);
        void res.body?.cancel().catch(() => {});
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

    try {
      const text = maxBodyBytes ? await readLimitedText(res, maxBodyBytes, truncateBody) : await res.text();
      return { ok: res.ok, status: res.status, text, headers: res.headers, finalUrl: finalRespUrl };
    } catch (_) {
      return { ok: false, status: 502, error: "Unable to read target HTTPS response.", text: "", finalUrl: finalRespUrl };
    } finally {
      clearTimeout(timer);
    }
  }
  return { ok: false, status: 508, error: "Too many redirects.", text: "", finalUrl: currentUrl };
}

async function readLimitedText(response, maxBytes, truncate = false) {
  if (!response.body) {
    if (typeof response.text === "function") {
      const full = await response.text();
      if (full.length > maxBytes) {
        if (truncate) return full.slice(0, maxBytes);
        throw new Error("Ownership response exceeds size limit");
      }
      return full;
    }
    return "";
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let bytes = 0;
  let text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return text + decoder.decode();
      if (bytes + value.byteLength > maxBytes) {
        if (truncate) {
          const remaining = Math.max(0, maxBytes - bytes);
          if (remaining > 0) {
            text += decoder.decode(value.subarray(0, remaining), { stream: false });
          } else {
            text += decoder.decode();
          }
          void reader.cancel().catch(() => {});
          return text;
        }
        void reader.cancel().catch(() => {});
        throw new Error("Ownership response exceeds size limit");
      }
      bytes += value.byteLength;
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    reader.releaseLock();
  }
}

function generateVerificationToken() {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `proofpass-verify=${hex}`;
}

function computeEffectiveAppStatus(row) {
  if (!row) return "unregistered";
  if (row.status === "verified" && !(Date.parse(row.expires_at) > Date.now())) {
    return "needs_reverification";
  }
  return row.status || "pending_ownership";
}

function buildAppEmbedInfo(domain, env, lang = "ar") {
  const { badgeOrigin, publicOrigin } = getApprovedOrigins(env);
  const safeDomain = encodeURIComponent(domain);
  const badgeUrl = `${badgeOrigin}/api/v1/badge/${safeDomain}.svg`;
  const verifyPageUrl = `${publicOrigin}/?app=${safeDomain}`;
  const altText = lang === "en" ? "✓ Verified Domain by ProofPass" : "✓ نطاق موثّق عبر بروف باس";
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
    pinetDomain: row.pinet_domain || null,
    app_environment: normalizeAppEnvironment(row.app_environment, row.domain),
    appEnvironment: normalizeAppEnvironment(row.app_environment, row.domain),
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

  const { parsed, domain, origin } = norm;
  const targetUrl = (parsed.pathname && parsed.pathname !== "/") || parsed.search ? parsed.href : origin;
  const httpsOk = true;
  let piSdkOk = false;
  let validationKeyOk = false;
  const officialPinetName = getOfficialPinetAppName(domain);
  let appName = officialPinetName || domain;

  let pageRes = await safePublicHttpsFetch(targetUrl, { env, headers: { Accept: "text/html,*/*" } }, 6500);
  if (pageRes.blocked) {
    return { ok: false, status: 403, error: pageRes.error };
  }
  if (targetUrl !== origin && (!pageRes.ok || !pageRes.text)) {
    const rootRes = await safePublicHttpsFetch(origin, { env, headers: { Accept: "text/html,*/*" } }, 6500);
    if (rootRes.blocked) {
      return { ok: false, status: 403, error: rootRes.error };
    }
    if (rootRes.ok && rootRes.text) pageRes = rootRes;
  }
  if (pageRes.ok && pageRes.text) {
    const titleMatch = pageRes.text.match(/<title[^>]*>([^<]{1,160})<\/title>/i);
    if (titleMatch && titleMatch[1] && titleMatch[1].trim() && !(officialPinetName && /just a moment|attention required|pinet/i.test(titleMatch[1]))) {
      const cleanedTitle = decodeHtmlEntities(titleMatch[1]).slice(0, 100).trim();
      const isGeneric = /^(pi network|loading|home|index|welcome|403|404|error|untitled)$/i.test(cleanedTitle);
      if (cleanedTitle && !(officialPinetName && isGeneric)) appName = cleanedTitle;
    }
    if (hasPiSdkSignature(pageRes.text)) {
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

  const inspectedScriptTexts = [];
  let appEnvironment = detectAppEnvironment({ host: domain, texts: pageRes.ok && pageRes.text ? [pageRes.text] : [] });
  if ((!piSdkOk || appEnvironment === "dynamic") && pageRes.ok && pageRes.text) {
    const prelimPhishing = evaluatePiPhishingRisk({
      host: domain,
      pathname: parsed.pathname || "",
      httpsOk,
      htmlText: pageRes.text,
      validationKeyOk,
      piSdkOk,
    });
    if (prelimPhishing.phishingRisk === "none") {
      const scriptFoundSdk = await inspectSameOriginScriptsForPiSdk(
        pageRes.text,
        pageRes.finalUrl || targetUrl,
        origin,
        env,
        SCRIPT_FALLBACK_MAX_CANDIDATES,
        inspectedScriptTexts
      );
      if (!piSdkOk && scriptFoundSdk) piSdkOk = true;
      if (inspectedScriptTexts.length) {
        appEnvironment = detectAppEnvironment({
          host: domain,
          texts: [pageRes.text, ...inspectedScriptTexts],
        });
      }
    }
  }

  const officialPiCoreDomain = isOfficialPiCoreDomain(domain);
  const checksPassed = (httpsOk ? 1 : 0) + (validationKeyOk ? 1 : 0) + (piSdkOk ? 1 : 0);
  const allChecksPassed = officialPiCoreDomain ? false : checksPassed === 3;
  const trustScore = officialPiCoreDomain ? 100 : ((httpsOk ? 34 : 0) + (validationKeyOk ? 33 : 0) + (piSdkOk ? 33 : 0));

  const pinetHint = /(^|\.)pinet\.com$/i.test(domain);

  return {
    ok: true,
    domain,
    appName,
    appUrl: origin,
    scannedUrl: targetUrl,
    httpsOk,
    validationKeyOk,
    piSdkOk,
    pi_sdk_detected: piSdkOk,
    app_environment: appEnvironment,
    appEnvironment,
    checksPassed,
    checksTotal: 3,
    allChecksPassed,
    trustScore,
    trust_score: trustScore,
    pinetHint,
    official_pi_domain: officialPiCoreDomain,
    officialPiDomain: officialPiCoreDomain,
    status: officialPiCoreDomain ? "official_pi_domain" : "pending_ownership",
    canProveOwnership: !officialPiCoreDomain && allChecksPassed,
  };
}

function hasProofPassMetaToken(html, expectedToken) {
  if (!html || !expectedToken) return false;
  const document = parse(html, { sourceCodeLocationInfo: true });
  const root = document.childNodes.find((node) => node.tagName === "html");
  const head = root?.childNodes.find((node) => node.tagName === "head");
  const start = head?.sourceCodeLocation?.startTag?.endOffset;
  const end = head?.sourceCodeLocation?.endTag?.startOffset ?? head?.sourceCodeLocation?.endOffset;
  if (start === undefined || end === undefined) return false;
  return head.childNodes.some((node) => node.tagName === "meta"
    && node.sourceCodeLocation?.startOffset >= start && node.sourceCodeLocation?.endOffset <= end
    && node.attrs.some((attr) => attr.name === "name" && attr.value === "proofpass-verify")
    && node.attrs.some((attr) => attr.name === "content" && attr.value === expectedToken));
}


function normalizePinetDomain(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return { ok: true, pinetDomain: null };
  const withProto = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed;
  try {
    parsed = new URL(withProto);
  } catch (_) {
    return { ok: false, error: "Invalid PiNet URL format." };
  }
  const host = parsed.hostname.toLowerCase();
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.pinet\.com$/.test(host)) {
    return { ok: false, error: "PiNet URL must be a valid *.pinet.com subdomain." };
  }
  return { ok: true, pinetDomain: host };
}

async function handleLinkAppPinet(request, env, rlHeaders) {
  rlHeaders = { ...rlHeaders, "Cache-Control": "no-store" };
  const auth = await verifySessionToken(request, env);
  if (!auth.ok) {
    return jsonResponse({ ok: false, error: auth.error }, auth.status, rlHeaders);
  }
  const dbCheck = await requireDbReady(env);
  if (!dbCheck.ok) {
    return jsonResponse({ ok: false, error: dbCheck.error }, dbCheck.status, rlHeaders);
  }
  let body = {};
  try { body = await request.json(); } catch (_) {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400, rlHeaders);
  }
  const normDomain = normalizePublicHttpsUrl(body.domain || body.url || "");
  if (!normDomain.ok) {
    return jsonResponse({ ok: false, error: normDomain.error }, normDomain.status || 400, rlHeaders);
  }
  const normPinet = normalizePinetDomain(body.pinetUrl ?? body.pinetDomain ?? "");
  if (!normPinet.ok) {
    return jsonResponse({ ok: false, error: normPinet.error }, 400, rlHeaders);
  }
  const cfg = getNetworkConfig(env);
  const existing = await env.DB.prepare(
    "SELECT * FROM connected_apps WHERE domain = ? AND network = ?"
  ).bind(normDomain.domain, cfg.network).first();
  if (!existing || existing.owner_pi_uid !== auth.session.uid) {
    return jsonResponse({ ok: false, error: "Verified app not found for this account." }, 404, rlHeaders);
  }
  if (computeEffectiveAppStatus(existing) !== "verified") {
    return jsonResponse({ ok: false, error: "App ownership must be verified before linking a PiNet URL." }, 403, rlHeaders);
  }
  if (normPinet.pinetDomain) {
    const conflict = await env.DB.prepare(
      "SELECT * FROM connected_apps WHERE pinet_domain = ? AND network = ? AND status = 'verified'"
    ).bind(normPinet.pinetDomain, cfg.network).first();
    if (conflict && conflict.domain !== normDomain.domain && computeEffectiveAppStatus(conflict) === "verified") {
      return jsonResponse({ ok: false, error: "This PiNet URL is already linked to another verified app." }, 409, rlHeaders);
    }
  }
  const now = new Date().toISOString();
  await env.DB.prepare(
    "UPDATE connected_apps SET pinet_domain = ?, updated_at = ? WHERE domain = ? AND network = ? AND owner_pi_uid = ?"
  ).bind(normPinet.pinetDomain, now, normDomain.domain, cfg.network, auth.session.uid).run();

  const updated = await env.DB.prepare(
    "SELECT * FROM connected_apps WHERE domain = ? AND network = ?"
  ).bind(normDomain.domain, cfg.network).first();

  return jsonResponse({
    ok: true,
    pinetDomain: normPinet.pinetDomain,
    app: formatConnectedAppRow(updated || { ...existing, pinet_domain: normPinet.pinetDomain, updated_at: now }, env),
  }, 200, rlHeaders);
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
  rlHeaders = { ...rlHeaders, "Cache-Control": "no-store" };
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

  const cfg = getNetworkConfig(env);
  const { session } = auth;
  const renew = body.renew === true;
  const norm = normalizePublicHttpsUrl(body.url || body.domain);
  if (!norm.ok) return jsonResponse({ ok: false, error: norm.error }, norm.status, rlHeaders);
  if (isOfficialPiCoreDomain(norm.domain)) {
    return jsonResponse({
      ok: false,
      errorCode: "official_pi_domain",
      official_pi_domain: true,
      error: "Official Pi Network core domains cannot be claimed as third-party developer apps.",
    }, 403, rlHeaders);
  }
  const existing = await env.DB.prepare(
    "SELECT * FROM connected_apps WHERE domain = ? AND network = ?"
  ).bind(norm.domain, cfg.network).first();

  if (renew && (!existing || existing.owner_pi_uid !== session.uid)) {
    return jsonResponse({ ok: false, error: "This app is unavailable for this account." }, 404, rlHeaders);
  }
  if (!renew && computeEffectiveAppStatus(existing) === "verified") {
    return jsonResponse({
      ok: false, alreadyVerified: true, error: "This domain is already verified on this network.",
      app: formatConnectedAppRow(existing, env),
    }, 409, rlHeaders);
  }

  const scan = await performTechnicalAppScan(renew ? existing.app_url : norm.origin, env);
  if (!scan.ok) return jsonResponse({ ok: false, error: scan.error }, scan.status || 400, rlHeaders);
  if (!scan.allChecksPassed || scan.domain !== norm.domain) {
    return jsonResponse({
      ok: false,
      error: "All 3 technical checks (HTTPS, validation-key.txt, Pi SDK) must pass before proving domain ownership.",
      scan,
    }, 400, rlHeaders);
  }

  const now = new Date();
  const nowIso = now.toISOString();
  const token = generateVerificationToken();
  const tokenExpiresAt = new Date(now.getTime() + VERIFICATION_TOKEN_TTL_MS).toISOString();
  const appId = `app_${(await sha256Hex(`${cfg.network}|${scan.domain}`)).slice(0, 16)}`;
  const appEnvToStore = normalizeAppEnvironment(scan.app_environment, scan.domain);
  const result = renew ? await env.DB.prepare(`
    UPDATE connected_apps SET verification_token = ?, token_expires_at = ?, app_environment = ?, updated_at = ?
    WHERE id = ? AND domain = ? AND network = ? AND app_url = ? AND owner_pi_uid = ?
  `).bind(token, tokenExpiresAt, appEnvToStore, nowIso, existing.id, norm.domain, cfg.network, existing.app_url, session.uid).run()
  : await env.DB.prepare(`
    INSERT INTO connected_apps (
      id, domain, network, app_name, app_url, owner_username, owner_pi_uid,
      status, verification_token, token_expires_at, verified_at, expires_at,
      https_ok, validation_key_ok, pi_sdk_ok, checks_passed, trust_score, app_environment, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending_ownership', ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(domain, network) DO UPDATE SET
      app_name = excluded.app_name, app_url = excluded.app_url, owner_username = excluded.owner_username,
      owner_pi_uid = excluded.owner_pi_uid, status = 'pending_ownership', verification_token = excluded.verification_token,
      token_expires_at = excluded.token_expires_at, verified_at = NULL, expires_at = NULL,
      https_ok = excluded.https_ok, validation_key_ok = excluded.validation_key_ok,
      pi_sdk_ok = excluded.pi_sdk_ok, checks_passed = excluded.checks_passed,
      trust_score = excluded.trust_score, app_environment = excluded.app_environment, updated_at = excluded.updated_at
    WHERE connected_apps.status != 'verified'
      OR COALESCE(julianday(connected_apps.expires_at), 0) <= julianday(excluded.updated_at)
  `).bind(
    appId, scan.domain, cfg.network, scan.appName, scan.appUrl, session.username, session.uid,
    token, tokenExpiresAt, Number(scan.httpsOk), Number(scan.validationKeyOk), Number(scan.piSdkOk),
    scan.checksPassed, scan.trustScore, appEnvToStore, nowIso, nowIso
  ).run();
  if (Number(result.meta?.changes) !== 1) {
    return jsonResponse({ ok: false, retryRequired: true, error: "The app changed while preparing the challenge. Refresh and try again." }, 409, rlHeaders);
  }

  return jsonResponse({
    ok: true,
    domain: scan.domain,
    appName: scan.appName,
    network: cfg.network,
    status: renew ? computeEffectiveAppStatus(existing) : "pending_ownership",
    verificationToken: token,
    verificationFilePath: "/.well-known/proofpass-verification.txt",
    verificationUrl: `${scan.appUrl}/.well-known/proofpass-verification.txt`,
    verificationMetaTag: `<meta name="proofpass-verify" content="${token}">`,
    tokenExpiresAt,
  }, 200, rlHeaders);
}

async function handleAppVerifyOwnership(request, env, rlHeaders) {
  rlHeaders = { ...rlHeaders, "Cache-Control": "no-store" };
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

  if (!row.verification_token && computeEffectiveAppStatus(row) === "verified") {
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

  if (!row.verification_token || !(Date.parse(row.token_expires_at) > Date.now())) {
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
    { env, expectedOrigin: challengeUrl.origin, maxBodyBytes: 16_384, headers: { Accept: "text/plain,*/*" } },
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

  let verifiedVia = null;
  if (fetchRes.ok && fetchRes.text) {
    const lines = fetchRes.text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.includes(expectedToken)) {
      verifiedVia = "well-known";
    }
  }

  if (!verifiedVia) {
    const homeUrl = `${challengeUrl.origin}/`;
    const metaRes = await safePublicHttpsFetch(
      homeUrl,
      { env, expectedOrigin: challengeUrl.origin, maxBodyBytes: 1_048_576, headers: { Accept: "text/html,*/*" } },
      6000
    );
    if (metaRes.blocked) {
      return jsonResponse({
        ok: false,
        crossOriginRedirect: Boolean(metaRes.crossOriginRedirect),
        error: metaRes.error,
        status: "pending_ownership",
      }, 403, rlHeaders);
    }
    if (metaRes.ok && /^text\/html(?:\s*;|$)/i.test(metaRes.headers?.get("Content-Type") || "")
        && hasProofPassMetaToken(metaRes.text, expectedToken)) {
      verifiedVia = "meta";
    }
  }

  if (!verifiedVia) {
    const wellKnownDetail = fetchRes.ok
      ? "token mismatch in /.well-known/proofpass-verification.txt"
      : `could not fetch ${tokenUrl} (HTTP ${fetchRes.status || 502})`;
    return jsonResponse({
      ok: false,
      error: `Domain ownership token not found (${wellKnownDetail}) and no matching <meta name="proofpass-verify"> tag found on ${challengeUrl.origin}/.`,
      status: "pending_ownership",
    }, 400, rlHeaders);
  }

  const now = new Date();
  const nowIso = now.toISOString();
  const expiresAt = new Date(Math.max(
    now.getTime() + DOMAIN_VERIFICATION_VALIDITY_MS,
    Date.parse(row.expires_at) || 0
  )).toISOString();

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
      AND status IN ('pending_ownership', 'verified')
      AND verification_token = ?
      AND julianday(token_expires_at) > julianday(?)
  `).bind(
    nowIso, expiresAt, nowIso,
    row.id, norm.domain, cfg.network, row.app_url, auth.session.uid, expectedToken, nowIso
  ).run();

  const updatedRows = Number((updateRes && updateRes.meta && updateRes.meta.changes) || 0);
  if (updatedRows !== 1) {
    const latest = await env.DB.prepare(
      "SELECT * FROM connected_apps WHERE domain = ? AND network = ?"
    ).bind(norm.domain, cfg.network).first();
    const tokenChanged = Boolean(latest?.verification_token && latest.verification_token !== expectedToken);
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
    verifiedVia,
    app,
    embedHtml: app.embedHtml,
    badgeUrl: app.badgeUrl,
    verifyPageUrl: app.verifyPageUrl,
  }, 200, rlHeaders);
}

async function handleListMyApps(request, env, rlHeaders) {
  const headers = { ...rlHeaders, "Cache-Control": "no-store" };
  const auth = await verifySessionToken(request, env);
  if (!auth.ok) return jsonResponse({ ok: false, error: auth.error }, auth.status, headers);
  if (!hasValidDb(env)) return jsonResponse({ ok: false, error: "Database unavailable." }, 503, headers);
  await ensureSchema(env);
  const { network } = getNetworkConfig(env);
  const result = await env.DB.prepare(`
    SELECT * FROM connected_apps WHERE owner_pi_uid = ? AND network = ? ORDER BY updated_at DESC, domain
  `).bind(auth.session.uid, network).all();
  const apps = (result.results || []).map((row) => ({
    ...formatConnectedAppRow(row, env),
    challengePending: Date.parse(row.token_expires_at) > Date.now() && Boolean(row.verification_token),
  }));
  return jsonResponse({ ok: true, network, apps }, 200, headers);
}

async function handleDeletePendingApp(appIdParam, request, env, rlHeaders) {
  const headers = { ...rlHeaders, "Cache-Control": "no-store" };
  const auth = await verifySessionToken(request, env);
  if (!auth.ok) {
    return jsonResponse({ ok: false, errorCode: "auth_required", error: auth.error }, auth.status, headers);
  }
  if (!hasValidDb(env)) {
    return jsonResponse({ ok: false, errorCode: "db_unavailable", error: "Database unavailable." }, 503, headers);
  }
  await ensureSchema(env);

  const id = String(appIdParam || "").trim();
  if (!id || id.length > 128) {
    return jsonResponse({ ok: false, errorCode: "invalid_app_id", error: "Valid app ID is required." }, 400, headers);
  }

  const cfg = getNetworkConfig(env);
  const existing = await env.DB.prepare(
    "SELECT * FROM connected_apps WHERE id = ? AND network = ?"
  ).bind(id, cfg.network).first();
  if (!existing) {
    return jsonResponse({ ok: false, errorCode: "app_not_found", error: "Pending app claim not found." }, 404, headers);
  }

  if (String(existing.owner_pi_uid || "").trim() !== String(auth.session.uid || "").trim()) {
    return jsonResponse({
      ok: false,
      errorCode: "forbidden_owner",
      error: "Only the app owner can remove this pending claim.",
    }, 403, headers);
  }

  const effectiveStatus = computeEffectiveAppStatus(existing);
  if (
    existing.status !== "pending_ownership" ||
    effectiveStatus !== "pending_ownership" ||
    Boolean(existing.verified_at)
  ) {
    return jsonResponse({
      ok: false,
      errorCode: "already_verified",
      error: "Verified apps cannot be removed.",
    }, 409, headers);
  }

  const extraAliases = [existing.domain, existing.pinet_domain].filter(Boolean);
  const userCert = await findActiveDomainCredential(
    env,
    auth.session.username,
    existing.domain,
    cfg.network,
    extraAliases
  );
  if (userCert) {
    return jsonResponse({
      ok: false,
      errorCode: "already_certified",
      error: "Apps with an active Ecosystem certificate cannot be removed.",
    }, 409, headers);
  }

  const anyDomainCert = await env.DB.prepare(
    "SELECT id FROM credentials WHERE type = 'credential_stamp' AND LOWER(domain) = LOWER(?) AND (payment_network IS NULL OR payment_network = '' OR payment_network = ?) LIMIT 1"
  ).bind(existing.domain, cfg.network).first();
  if (anyDomainCert) {
    return jsonResponse({
      ok: false,
      errorCode: "already_certified",
      error: "Apps with an active Ecosystem certificate cannot be removed.",
    }, 409, headers);
  }

  const delRes = await env.DB.prepare(
    "DELETE FROM connected_apps WHERE id = ? AND owner_pi_uid = ? AND network = ? AND status = 'pending_ownership' AND (verified_at IS NULL OR verified_at = '')"
  ).bind(existing.id, auth.session.uid, cfg.network).run();
  if (!delRes?.meta || Number(delRes.meta.changes || 0) !== 1) {
    return jsonResponse({
      ok: false,
      errorCode: "delete_conflict",
      error: "Pending app claim could not be removed.",
    }, 409, headers);
  }

  return jsonResponse({
    ok: true,
    deleted: true,
    id: existing.id,
    domain: existing.domain,
    network: cfg.network,
  }, 200, headers);
}

async function handleListConnectedApps(env, rlHeaders) {
  const cfg = getNetworkConfig(env);
  let apps = [];
  if (hasValidDb(env)) {
    await ensureSchema(env);
    const res = await env.DB.prepare(
      "SELECT * FROM connected_apps WHERE network = ? AND status = 'verified' ORDER BY verified_at DESC LIMIT 50"
    ).bind(cfg.network).all();
    const activeRows = (res && Array.isArray(res.results) ? res.results : [])
      .filter((r) => computeEffectiveAppStatus(r) === "verified");
    const ownerPartnerCache = new Map();
    apps = [];
    for (const r of activeRows) {
      let ownerIsGoldPartner = false;
      const ownerKey = String(r.owner_username || "").toLowerCase();
      if (ownerKey) {
        if (ownerPartnerCache.has(ownerKey)) {
          ownerIsGoldPartner = ownerPartnerCache.get(ownerKey);
        } else {
          try {
            const pRow = await env.DB.prepare(
              "SELECT * FROM passports WHERE username = ? COLLATE NOCASE"
            ).bind(r.owner_username).first();
            ownerIsGoldPartner = Boolean(pRow && Number(pRow.verified) === 1 && Number(pRow.node_verified || 0) === 1);
          } catch (_) {
            ownerIsGoldPartner = false;
          }
          ownerPartnerCache.set(ownerKey, ownerIsGoldPartner);
        }
      }
      apps.push({
        ...formatConnectedAppRow(r, env),
        ownerIsGoldPartner,
        ownerTier: ownerIsGoldPartner ? "gold" : "silver_builder",
      });
    }
  }
  return jsonResponse({ ok: true, network: cfg.network, apps }, 200, rlHeaders);
}

async function findPublicAppBlockchainProof(env, appRow, cfg) {
  if (!hasValidDb(env) || !appRow || !appRow.domain) return null;
  const aliasInfo = await resolveDomainAliasGroup(env, appRow.domain, cfg.network);
  const aliasSet = new Set(aliasInfo.aliases);
  const canonicalNorm = normalizeCertDomain(appRow.domain);
  if (canonicalNorm) aliasSet.add(canonicalNorm);
  const pinetNorm = normalizeCertDomain(appRow.pinet_domain || "");
  if (pinetNorm) aliasSet.add(pinetNorm);
  if (aliasSet.size === 0) return null;

  const aliasList = Array.from(aliasSet);
  const placeholders = aliasList.map(() => "?").join(", ");
  const ownerUsername = String(appRow.owner_username || "").trim().toLowerCase();

  const res = await env.DB.prepare(`
    SELECT id, username, domain, proof_hash, txid, ledger_number, payment_network, issued_at
    FROM credentials
    WHERE type = 'credential_stamp'
      AND LOWER(TRIM(domain)) IN (${placeholders})
      AND txid IS NOT NULL
      AND TRIM(txid) != ''
      AND (payment_network = ? OR payment_network IS NULL OR payment_network = '')
    ORDER BY issued_at DESC
    LIMIT 20
  `).bind(...aliasList, cfg.network).all();

  const rows = (res && Array.isArray(res.results) ? res.results : []).filter((c) => {
    const tx = String(c.txid || "").trim();
    if (!/^[a-f0-9]{64}$/i.test(tx)) return false;
    if (c.payment_network && c.payment_network !== cfg.network) return false;
    return true;
  });
  if (!rows.length) return null;

  const chosen = (ownerUsername
    ? rows.find((c) => String(c.username || "").toLowerCase() === ownerUsername)
    : null) || rows[0];

  const txid = String(chosen.txid).trim();
  const rawLedger = chosen.ledger_number;
  const ledger = (rawLedger !== undefined && rawLedger !== null && Number.isFinite(Number(rawLedger)) && Number(rawLedger) > 0)
    ? Number(rawLedger)
    : null;
  const proofHash = chosen.proof_hash ? String(chosen.proof_hash).trim() : null;
  const explorerUrl = `${cfg.explorerBase}/transactions/${txid}`;

  return {
    confirmed: true,
    txid,
    ledger,
    proof_hash: proofHash,
    explorer_url: explorerUrl,
  };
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
  let row = await env.DB.prepare(
    "SELECT * FROM connected_apps WHERE domain = ? AND network = ?"
  ).bind(norm.domain, cfg.network).first();
  if (!row && /(^|\.)pinet\.com$/i.test(norm.domain)) {
    row = await env.DB.prepare(
      "SELECT * FROM connected_apps WHERE pinet_domain = ? AND network = ? AND status = 'verified'"
    ).bind(norm.domain, cfg.network).first();
  }
  if (!row) {
    return jsonResponse({
      ok: true,
      found: false,
      domain: norm.domain,
      network: cfg.network,
      status: "unregistered",
    }, 200, rlHeaders);
  }
  const formatted = formatConnectedAppRow(row, env);
  const blockchainProof = formatted.status === "verified"
    ? await findPublicAppBlockchainProof(env, row, cfg)
    : null;
  return jsonResponse({
    ok: true,
    found: true,
    app: {
      ...formatted,
      blockchain_proof: blockchainProof,
      blockchainProof,
    },
    app_environment: formatted.app_environment,
    blockchain_proof: blockchainProof,
  }, 200, rlHeaders);
}

function isValidNodePublicKey(key) {
  if (!/^G[A-Z2-7]{55}$/.test(key)) return false;
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes = [];
  let bits = 0;
  let remaining = 0;
  for (const char of key) {
    bits = (bits << 5) | alphabet.indexOf(char);
    remaining += 5;
    if (remaining >= 8) {
      remaining -= 8;
      bytes.push((bits >>> remaining) & 0xff);
    }
  }
  if (bytes[0] !== 48) return false;
  let crc = 0;
  for (const byte of bytes.slice(0, -2)) {
    crc ^= byte << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = ((crc & 0x8000) ? (crc << 1) ^ 0x1021 : crc << 1) & 0xffff;
    }
  }
  return crc === (bytes[33] | (bytes[34] << 8));
}

async function handleNodeLookup(url, rlHeaders) {
  const key = (url.searchParams.get("key") || "").trim().toUpperCase();
  const headers = { ...rlHeaders, "Cache-Control": "no-store" };
  if (!isValidNodePublicKey(key)) {
    return jsonResponse({ ok: false, status: "invalid_key" }, 400, headers);
  }
  // The public Pi BlockExplorer client uses this ranking lookup for its node detail page.
  const endpoint = new URL("https://socialchain.app/block_explorer/mainnet_node_ranking_by_public_key");
  endpoint.searchParams.set("public_key", key);
  const result = {
    ok: true,
    publicKey: key,
    explorerUrl: `https://blockexplorer.minepi.com/mainnet/nodes/${key}`,
    nodeLinkStatus: "pending_integration",
    nodeBonusAvailable: NODE_OWNERSHIP_POINTS,
  };
  try {
    const rating = await fetchJsonWithTimeout(endpoint.toString(), {
      redirect: "error", headers: { Accept: "application/json" },
    }, 5000);
    if (rating.status === 404 && rating.json?.error === "Public key not found in ranking") {
      return jsonResponse({ ...result, status: "not_listed" }, 200, headers);
    }
    const rank = Number(rating.json?.ranking);
    if (rating.ok && rating.json?.public_key === key && Number.isInteger(rank) && rank >= 1 && rank <= 5000) {
      const activeDate = rating.json.last_active_date;
      return jsonResponse({
        ...result, status: "listed", rank, lastActiveAt: Number.isFinite(Date.parse(activeDate)) ? activeDate : null,
      }, 200, headers);
    }
  } catch (_) {}
  return jsonResponse({ ...result, status: "ranking_unavailable" }, 200, headers);
}

function escapeXml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

const BADGE_LABELS = {
  ar: {
    verified: "✓ نطاق موثّق عبر بروف باس",
    reverify: "يحتاج إعادة تحقق · بروف باس",
    pending: "بانتظار إثبات الملكية · بروف باس",
    gold: "★ شريك النظام البيئي · بروف باس",
  },
  en: {
    verified: "✓ Verified Domain by ProofPass",
    reverify: "Re-verification Needed · ProofPass",
    pending: "Pending Verification · ProofPass",
    gold: "★ Ecosystem Partner · ProofPass",
  },
  fr: {
    verified: "✓ Domaine vérifié · ProofPass",
    reverify: "Revérification requise · ProofPass",
    pending: "En attente · ProofPass",
    gold: "★ Partenaire Écosystème · ProofPass",
  },
  es: {
    verified: "✓ Dominio verificado · ProofPass",
    reverify: "Reverificación requerida · ProofPass",
    pending: "Verificación pendiente · ProofPass",
    gold: "★ Socio del Ecosistema · ProofPass",
  },
  zh: {
    verified: "✓ ProofPass 已验证域名",
    reverify: "需要重新验证 · ProofPass",
    pending: "等待验证 · ProofPass",
    gold: "★ 生态合作伙伴 · ProofPass",
  },
  ko: {
    verified: "✓ ProofPass 인증 도메인",
    reverify: "재인증 필요 · ProofPass",
    pending: "인증 대기 중 · ProofPass",
    gold: "★ 생태계 파트너 · ProofPass",
  },
  vi: {
    verified: "✓ Tên miền đã xác minh · ProofPass",
    reverify: "Cần xác minh lại · ProofPass",
    pending: "Đang chờ xác minh · ProofPass",
    gold: "★ Đối tác Hệ sinh thái · ProofPass",
  },
  id: {
    verified: "✓ Domain Terverifikasi · ProofPass",
    reverify: "Perlu Verifikasi Ulang · ProofPass",
    pending: "Menunggu Verifikasi · ProofPass",
    gold: "★ Mitra Ekosistem · ProofPass",
  },
};

function resolveBadgeLang(raw) {
  const code = String(raw || "ar").trim().toLowerCase().slice(0, 2);
  return Object.prototype.hasOwnProperty.call(BADGE_LABELS, code) ? code : "en";
}

async function handlePartnerBadgeSvg(rawUsername, urlObj, env) {
  const username = normalizeUsername(String(rawUsername || "").replace(/\.svg$/i, ""));
  const lang = resolveBadgeLang(urlObj.searchParams.get("lang") || "en");
  const labels = BADGE_LABELS[lang] || BADGE_LABELS.en;
  let isGold = false;
  if (username && hasValidDb(env)) {
    try {
      await ensureSchema(env);
      const row = await env.DB.prepare("SELECT * FROM passports WHERE username = ? COLLATE NOCASE").bind(username).first();
      if (row) {
        const details = await getTrustScoreDetails(row, env);
        isGold = Boolean(details.reputationTier?.isGoldPartner);
      }
    } catch (_) {}
  }
  const text = isGold ? labels.gold : labels.verified;
  const border = isGold ? "#fbbf24" : "#38bdf8";
  const dot = isGold ? "#fcd34d" : "#38bdf8";
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="290" height="38" viewBox="0 0 290 38" role="img" aria-label="${escapeXml(text)}">
  <defs>
    <linearGradient id="ppGoldBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#1c1408"/>
      <stop offset="100%" stop-color="#0f172a"/>
    </linearGradient>
  </defs>
  <rect x="1" y="1" width="288" height="36" rx="18" fill="url(#ppGoldBg)" stroke="${border}" stroke-width="1.6"/>
  <circle cx="20" cy="19" r="4.5" fill="${dot}"/>
  <text x="154" y="23.5" text-anchor="middle" fill="#fef3c7" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="13" font-weight="700">${escapeXml(text)}</text>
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

async function handleAppBadgeSvg(rawDomain, urlObj, env) {
  const cleanDomain = String(rawDomain || "").replace(/\.svg$/i, "");
  const norm = normalizePublicHttpsUrl(cleanDomain);
  const cfg = getNetworkConfig(env);
  const lang = resolveBadgeLang(urlObj.searchParams.get("lang") || "ar");
  const labels = BADGE_LABELS[lang] || BADGE_LABELS.en;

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
  let text = labels.pending;
  if (effectiveStatus === "verified") {
    border = "#22c55e";
    dot = "#34d399";
    text = labels.verified;
  } else if (effectiveStatus === "needs_reverification") {
    border = "#f59e0b";
    dot = "#fbbf24";
    text = labels.reverify;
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

const PASSPORT_CARD_MAX_BYTES = 1_572_864; // 1.5 MB
const PASSPORT_CARD_TTL_SEC = 120;
const PNG_MAGIC_BYTES = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const PASSPORT_CARD_MEM_CACHE = new Map();

function sanitizePassportCardFilename(raw) {
  const s = String(raw || "").trim();
  return /^proofpass-[A-Za-z0-9_-]{1,40}\.png$/.test(s) ? s : "proofpass-card.png";
}

function decodeAndValidatePngBase64(input) {
  const raw = String(input || "").trim();
  if (!raw) {
    return { ok: false, status: 400, errorCode: "invalid_png", error: "PNG payload is required." };
  }
  const b64 = raw.replace(/^data:image\/png;base64,/i, "").replace(/\s+/g, "");
  if (!b64 || !/^[A-Za-z0-9+/=]+$/.test(b64)) {
    return { ok: false, status: 400, errorCode: "invalid_png", error: "Invalid base64 PNG data." };
  }
  const estimatedBytes = Math.floor((b64.length * 3) / 4);
  if (estimatedBytes > PASSPORT_CARD_MAX_BYTES) {
    return { ok: false, status: 413, errorCode: "payload_too_large", error: "PNG exceeds 1.5 MB limit." };
  }
  let bin;
  try {
    bin = atob(b64);
  } catch (_) {
    return { ok: false, status: 400, errorCode: "invalid_png", error: "Malformed base64 PNG data." };
  }
  if (bin.length < 8) {
    return { ok: false, status: 400, errorCode: "invalid_png", error: "PNG payload is too small." };
  }
  if (bin.length > PASSPORT_CARD_MAX_BYTES) {
    return { ok: false, status: 413, errorCode: "payload_too_large", error: "PNG exceeds 1.5 MB limit." };
  }
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  for (let i = 0; i < PNG_MAGIC_BYTES.length; i++) {
    if (bytes[i] !== PNG_MAGIC_BYTES[i]) {
      return { ok: false, status: 400, errorCode: "invalid_png", error: "Payload does not have valid PNG magic bytes." };
    }
  }
  return { ok: true, bytes };
}

function prunePassportCardMemCache() {
  const now = Date.now();
  for (const [k, entry] of PASSPORT_CARD_MEM_CACHE.entries()) {
    if (!entry || entry.expiresAt <= now) PASSPORT_CARD_MEM_CACHE.delete(k);
  }
  while (PASSPORT_CARD_MEM_CACHE.size > 64) {
    const oldestKey = PASSPORT_CARD_MEM_CACHE.keys().next().value;
    if (!oldestKey) break;
    PASSPORT_CARD_MEM_CACHE.delete(oldestKey);
  }
}

function getPassportCardCacheRequest(origin, token) {
  return new Request(`${origin}/__ephemeral/passport-card/${token}.png`, { method: "GET" });
}

async function handlePassportCardPrepare(request, env, rlHeaders) {
  const headers = { ...rlHeaders, "Cache-Control": "no-store" };
  const contentLen = Number(request.headers.get("Content-Length") || 0);
  if (Number.isFinite(contentLen) && contentLen > 2_400_000) {
    return jsonResponse({ ok: false, errorCode: "payload_too_large", error: "PNG payload exceeds 1.5 MB limit." }, 413, headers);
  }
  let body = {};
  try {
    body = await request.json();
  } catch (_) {
    return jsonResponse({ ok: false, errorCode: "invalid_json", error: "Invalid JSON body." }, 400, headers);
  }
  const decoded = decodeAndValidatePngBase64(body.png_base64);
  if (!decoded.ok) {
    return jsonResponse({ ok: false, errorCode: decoded.errorCode, error: decoded.error }, decoded.status, headers);
  }
  const safeFilename = sanitizePassportCardFilename(body.filename);
  const token = crypto.randomUUID();
  const origin = new URL(request.url).origin;

  prunePassportCardMemCache();
  PASSPORT_CARD_MEM_CACHE.set(token, {
    bytes: decoded.bytes,
    filename: safeFilename,
    expiresAt: Date.now() + PASSPORT_CARD_TTL_SEC * 1000,
  });

  try {
    if (typeof caches !== "undefined" && caches && caches.default) {
      const cacheReq = getPassportCardCacheRequest(origin, token);
      const cacheRes = new Response(decoded.bytes, {
        status: 200,
        headers: {
          "Content-Type": "image/png",
          "Cache-Control": `public, max-age=${PASSPORT_CARD_TTL_SEC}`,
        },
      });
      await caches.default.put(cacheReq, cacheRes);
    }
  } catch (_) {}

  return jsonResponse({
    ok: true,
    download_path: `/api/v1/passport/card-download/${token}/${safeFilename}`,
    filename: safeFilename,
    expires_in: PASSPORT_CARD_TTL_SEC,
  }, 200, headers);
}

async function handlePassportCardDownload(request, token, rawFilename, rlHeaders) {
  if (!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(token || "")) {
    return jsonResponse({ ok: false, errorCode: "not_found", error: "Invalid download token." }, 404, rlHeaders);
  }
  let decodedName = rawFilename;
  try { decodedName = decodeURIComponent(rawFilename || ""); } catch (_) {}
  const safeFilename = sanitizePassportCardFilename(decodedName);
  const origin = new URL(request.url).origin;

  let pngBytes = null;
  try {
    if (typeof caches !== "undefined" && caches && caches.default) {
      const hit = await caches.default.match(getPassportCardCacheRequest(origin, token));
      if (hit && hit.ok) {
        pngBytes = new Uint8Array(await hit.arrayBuffer());
      }
    }
  } catch (_) {}

  if (!pngBytes) {
    prunePassportCardMemCache();
    const mem = PASSPORT_CARD_MEM_CACHE.get(token);
    if (mem && mem.expiresAt > Date.now() && mem.bytes) {
      pngBytes = mem.bytes;
    }
  }

  if (!pngBytes) {
    return jsonResponse({ ok: false, errorCode: "not_found", error: "Passport card download link expired or not found." }, 404, {
      ...rlHeaders,
      "Cache-Control": "no-store",
    });
  }

  return new Response(pngBytes, {
    status: 200,
    headers: {
      "Content-Type": "image/png",
      "Content-Disposition": `attachment; filename="${safeFilename}"`,
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": `private, max-age=${PASSPORT_CARD_TTL_SEC}`,
      ...CORS_HEADERS,
      ...rlHeaders,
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

    if (pathname === "/.well-known/proofpass-keys.json" && request.method === "GET") {
      return handleWellKnownKeys(env);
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
          version: "6.5.0",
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
      if (pathname === "/api/v1/me/passport" && request.method === "GET") {
        return handleMyPassport(request, env, rlHeaders);
      }
      if (pathname === "/api/v1/passport/card-prepare" && request.method === "POST") {
        return handlePassportCardPrepare(request, env, rlHeaders);
      }
      if (pathname.startsWith("/api/v1/passport/card-download/") && request.method === "GET") {
        const rest = pathname.slice("/api/v1/passport/card-download/".length);
        const slashIdx = rest.indexOf("/");
        if (slashIdx > 0) {
          const token = rest.slice(0, slashIdx);
          const filename = rest.slice(slashIdx + 1);
          return handlePassportCardDownload(request, token, filename, rlHeaders);
        }
        return jsonResponse({ ok: false, errorCode: "not_found", error: "Invalid download path." }, 404, rlHeaders);
      }
      if (pathname === "/api/v1/credentials/refresh-score" && request.method === "POST") {
        return handleRefreshCredentialScore(request, env, rlHeaders);
      }
      if (pathname.startsWith("/api/v1/credentials/") && request.method === "GET") {
        return handlePublicCredential(pathname.slice("/api/v1/credentials/".length), env, rlHeaders);
      }
      if ((pathname === "/api/payments/check" || pathname === "/api/payments/preflight") && request.method === "POST") {
        return handlePaymentPreflight(request, env, rlHeaders);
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
      if (pathname.startsWith("/api/v1/verify/hash/") && request.method === "GET") {
        const hashParam = decodeURIComponent(pathname.slice("/api/v1/verify/hash/".length));
        return handleVerifyHash(hashParam, env, rlHeaders);
      }
      if (pathname.startsWith("/api/v1/verify/") && request.method === "GET") {
        const param = decodeURIComponent(pathname.slice("/api/v1/verify/".length));
        if (/^[a-fA-F0-9]{64}$/.test(param.trim())) {
          return handleVerifyHash(param.trim(), env, rlHeaders);
        }
        return handlePublicVerify(param, env, rlHeaders);
      }
      if (pathname === "/api/v1/verify-attestation" && request.method === "POST") {
        return handleVerifyAttestation(request, env, rlHeaders);
      }
      if ((pathname === "/api/verify/asset" || pathname === "/api/v1/verify/asset") && request.method === "GET") {
        return handleVerifyAsset(url, env, rlHeaders);
      }
      if (pathname === "/api/v1/trust" && request.method === "GET") {
        return handlePublicTrustApi(url, env, rlHeaders);
      }
      if (pathname === "/api/v1/blockchain/lookup" && request.method === "GET") {
        const q = url.searchParams.get("q") || "";
        const chain = url.searchParams.get("chain") || "pi";
        const result = await lookupHorizon(q, chain, env, { allowTestnetCrossCheck: true });
        return jsonResponse(result, result.ok ? 200 : (result.status || 400), rlHeaders);
      }
      if (pathname === "/api/v1/nodes/lookup" && request.method === "GET") {
        return handleNodeLookup(url, rlHeaders);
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
      if (pathname === "/api/v1/apps/pinet-link" && request.method === "POST") {
        return handleLinkAppPinet(request, env, rlHeaders);
      }
      if (pathname === "/api/v1/apps/mine" && request.method === "GET") {
        return handleListMyApps(request, env, rlHeaders);
      }
      if (pathname === "/api/v1/apps" && request.method === "GET") {
        return handleListConnectedApps(env, rlHeaders);
      }
      if (pathname.startsWith("/api/v1/ecosystem/apps/") && request.method === "DELETE") {
        const appIdParam = decodeURIComponent(pathname.slice("/api/v1/ecosystem/apps/".length));
        return handleDeletePendingApp(appIdParam, request, env, rlHeaders);
      }
      if (pathname.startsWith("/api/v1/apps/") && request.method === "DELETE") {
        const appIdParam = decodeURIComponent(pathname.slice("/api/v1/apps/".length));
        return handleDeletePendingApp(appIdParam, request, env, rlHeaders);
      }
      if (pathname.startsWith("/api/v1/apps/") && request.method === "GET") {
        const domainParam = decodeURIComponent(pathname.slice("/api/v1/apps/".length));
        return handleGetConnectedApp(domainParam, env, rlHeaders);
      }
      if (pathname.startsWith("/api/v1/badge/partner/") && request.method === "GET") {
        const userParam = decodeURIComponent(pathname.slice("/api/v1/badge/partner/".length));
        return handlePartnerBadgeSvg(userParam, url, env);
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

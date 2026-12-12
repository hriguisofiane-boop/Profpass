import sqlite3
from datetime import datetime, timedelta, timezone

conn = sqlite3.connect(":memory:")
cur = conn.cursor()

# Exact schema from worker/index.js
cur.execute("""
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
""")

now = datetime.now(timezone.utc)
now_iso = now.isoformat().replace("+00:00", "Z")
future_tok_iso = (now + timedelta(minutes=30)).isoformat().replace("+00:00", "Z")
past_tok_iso = (now - timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
valid_90d_iso = (now + timedelta(days=90)).isoformat().replace("+00:00", "Z")

# Seed pending ownership row
cur.execute("""
INSERT INTO connected_apps (
  id, domain, network, app_name, app_url, owner_username, owner_pi_uid,
  status, verification_token, token_expires_at, https_ok, validation_key_ok, pi_sdk_ok,
  checks_passed, trust_score, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending_ownership', ?, ?, 1, 1, 1, 3, 100, ?, ?)
""", ("app_1", "live-now.hriguisofiane.workers.dev", "pi-testnet", "LIVE NOW",
      "https://live-now.hriguisofiane.workers.dev", "Pepe08087", "uid-pepe",
      "proofpass-verify=tok_old", future_tok_iso, now_iso, now_iso))

VERIFY_SQL = """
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
"""

CHALLENGE_SQL = """
UPDATE connected_apps
SET app_name = ?, app_url = ?, owner_username = ?, owner_pi_uid = ?,
    status = 'pending_ownership', verification_token = ?, token_expires_at = ?,
    https_ok = 1, validation_key_ok = 1, pi_sdk_ok = 1, checks_passed = 3, trust_score = 100, updated_at = ?
WHERE domain = ? AND network = ?
  AND (status != 'verified' OR (expires_at IS NOT NULL AND expires_at <= ?))
"""

# 1. Refresh token while old verification is in-flight -> old token MUST update 0 rows
cur.execute(CHALLENGE_SQL, ("LIVE NOW", "https://live-now.hriguisofiane.workers.dev", "Pepe08087", "uid-pepe",
                            "proofpass-verify=tok_new", future_tok_iso, now_iso,
                            "live-now.hriguisofiane.workers.dev", "pi-testnet", now_iso))
assert cur.rowcount == 1, f"Expected challenge refresh to update 1 row, got {cur.rowcount}"

cur.execute(VERIFY_SQL, (now_iso, valid_90d_iso, now_iso, "app_1", "live-now.hriguisofiane.workers.dev",
                         "pi-testnet", "https://live-now.hriguisofiane.workers.dev", "uid-pepe", "proofpass-verify=tok_old", now_iso))
assert cur.rowcount == 0, f"Stale token must update 0 rows, got {cur.rowcount}"

# 2. Expired token at commit time MUST update 0 rows
cur.execute("UPDATE connected_apps SET token_expires_at = ? WHERE id = 'app_1'", (past_tok_iso,))
cur.execute(VERIFY_SQL, (now_iso, valid_90d_iso, now_iso, "app_1", "live-now.hriguisofiane.workers.dev",
                         "pi-testnet", "https://live-now.hriguisofiane.workers.dev", "uid-pepe", "proofpass-verify=tok_new", now_iso))
assert cur.rowcount == 0, f"Expired token must update 0 rows, got {cur.rowcount}"

# A proof read from the old origin cannot verify a record whose origin has changed.
cur.execute("UPDATE connected_apps SET app_url = ?, token_expires_at = ? WHERE id = 'app_1'",
            ("https://live-now.hriguisofiane.workers.dev:8443", future_tok_iso))
cur.execute(VERIFY_SQL, (now_iso, valid_90d_iso, now_iso, "app_1", "live-now.hriguisofiane.workers.dev",
                         "pi-testnet", "https://live-now.hriguisofiane.workers.dev",
                         "uid-pepe", "proofpass-verify=tok_new", now_iso))
assert cur.rowcount == 0, f"Changed origin must update 0 rows, got {cur.rowcount}"
cur.execute("UPDATE connected_apps SET app_url = ? WHERE id = 'app_1'",
            ("https://live-now.hriguisofiane.workers.dev",))

# 3. Valid unexpired token updates EXACTLY 1 row -> status='verified'
cur.execute("UPDATE connected_apps SET token_expires_at = ? WHERE id = 'app_1'", (future_tok_iso,))
cur.execute(VERIFY_SQL, (now_iso, valid_90d_iso, now_iso, "app_1", "live-now.hriguisofiane.workers.dev",
                         "pi-testnet", "https://live-now.hriguisofiane.workers.dev", "uid-pepe", "proofpass-verify=tok_new", now_iso))
assert cur.rowcount == 1, f"Valid verification must update 1 row, got {cur.rowcount}"

# 4. Delayed challenge request against verified unexpired row MUST update 0 rows
cur.execute(CHALLENGE_SQL, ("LIVE NOW", "https://live-now.hriguisofiane.workers.dev", "Attacker", "uid-other",
                            "proofpass-verify=tok_late", future_tok_iso, now_iso,
                            "live-now.hriguisofiane.workers.dev", "pi-testnet", now_iso))
assert cur.rowcount == 0, f"Delayed challenge on verified app must update 0 rows, got {cur.rowcount}"

row_status = cur.execute("SELECT status, owner_pi_uid FROM connected_apps WHERE id = 'app_1'").fetchone()
assert row_status == ("verified", "uid-pepe"), f"Verified row must remain intact, got {row_status}"
print("PASS SQLITE: Real SQLite engine verified all 5 conditional D1 UPDATE invariants!")

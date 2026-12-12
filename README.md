# ProofPass — Universal Verification Gateway (Pi Network)

ProofPass is a unified trust, identity, and blockchain verification layer for Pioneers, Pi apps, transactions, and digital credentials on Pi Network (with cross-chain Stellar Horizon support).

## Phase 1 MVP Features
- **Digital Trust Passport (`جوازي` / My Passport):** Holographic Pioneer identity card with unique `PP-XXXX-PI` ID, Trust Score (`0–100`), scannable SVG QR code, and `0.01 Pi` Mainnet verification via Pi SDK (`Pi.createPayment`).
- **Public Pioneer & Blockchain Verifier (`فحص` / Verify):** Instant lookup for any `@username`, live Pi Mainnet / Stellar Horizon transaction or `G...` wallet verification with direct **Pi Block Explorer** links, and a real-time **Pi Ecosystem App Trust Scanner** (HTTPS, `validation-key.txt`, Pi SDK check).
- **Open Ecosystem REST API (`النظام البيئي + API`):** CORS-enabled public endpoint `GET /api/v1/verify/:username` built for seamless integration with **LIVE NOW**, **LuxSwap**, and any third-party Pi Network app.

## Phase 2 Roadmap
- **Soroban Smart Contracts (Rust/WASM):** Permanent on-chain `Credential Registry Contract` anchoring SHA-256 proof hashes directly on Pi / Stellar.

## Mainnet deployment (Cloudflare Workers + D1)

Deploy the Mainnet package from the project's `main` branch. It includes the
`proofpass-mainnet` Worker configuration, the existing Mainnet D1 binding, and
the Mainnet domain verification files. The configured verification fee is
`0.01 Pi`.

1. Check that the production Worker and D1 database in Cloudflare match
   `wrangler.jsonc`. The `LIVE_NOW_SERVICE` binding targets `live-now-mainnet`,
   which must exist in the same Cloudflare account.
2. Check the existing Mainnet Pi API key in the `PI_API_KEY` Worker secret.
   Set `PROOFPASS_ATTESTATION_SECRET` in Cloudflare if the public API should sign
   its attestations.
3. Confirm the production verification key in Pi Developer Portal.
   Cloudflare serves `web/validation-key.txt` at `/validation-key.txt`.
4. Run `npm install`, `npm run check` (with Python 3 available), and
   `npx wrangler deploy --dry-run`. Deploy the reviewed configuration with
   `npm run deploy`.
5. In Pi Browser, check the Mainnet badge and the `0.01 Pi` fee. Confirm the
   app opens and Pi sign-in works.
6. To list LIVE NOW on Mainnet, create a new ownership challenge for its
   production HTTPS origin. Serve that token from
   `/.well-known/proofpass-verification.txt` on that origin, then open the
   verification page from the resulting Mainnet badge.

Mainnet and Testnet app registrations and challenges are environment-specific.

# ProofPass — Universal Verification Gateway (Pi Network)

ProofPass is a unified trust, identity, and blockchain verification layer for Pioneers, Pi apps, transactions, and digital credentials on Pi Network (with cross-chain Stellar Horizon support).

## Phase 1 MVP Features
- **Digital Trust Passport (`جوازي` / My Passport):** Holographic Pioneer identity card with unique `PP-XXXX-PI` ID, Trust Score (`0–100`), scannable SVG QR code, and `0.1 Test-Pi` verification via Pi SDK (`Pi.createPayment`).
- **Public Pioneer & Blockchain Verifier (`فحص` / Verify):** Instant lookup for any `@username`, live Pi Testnet / Stellar Horizon transaction or `G...` wallet verification with direct **Pi Block Explorer** links, and a real-time **Pi Ecosystem App Trust Scanner** (HTTPS, `validation-key.txt`, Pi SDK check).
- **Open Ecosystem REST API (`النظام البيئي + API`):** CORS-enabled public endpoint `GET /api/v1/verify/:username` built for seamless integration with **LIVE NOW**, **LuxSwap**, and any third-party Pi Network app.

## Phase 2 Roadmap
- **Soroban Smart Contracts (Rust/WASM):** Permanent on-chain `Credential Registry Contract` anchoring SHA-256 proof hashes directly on Pi / Stellar.

## Deployment (Cloudflare Workers + D1)
1. Create a Cloudflare D1 database named `proofpass-testnet`.
2. Paste its `database_id` into `wrangler.jsonc`.
3. Add your `PI_API_KEY` (from Pi Developer Portal) as a Worker **Secret** in Cloudflare.
4. Deploy on the `testnet` branch (`npx wrangler deploy`).
5. **Important:** Keep root `pi-app-validation.txt`, `validation-key.txt`, and `_headers` untouched in your repository.

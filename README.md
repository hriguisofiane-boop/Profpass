# ProofPass — Universal Verification Gateway (Pi Network)

ProofPass is a unified trust, identity, and blockchain verification layer for Pioneers, Pi apps, transactions, and digital credentials on Pi Network (with cross-chain Stellar Horizon support).

## Phase 1 MVP Features
- **Digital Trust Passport (`جوازي` / My Passport):** Holographic Pioneer identity card with unique `PP-XXXX-PI` ID, Trust Score (`0–100`), scannable SVG QR code, and `0.01 Pi` Mainnet verification via Pi SDK (`Pi.createPayment`).
- **Public Pioneer & Blockchain Verifier (`فحص` / Verify):** Instant lookup for any `@username`, live Pi Mainnet / Stellar Horizon transaction or `G...` wallet verification with direct **Pi Block Explorer** links, and a real-time **Pi Ecosystem App Trust Scanner** (HTTPS, `validation-key.txt`, Pi SDK check).
- **Open Ecosystem REST API (`النظام البيئي + API`):** CORS-enabled public endpoint `GET /api/v1/verify/:username` built for seamless integration with **LIVE NOW**, **LuxSwap**, and any third-party Pi Network app.

## Phase 2 Roadmap
- **Soroban Smart Contracts (Rust/WASM):** Permanent on-chain `Credential Registry Contract` anchoring SHA-256 proof hashes directly on Pi / Stellar.

## Mainnet deployment (Cloudflare Workers + D1)

This package is based on the Testnet-tested ProofPass v6.1 source. Deploy it from
the project's `main` branch using the existing `proofpass-mainnet` Worker and its
`proofpass-mainnet` D1 binding. The included `wrangler.jsonc` and both copies of
`validation-key.txt` come from the previous ProofPass Mainnet archive.

1. Confirm the Worker and D1 IDs against the current production settings in Cloudflare.
2. Confirm the existing Mainnet `PI_API_KEY` Worker secret and the
   `PROOFPASS_ATTESTATION_SECRET` if signed verification responses are enabled.
3. Confirm that the hosted domain serves the Mainnet validation file at
   `/validation-key.txt` and matches the Pi Developer Portal. Cloudflare serves
   that file from `web/validation-key.txt`.
4. Run `npm install`, `npm run check`, and `npx wrangler deploy --dry-run`.
   Deploy the reviewed configuration with `npm run deploy`.
5. In Pi Browser, check the Mainnet badge and the `0.01 Pi` fee. After a
   deliberately authorized paid stamp, confirm the credential, the transaction
   on Pi Mainnet, and its single appearance after refreshing.

The API returns the passport's `amountPi` as a number rounded to seven decimal
places. The stored amount, payment fee checks, and issued credential records
retain their existing behavior.

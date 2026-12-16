# ProofPass v6.6.5 · Testnet

ProofPass provides a Pi-authenticated passport, paid verification stamps, public transaction and credential lookups, and a directory of linked apps.

## Testnet configuration

- Worker `proofpass-testnet`, bound to the existing `proofpass-testnet` D1 database.
- Payments are `0.1 Test-Pi`. The existing Pi integration, pending payment recovery and settlement checks remain in place.
- `LIVE_NOW_SERVICE` targets the existing `live-now` Worker in the same account.
- The root and `web/` copies of `validation-key.txt` come from the original Testnet package. Keep Worker secrets in Cloudflare. Use `PI_API_KEY` for the Testnet app and retain the current `PROOFPASS_ATTESTATION_SECRET` if configured.

## Ownership and score

The passport score starts at 35 after Pi sign-in. The first confirmed stamp raises the base to 85. Additional stamps issue shareable proofs and leave the score at the same base. One or more active domains add a single 5-point bonus to their owner's Pi account on that network. When the last qualifying domain expires, the bonus ends. The UI and API both use the same server-calculated score.

The agreed cap is 95 on a 100-point scale. Five points are reserved for verified Pi Node ownership, and the remaining five points outside this cap are unallocated. Until a provider can prove the node-to-account link, the Node award is pending. An existing verified passport keeps its 85-point base even if old payment details are incomplete. Historical stamps and payment records stay available, and a previously inflated score is recalculated on read. New payment settlements record the 85-point base. The existing attestation format signs the resulting numeric score.

From **My Passport → Boost your trust score**, use the app card to open the existing domain flow or My apps, or use the node card to open Node lookup in the Verify tab. The shelf shows which points were credited and highlights expired ownership. The selected Arabic or English locale applies to the interactive app, results, errors, badge previews and policy pages. User data and technical identifiers are rendered verbatim. The developer API preview shows the actual JSON response.

## Public node ranking lookup

Paste the public node key from Pi Desktop in **Verify → Node lookup**. `GET /api/v1/nodes/lookup?key=<public-key>` validates the key and uses the public ranking source used by [Pi BlockExplorer](https://blockexplorer.minepi.com/mainnet/nodes). It reports an exact rank and last activity date when listed, an explicit absence when the source reports no match, or an unavailable result if the source cannot be reached. This is Pi's published selection ranking and does not establish which network the individual node currently runs on or associate the key with the signed-in user. Lookup sends only the public node key to the ranking provider and does not create a passport record or award points. When Pi provides a trusted way to establish node ownership and recent activity, the planned award is once per account, subject to a seven-day grace period from the last confirmed activity.

## Renewing an app

Under **Ecosystem → My apps**, a signed-in owner can see status and expiry, renew verification, copy a live badge and open the public verification page. Publish the new token as `/.well-known/proofpass-verification.txt` or as `<meta name="proofpass-verify" content="…">` inside the homepage's `head`. The token is valid for 30 minutes. The Worker checks the saved HTTPS origin and uses the parsed HTML document for the meta option. Starting a renewal keeps the existing verification through its expiry. Successful renewal provides 90 days from verification and keeps the app, badge and public links stable.

## Public stamp links

Each eligible paid stamp shown in **My Passport** has a public link and a copy action. The link `/?credential=<id>` reads the stamp by its original ID through `GET /api/v1/credentials/<id>`, including older stamps beyond the 20 recent entries. It shows the original date, amount, proof hash and transaction ID. The explorer link appears when the payment network is recorded. The public proof omits private account and payment identifiers. Stamps have no automatic expiry in ProofPass.

## Local verification and Testnet deployment

Use Node.js 22.13 or later and Python 3.

```sh
npm ci
npm run check
npx wrangler deploy --dry-run
```

For an existing Testnet installation, use the current D1 database ID and Worker secrets. For a separate installation, set its Testnet D1 database ID and service binding in `wrangler.jsonc`, and use its own Testnet validation key in both copies. Run `npm run deploy` from the Testnet project when ready to publish to the configured Worker. In Pi Browser, exercise owner sign-in, a domain renewal, repeated Testnet stamps, public stamp links and a node ranking lookup. Switch the language while the lookup result is visible to confirm the page re-renders.

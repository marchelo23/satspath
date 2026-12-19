# Arkade Contract Ownership Proof Workflow

Use `createArkadeOwnershipAdapter` from `@satspath/wasm/wallet` to generate, review, sign, and verify an Arkade contract ownership proof directly inside a wallet host.

This flow replaces manual CLI challenge generation and manual Arkade Money Connect steps:

- **No manual Connect:** The adapter reads the wallet's mainnet address (`wallet.getAddress()` for `"ark"` or `wallet.getBoardingAddress()` for `"onchain"`) and x-only signer public key (`wallet.identity.xOnlyPublicKey()`) directly from the connected wallet host object. Do not run a manual Connect callback flow or copy-paste public keys by hand.
- **Signer in host only:** Signing happens strictly inside the wallet host via `wallet.identity.signMessage(digestBytes, "schnorr")` after explicit user consent.
- **Never export keys:** SatsPath WASM and the wallet adapter process public material only. Never export private keys, seed phrases, or `xprv`s, and never grant spend capability to the adapter.
- **Two-leaf `DefaultVtxo` only:** SatsPath reconstructs and verifies only the standard two-leaf Arkade `DefaultVtxo` Taproot contract:
  - BIP-341 NUMS internal key
  - Collaborative leaf: `<wallet> OP_CHECKSIGVERIFY <operator> OP_CHECKSIG`
  - Unilateral-exit leaf: `<sequence> OP_CSV OP_DROP <wallet> OP_CHECKSIG`
  - Matching the signed profile's mainnet Ark address (`ark1...`) or mainnet P2TR boarding address (`bc1p...`).
- **Executor and additional leaves unsupported:** Contracts that include executor leaves or any additional Taproot script leaves are unsupported and rejected.
- **Separate daemon submission:** `proveOwnership` returns a signed `MethodVerification` with `activated: false` and `canPay: false`. Submit the proof separately to `satspathd`, starting with `verify_only: true` before explicitly activating.

## 1. Prove Ownership in the Wallet Host

Initialize the `@satspath/wasm` SDK and pass it to `createArkadeOwnershipAdapter` from `@satspath/wasm/wallet`:

```js
import initWasm, * as satspathWasm from "@satspath/wasm";
import { createArkadeOwnershipAdapter } from "@satspath/wasm/wallet";

await initWasm();
const ownership = createArkadeOwnershipAdapter(satspathWasm);

const result = await ownership.proveOwnership({
  signedProfile,                     // Verified SignedPaymentProfile JSON object
  expectedAlias: "alice@example.com",
  expectedIdentityPubkey,            // 33-byte compressed hex identity pubkey pin
  rail: "ark",                       // "ark" (Ark address) or "onchain" (mainnet P2TR boarding)
  wallet,                            // Wallet host with identity.xOnlyPublicKey / identity.signMessage
  operatorPubkey,                    // 32-byte lowercase hex x-only trusted Arkade operator pubkey
  sequence,                          // Canonical BIP-68 relative locktime sequence (u32)
  ttlSeconds: 300,                   // Optional: 1..900 seconds (default: 300)
  requestConsent: async (prompt) => {
    // Display prompt.alias, prompt.address, prompt.rail, prompt.ttlSeconds (actual TTL),
    // prompt.verifiedAt, prompt.expiresAt, and prompt.message to the user.
    // Return strict boolean `true` only after explicit user approval.
    return await confirmWithUser(prompt);
  },
});
```

### Adapter Guarantees & Timing Rules

1. **Public-material challenge preparation:** WASM verifies `signedProfile` against `expectedAlias` and `expectedIdentityPubkey`, checks that the profile and matched mainnet method are unexpired and unrevoked, reconstructs the two-leaf `DefaultVtxo` contract, and emits a domain-separated `SatsPath Arkade Contract Ownership Proof v1` challenge and its SHA-256 digest.
2. **Host clock & short TTL bounds:** Timestamps are produced from the runtime clock (caller `nowSec` overrides are not accepted). Requested `ttlSeconds` must be in `1..900` (default `300`). If the profile or method expires sooner, WASM may shorten the actual TTL (`1..requested`); the adapter validates the actual TTL and passes it to `requestConsent` as `prompt.ttlSeconds`.
3. **Pre-consent and pre-sign freshness checks:** The adapter verifies challenge timestamps against `Date.now()` after preparation and again after `requestConsent` resolves `true`, refusing to invoke `wallet.identity.signMessage` if the challenge expired or is not yet valid (`verified_at > now` or `now >= expires_at`).
4. **No activation or spending:** `proveOwnership` returns `{ alias, address, rail, profileHash, verification, activated: false, canPay: false }`. It never mutates the profile, never submits to `satspathd`, and never invokes spend or key-export methods.

## 2. Submit Signed Proof to the Daemon (`verify_only: true`)

Serialize `result.verification` from the wallet host (for example, `JSON.stringify(result.verification)`) and export it into `VERIFICATION_JSON` before running the daemon submission commands below.

Submit `result.verification` (the signed `MethodVerification` JSON) separately to `satspathd` with `verify_only: true` first so the daemon verifies the signature, two-leaf `DefaultVtxo` contract, expiry, and replay constraints without mutating the active profile or transparency log:

```bash
export VERIFICATION_JSON='<output of JSON.stringify(result.verification)>'

curl --fail-with-body -s -X POST http://127.0.0.1:9737/v1/profile/methods/proof \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "$(jq -n --argjson verification "$VERIFICATION_JSON" \
        '{verification: $verification, verify_only: true}')"
```

For a separate local invite claim, use `POST /v1/claimed/profile/methods/proof` for both requests and include `"alias": "<claim-alias>"` in the request body.

A valid dry-run returns:

```json
{"verified":true,"activated":false}
```

> **Timing requirement:** `satspathd` requires `verified_at <= now` and `now - verified_at <= 600` seconds, and rejects replays or renewals whose `verified_at` is not strictly greater than any previously stored proof for the same `method_descriptor`. Submit promptly after `proveOwnership` completes.

## 3. Activate Explicitly (`verify_only: false`)

After `verify_only: true` succeeds, submit the exact same `MethodVerification` with `verify_only: false` (or omit `verify_only`) to commit the proof:

```bash
curl --fail-with-body -s -X POST http://127.0.0.1:9737/v1/profile/methods/proof \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "$(jq -n --argjson verification "$VERIFICATION_JSON" \
        '{verification: $verification, verify_only: false}')"
```

The daemon repeats all signature, two-leaf `DefaultVtxo` contract, expiry, and replay checks, then atomically commits the updated signed profile, `NameEvent`, and transparency checkpoint. If your profile is hosted externally, republish the updated signed profile so remote resolvers see the newly attached ownership proof.

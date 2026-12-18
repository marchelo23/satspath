# Mainnet preflight for a signed recipient

Use `satspath mainnet-preflight` to check one, two or all three direct
payment methods for the **same alias and amount**. Stop after reviewing the
instructions and optional fee comparison. The command never opens a wallet,
approves a payment, signs a transaction or submits anything to an Ark operator.
Selecting Lightning can request a real, unpaid BOLT11 invoice. Use a recipient
participating in the test. The resolver maintains local identity continuity
state in `SATSPATH_DIR` (default `.satspath`). Reuse the same directory.

## Receiver checklist

1. Publish one DNSSEC-authenticated BIP-353 TXT record at
   `<user>.user._bitcoin-payment.<domain>` with an HTTPS `sp-profile` pointer.
   Serve the matching, current, signed profile directly. For a daemon export,
   publish only the `signed_profile` field. See the
   [hosting example](multirail-payment-requests.md#cloudflare-and-signed-profile-hosting)
   for the record layout. For a dedicated pilot alias `alice@example.com`,
   the TXT value can be
   `bitcoin:?sp-profile=https%3A%2F%2Fexample.com%2F.well-known%2Fsatspath%2Falice`.
   Use your own domain and wallet-generated mainnet destinations. Keep
   tokens and private keys in their original applications.
2. Attach current [method proofs](API_REFERENCE.md#payment-method-ownership-attachment).
   Verify that the external wallet or service can supply each required proof
   before planning a combined trial.

| Rail | Receiver and independent checks | Expected instruction |
| --- | --- | --- |
| On-chain | Mainnet P2WPKH or key-path P2TR with an `OnchainAddressSignature` for the current identity and method. | `bitcoin:<address>?amount=...` |
| Lightning | Lightning Address with its invoice-signing public key, live HTTPS ownership challenge and LNURL-pay callback. Check the payee, mainnet currency, exact amount and remaining lifetime. | Amount-bound `lnbc…` invoice with at least 60 seconds remaining at validation |
| Direct Ark | A wallet-issued `ark1…` address, matching compressed output key, current ownership proof, and the same ASP as the payer. The payer independently pins the operator. Discovery checks Bitcoin, the signer, dust and VTXO bounds. | `bitcoin:?ark=<address>&amount=...` |

For the daemon's `ArkPubkeySignature`, the verifier expects a signature
under the public key configured for the method. With an address-backed
method this is the [Taproot output key](ark_routes.md#standard-daemon-receive-handoff).
Confirm that the receiving wallet can prove control of that key. A wallet
that exposes only a different internal signing key cannot complete this
proof. Keep the rail blocked in that case. Never export a spending key.

### Arkade Money compatibility

The [Arkade receive screen](https://github.com/arkade-os/wallet/blob/master/src/screens/Wallet/Receive/QrCode.tsx)
uses a boarding address for its Bitcoin destination. Its
[boarding contract](https://arkade-os.github.io/ts-sdk/variables/BoardingContractHandler.html)
uses a script tree. The current on-chain ownership verifier supports
P2WPKH and key-only P2TR, so that boarding address cannot satisfy the
Taproot proof even if its checksum and network are correct.

For Ark, the [SDK constructs the output](https://github.com/arkade-os/ts-sdk/blob/master/packages/sdk/src/script/base.ts)
with a Taproot NUMS internal key and spending scripts. The standard wallet
controls a script path. It cannot provide the direct output-key signature
required here. The [connect link](https://github.com/arkade-os/wallet#app-links)
can share public data with approval. A compatible ownership proof would
also need to bind the wallet signer to the actual contract and destination.
Treat both addresses as unverified until those checks are supported.

### Inspect receive methods before publishing

The [wallet adapter](SDK_QUICKSTART.md#read-only-wallet-adapter) runs a separate
mainnet check with one or more public receive methods. It accepts the
[Arkade wallet readers](https://arkade-os.github.io/ts-sdk/classes/Wallet.html)
and raw operator discovery data. The result reports whether the operator
in the address matches discovery and whether an independent pin was supplied.

For a Blink address, the only accepted callback is
`https://lnurl.blink.sv/lnurlp/blink.sv/<user>/invoice`. The identifier
in the LNURL metadata must match the address. Passing an existing invoice
checks its signature, network, amount, remaining lifetime and commitment
to the exact metadata string. Inspection never requests a new invoice.
An independently pinned invoice key can establish which node signed it.
The account holder still needs the provider's ownership challenge to bind
the Lightning Address to a signed SatsPath profile.

The result contains only check outcomes, network and amount. It is safe to
display as a diagnostic. It always returns `canPay: false` and
`ownershipVerified: false`. Only proceed to the payer rehearsal once the
receiver can satisfy all proofs for the selected methods.

## Pilot order

Start with the on-chain method to check the alias, signed profile and amount
without requesting an invoice. Next, check Ark with the payer's own operator
pin. Check Lightning last so the invoice is fresh. A new Lightning run may
create another unpaid invoice. Once the individual checks pass, request all
three together and review only the instructions from that last run.

Compare the on-chain address and the Ark address with the receiver's wallet.
Check the Lightning payee against the receiving service's known invoice key.
For each method, have the payer's wallet display the same destination, network
and amount before approval. Stop at the review screen. A wallet that cannot
read the instruction leaves that method untested for the pilot.

## Payer rehearsal

To check only the [public Arkade operator](https://docs.arkadeos.com/wallets/getting-started/developer-resources)
before configuring a recipient, run the following from the repository root.
It requests `GET /v1/info`, checks the Bitcoin network and whether the current
VTXO limits allow 1,000 sats, and checks that execution remains disabled.
This alone establishes neither operator pinning nor recipient ownership.

```sh
cargo test -p satspath-router --lib public_mainnet_preview_discovery -- --ignored
```

Build from the checkout under test. Set `RECIPIENT` to the participating
alias and `ARK_ORIGIN` and `ARK_OPERATOR` from the payer wallet's trusted
configuration. Use the bare HTTPS origin and the **32-byte x-only** operator
key in hex. The receiver daemon separately takes a **33-byte compressed**
`ark_asp_pubkey`. Deriving a pin from this run's discovery response would
defeat the independent check.

```sh
set -eu
umask 077
cargo build -p satspath-cli
cli=target/debug/satspath
work=$(mktemp -d)
sats=1000
jq -n --arg origin "${ARK_ORIGIN:?}" --arg operator "${ARK_OPERATOR:?}" \
  '{onchain:true,lightning:true,ark_server:$origin,ark_operator:$operator}' \
  > "$work/sender.json"
"$cli" mainnet-preflight "$work/sender.json" \
  --recipient "${RECIPIENT:?}" --amount-sats "$sats" > "$work/resolved.json"
jq '{network, amount_sats, rails: [.candidates[].handoff.selected_method.type] | unique}' \
  "$work/resolved.json"
```

Choose an amount supported by all participants. To isolate a rail, replace
the sender JSON with `{"onchain":true}`, `{"lightning":true}`, or just the
two Ark fields. Exit zero requires at least one valid candidate for **each
requested rail**. A partial result fails the command. Inspect `rejected` in
the JSON if present. DNS, profile or configuration errors may leave no JSON.
Keep invoices, addresses and full output local. Record only the revision,
timestamp, network, amount, rail outcomes and redacted reasons.

## Optional fee comparison and stopping point

Obtain a [fee book](direct_fee_comparison.md) from the payer's wallet for
those exact instructions, including availability, expiry and total fee in
millisatoshis. Save it as `$work/fees.json`. Use your own cap in millisatoshis.

```sh
"$cli" compare-direct-fees "$work/fees.json" \
  --resolved-handoffs "$work/resolved.json" --recipient "$RECIPIENT" \
  --network mainnet --amount-sats "$sats" --max-fee-msats "${MAX_FEE_MSATS:?}" \
  > "$work/comparison.json"
jq -e 'select(.status == "fee_selection" and .requires_host_wallet_approval) |
  {rail, total_fee_msats, fee_expires_at}' "$work/comparison.json"
```

Stop on `no_route`, stale evidence, a changed invoice or any mismatch. Repeat
preparation and quoting together when evidence expires. Success establishes
that public instructions could be prepared. Liquidity, wallet compatibility,
actual fees and receipt by the payee still require separate evidence. The
dashboard's direct Ark flow, standalone `dns ark-handoff` and browser DNS Ark
handoffs retain their test-network restriction. This check covers neither
swaps nor BOLT12.

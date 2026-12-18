# Mainnet readiness regressions

For an opt-in check against an actual recipient, see the
[mainnet preflight plan](mainnet_preflight.md).

These checks cover discovery, validation, and the handoff to a wallet. They use
ephemeral DNS signing keys, loopback services, and regtest funds. Mainnet
addresses and signed invoices in the fixtures are inputs to validators.

| Boundary | Regression and expected result |
| --- | --- |
| Local DNSSEC | The native resolver validates against a trust anchor and checks the RRSIG validity window. An expired or revoked signing chain, a missing DS/signature, and an unsigned reply with AD set cannot produce a payment instruction. The existing signed-chain fixtures also verify tampered data and incorrect DS/DNSKEY linkage. |
| DNS transport and freshness | A loopback UDP server sets TC and its TCP peer returns a signed TXT answer with four strings whose combined length exceeds 255 bytes. The test checks that the resolver used TCP and reconstructed the exact record. It also exercises signed CNAME chains at 16 and 17 hops, CNAME cycles, SERVFAIL, timeout, authenticated denial fixtures, and the exact expiry boundary of a previously issued handoff. The handoff TTL is bounded by the returned TXT/CNAME TTLs and their RRSIG windows. |
| Encrypted DNS and re-query | `satspath dns resolve --dot` uses a TLS-only profile with local DNSSEC validation. The loopback test records client-to-server TCP bytes, verifies a TLS handshake and the absence of the DNS question in plaintext, and checks that a wrong certificate hostname fails before a DNS question reaches the server. At TTL expiry it rejects the old resolution and observes a fresh TXT query. |
| Alias and URI parsing | Case and surrounding whitespace normalize consistently for BIP-353 aliases. Cyrillic lookalikes and zero-width characters fail parsing while an ASCII Punycode label stays in that form. Two signed payment TXT records fail in either order. Duplicate URI parameters and unsupported required parameters fail after parameter-name decoding. |
| Network and amount | Native fixtures exercise four configured networks against addresses, Silent Payment codes, and signed BOLT11 invoices. The matrix checks that mainnet and test payloads are mutually rejected and that the BOLT11 Signet prefix is classified separately. Exact BTC, sats and msats conversion, fractional and supply limits, integer overflow, and mismatching URI/invoice amounts are checked. Amountless BOLT11 fails as a payable invoice. Exactly 60 seconds of remaining validity passes. At 59 seconds, the shared validator, Lightning retrieval, and wallet executor reject the invoice. A real Bitcoin Core regtest wallet rejects a 293-sat P2WPKH output under its default dust policy and accepts the valid send. |
| Identity and Ark | A signed profile with the wrong alias-bound key or a modified signed field cannot authorize a handoff. Loopback Ark discovery tests a 503, the client deadline, changed minimum and advertised fee parameters, a changed operator key, and the network policy. Ark requires updated discovery and an independently pinned operator. An advertised fee expression alone does not yield an exact fee estimate. |
| Routing | A profile advertises on-chain, Lightning, BOLT12, Silent Payments, and Ark together. The native scorer produces repeatable fee/privacy outcomes and refuses selection under a fee cap that excludes every candidate. Explicit Lightning and Silent Payments preferences in the typed on-chain entry point fail when unavailable. |
| Browser parity and privacy | A browser runs eight shared inputs against the native CLI and the WASM signed-profile handoff and compares the successful URIs and rejected inputs. Intercepted browser DoH requests use HTTPS POST, omit credentials, disallow redirects, and carry identical DNS questions across different payment amounts. An oversized response is rejected within the browser lookup. |
| Cross-runtime receiver validation | The native conformance CLI and the compiled WASM suite run the same fixed inputs for SegWit, BOLT11, BOLT12, Silent Payments, and Ark. Signed-profile routing passes a declared network alongside SegWit and Silent Payment addresses. Fixtures reject Signet methods when a Testnet wallet requests them, even though both address encodings use the same network prefix. |
| Wallet delivery parity | Native Rust and compiled browser WASM run the same five-rail delivery fixtures against fixed expected URIs or invoices. Both clients use the same finalizers for DNSSEC BOLT12 and pinned Ark ASP handoffs. The fixtures check exact amount, network, proof expiration and receiver or operator binding. |
| Diagnostics | The browser smoke intercepts console messages and uncaught errors, tests an invalid private-data sentinel against SDK and CLI diagnostics, and checks the temporary Chromium profile for crash dumps. The default WASM build leaves panic-detail logging off. Successful handoffs intentionally return public payment data to the API caller. |
| Parser robustness | CI runs bounded native fuzz targets for RFC 9102 proof decoding and verification, on-chain Bech32, Silent Payments, Ark, BOLT11, and BOLT12. Existing targets exercise BIP-321 and BIP-353. |

## Reproduce

The regtest script requires a running Docker daemon and `jq`.

```sh
cargo test -p satspath-core --test dnssec_integration
cargo run -p satspath-conformance -- test
cargo test -p satspath-conformance --test wallet_delivery
wasm-pack test --node crates/satspath-wasm --test integration
cargo run -p satspath-cli -- dns resolve signet-onchain@satspath.com --dot --json
cargo test -p satspath-core -p satspath-handoff -p satspath-router readiness_
cargo test -p satspath-router --test wallet_executor_integration
cargo build -p satspath-cli
bin/test-regtest-handoffs
cargo +nightly fuzz run fuzz_dnssec_proof -- -max_total_time=60 -max_len=262144
cargo +nightly fuzz run fuzz_wallet_payload -- -max_total_time=60
```

The [WASM workflow](../.github/workflows/wasm.yml) builds the package and CLI
before running the shared browser vectors. The [fuzz workflow](../.github/workflows/fuzz.yml)
runs 60-second PR jobs and longer scheduled jobs. Use
[public test-network acceptance](public_rail_acceptance.md) for live handoffs.

## Follow-up coverage

- Testnet and Signet share SegWit and Silent Payments prefixes. An authenticated
  profile can bind the method to its declared network. An address published on
  its own in DNS carries no independent Testnet-versus-Signet assertion. The
  caller supplies the wallet network for those DNS handoffs. BOLT11 encodes
  the distinction directly.
- The resolver issues a fresh DNS query on each lookup. The TTL test verifies
  that handoff evidence expires and re-resolution actually reaches the
  resolver. Public DNS provider cache eviction remains a separate test.
- Browser parity covers receiver validation and the payload delivered for each
  rail. BOLT12 and Ark DNS handoffs remain restricted to test networks. The
  signed-profile browser build requires HTTPS endpoints that permit CORS. The smoke checks
  diagnostics from the exercised paths and confirms the
  absence of new crash dumps during that run. Forced crashes, production crash
  reports, and application-wide memory profiling remain separate checks.
- Wallet-side replay detection is a separate settlement policy.
- Five-rail scoring and strict handoff checks cover separate entry points.
  End-to-end selection after a wallet capability or an Ark operator changes
  still needs coverage. BOLT12, Silent Payments, and Ark resolution fixtures
  exercise discovery and handoff validation. Full wallet execution requires
  separate test-network evidence.

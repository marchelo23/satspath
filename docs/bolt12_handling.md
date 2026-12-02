# BOLT12 handling: primitives, receive pointers, and remaining integration

## Current native implementation

[`satspath-router/src/bolt12.rs`](../crates/satspath-router/src/bolt12.rs) contains
checksumless Bech32 decoding with continuation handling, TLV parsing and Merkle
signature helpers, BOLT #4 blinded-path structures, invoice-request construction,
and invoice validation. These are component APIs, not evidence of a live wallet
payment or completed Core Lightning/LDK integration.

The native interfaces include:

- `Bolt12Signer`: host-provided signing; spending keys stay in the host boundary.
- `OnionMessageTransport`: host/gateway transport abstraction.
- `fetch_bolt12_invoice_via_transport`: constructs the request, dispatches through
  the supplied transport, and validates the returned invoice.
- `ReferenceNodeOnionTransport`: in-process reference responder for testing;
  its name does not mean it connects to an actual CLN/LDK node.

The offer→invoice-request→transport→invoice→wallet lifecycle is the intended
integration sequence. Route scoring or parsing an offer alone does not complete it.

## Daemon receive offers

Set `bolt12_offer` through `POST /v1/profile/methods`. The daemon validates
the public offer against its configured network and stores it in the signed
profile. `POST /v1/receive` with `rail: "bolt12"` and no `amount_sats` returns
`bitcoin:?lno=<offer>` after checking network and expiry. Use
`{"remove_methods":["bolt12"]}` to remove the offer while retaining another
receive method. Coverage runs through
[`acceptance_bolt12_offer_receive_method`](../crates/satspathd/tests/e2e_daemon_flow.rs).

Daemon/router/WASM payable quote generation and `PaymentIntent` host-wallet
dispatch reject BOLT12 until protocol-aware validation and wallet approval
integration are complete. An offer is not an amount-bound invoice. See
[PaymentIntent gates](payment_intent.md).

## BOLT12 HTTP proxy

The native HTTP helper reads `SATSPATH_BOLT12_PROXY`. It uses the same
`GET /invoice?offer=<offer>&amount_msats=<millisatoshis>` contract as the optional
[WASM helper](../crates/satspath-wasm/src/bolt12.rs). The
[worker](../proxy-workers/bolt12/src/index.ts) returns `{"invoice":"lni1..."}` on
success, HTTP 400 for invalid inputs, and HTTP 503 when the backend is missing or
misconfigured. Backend failures return HTTP 502 and timeouts return HTTP 504.

Set `CLN_REST_ORIGIN` to the HTTPS origin of a Core Lightning REST service and
store `CLN_FETCHINVOICE_RUNE` as a Worker secret. Restrict the rune to the
`fetchinvoice` RPC. The worker sends the offer and exact millisatoshi amount to
`POST /v1/fetchinvoice`. See the [Core Lightning RPC reference](https://docs.corelightning.org/reference/fetchinvoice).

The worker checks the invoice encoding. The native and browser SDK helpers
share a validator that checks the signature, offer, amount, network, and
expiry. The Merkle signature verifier is tested against the
[official BOLT 12 signature vector](https://github.com/lightning/bolts/blob/master/bolt12/signature-test.json).
The native parser accepts the standard invoice layout and the existing
experimental format. With a standard invoice, it verifies that the signed
offer fields match the requested offer. Core Lightning owns the invoice
request and checks the response against that request. For the standard `lno`
prefix, the offer's `offer_chains` TLV determines which networks are eligible.
With no chain TLV, the offer defaults to Bitcoin mainnet. The SDK requires the
invoice's chain to be present in the requested offer's supported networks.

Worker tests cover the REST contract with a mocked node. A regtest exchange with
Core Lightning v25.09 and Bitcoin Core v27.1 exercised the worker's HTTPS
request with a restricted rune. The sender fetched a 2,500-sat invoice for the
receiver's amountless offer over an open local channel, and the native SDK
validated the returned invoice. The signed offer and invoice are checked into
the [regtest fixture](../crates/satspath-core/tests/fixtures/bolt12-cln-regtest.json).
Run `cargo test -p satspath-core validates_core_lightning_regtest_invoice_from_the_proxy`
to verify the fixture. The WASM suite also checks this fixture and rejects a
mismatched amount. Payable browser quotes remain gated.

## Remaining verification

[Roadmap H8 / #208](https://github.com/satspath/satspath/issues/208) tracks the
payable rollout gates and further network coverage. Host wallet
approval, execution and external wallet evidence have their own rollout steps.

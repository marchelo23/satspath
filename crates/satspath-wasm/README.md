# SatsPath WASM

The browser SDK verifies native SatsPath signed profiles, validates BIP-353
DNSSEC payment instructions, and produces preview quotes for on-chain Bitcoin
addresses.

```ts
import init, { quote, verify_signed_profile } from "@satspath/wasm";

await init();
const quoteResult = await quote("alice@example.com", 1000);
if (quoteResult.status === "ok") console.log(quoteResult.qr);
```

Use the default web export with Vite or browser-native ES modules.
`@satspath/wasm/bundler` is available for bundlers that support static WASM
imports. Use `@satspath/wasm/signed-profile` for typed signed on-chain profiles
and Lightning Address handoffs. Its static-WASM counterpart is
`@satspath/wasm/signed-profile/bundler`. All exports include TypeScript declarations.
Post-quantum cryptography is available in a separate opt-in source build.

## Wallet adapter

Use the complete package for the typed adapter. Supply your own read-only
functions for one or more mainnet receive methods. These may use cached data.

```ts
import * as sdk from "@satspath/wasm/signed-profile";
import { createWalletAdapter } from "@satspath/wasm/wallet";

await sdk.default();
const adapter = createWalletAdapter(sdk);
export const checkAddress = (address: string) =>
  adapter.inspect({ network: "mainnet", amountSats: 1000, onchain: () => address });
```

The same entry point exports `arkadeReaders` and `blinkReader`. See the
wallet example in the source checkout at `docs/SDK_QUICKSTART.md`
for the full example. Inspection cannot authorize a payment or prove ownership.
The separate `prepare` method can resolve a handoff but cannot sign or send funds.

## Build and release

1. Use Node.js 24, Rust 1.100.1 with `wasm32-unknown-unknown`, wasm-pack 0.15.1, and Binaryen 130.
2. Run `cargo generate-lockfile`, then
   `node crates/satspath-wasm/scripts/build-package.mjs pkg/release`.
   A release run archives the resolved Cargo lockfile for rebuilding the same inputs.
3. Verify the tarball in a clean project using the TypeScript quickstart and
   `examples/wasm-vite`. Run the Chromium smoke test against the generated package.
4. Check the crate version and release tag. A protocol-breaking public API or wire
   change requires a major release, including the move from 0.x to 1.0.
5. A published GitHub release triggers the provenance-enabled npm workflow.
   Configure the npm organization to trust this repository and workflow before publishing.

The build reports raw, gzip, and Brotli WASM sizes for both targets. The
default bundle budget is **under 500,000 bytes with Brotli compression**.

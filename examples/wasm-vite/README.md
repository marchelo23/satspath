# WASM SDK with Vite and React

Build the package from the repository root and install it in the example.

```sh
cargo generate-lockfile
node crates/satspath-wasm/scripts/build-package.mjs pkg/release
npm install --prefix examples/wasm-vite
npm run dev --prefix examples/wasm-vite
```

The sample verifies signed profile JSON and requests an HTTPS-based on-chain
quote. It imports the default browser entry point and uses Vite's default
configuration.

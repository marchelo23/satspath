//! `satspath-wasm` — Preview WASM bindings for SatsPath.
//!
//! Provides:
//!   - `verify_signed_profile` — secp256k1 Schnorr verification
//!   - `canonical_profile_json` — deterministic canonical JSON bytes
//!   - `fingerprint_pubkey` — 8-char pubkey fingerprint
//!   - `topic_for_alias` — SHA-256 P2P topic derivation
//!   - `ChainResolver` — preview signed-profile resolvers
//!   - `Bip353Resolver` — client-validated DNSSEC payment instruction discovery
//!   - `quote` — resolve + verify + route + build standard on-chain BIP-21 QR payload
//!   - `build_qr_payload` — validated on-chain BIP-21 payment URI builder (Lightning, BOLT12, Silent Payments, and Ark fail closed in WASM)
//!
//! All dependencies are WASM-compatible (no tokio, reqwest, mio).

#![allow(warnings)]
use wasm_bindgen::prelude::*;

#[cfg(feature = "small_alloc")]
#[global_allocator]
static ALLOC: wee_alloc::WeeAlloc = wee_alloc::WeeAlloc::INIT;

pub mod arkade_ownership;
#[cfg(feature = "bip353")]
pub mod bip353;
#[cfg(feature = "bolt12")]
pub mod bolt12;
mod browser_fetch;
mod crypto;
pub mod handoff;
mod helpers;
mod resolver;
mod router;
#[cfg(feature = "signed-profile-handoff")]
mod sdk_lightning;
mod ssrf;
mod topic;
pub mod types;

pub use arkade_ownership::{attach_arkade_ownership_proof, prepare_arkade_ownership_challenge};
#[cfg(feature = "bip353")]
pub use bip353::Bip353Resolver;
#[cfg(feature = "bolt12")]
pub use bolt12::fetch_bolt12_invoice;
pub use crypto::{
    canonical_profile_json, derive_identity_keypair_from_seed, fingerprint_pubkey,
    sign_profile_json, verify_signed_profile,
};
pub use helpers::{identifier_hash, mask_identifier};
pub use resolver::{ChainResolver, HttpsWellKnownResolver, LocalRegistry, NostrNip05Resolver};
pub use router::{build_qr_payload, fetch_fee_estimate, quote, select_route, select_route_live};
pub use topic::topic_for_alias;
pub use types::{
    ArkOwnershipProof, BitcoinNetwork, ExecutionMode, FeeEstimate, FeeRateSnapshot, Invite,
    KeyRotation, MethodVerification, PaymentMethod, PaymentProfile, PaymentUrgency, QuoteRecipient,
    QuoteResponse, RouteQuote, RouteRequest, SignedPaymentProfile, SwapDirective, FALLBACK_FEES,
    LIGHTNING_THRESHOLD_SATS, ONCHAIN_FEE_BUFFER, ONCHAIN_FEE_THRESHOLD_SAT_VB,
};

/// Initialize the WASM module. The optional panic hook enables console diagnostics.
/// Call once at startup in Node.js: `init()`.
#[wasm_bindgen(start)]
pub fn initialize() {
    #[cfg(feature = "console_error_panic_hook")]
    console_error_panic_hook::set_once();
}

#[cfg(feature = "signed-profile-handoff")]
#[wasm_bindgen]
pub fn inspect_wallet_receivers(input: &str) -> Result<String, JsValue> {
    let now = u64::try_from(handoff::current_time())
        .ok()
        .filter(|&ts| ts > 0)
        .ok_or_else(|| JsValue::from_str("clock unavailable"))?;
    satspath_core::wallet_inspection::inspect_wallet_receivers(input, now)
        .map_err(JsValue::from_str)
}

//! Native SatsPath public payment resolution and handoff APIs.
//!
//! The native preflight prepares payment instructions for review in the host wallet.
//! Mainnet preflight resolution can return partial responses, so the host must
//! inspect both candidates and rejected entries, recheck expiry timestamps, and
//! obtain fee estimates plus explicit user approval before any payment.
//! Enabling Lightning selection may also request an unpaid invoice over the
//! network, while on-chain-only preflight avoids any Lightning network traffic.
//!
//! ```rust,no_run
//! use std::path::Path;
//! use satspath_sdk::{
//!     alias_handoffs::{resolve_mainnet_preflight, AliasHandoffRequest, ResolvedHandoffs},
//!     Bip353Resolver, SenderCapabilities,
//! };
//!
//! async fn preview(
//!     alias: &str, state_dir: &Path,
//! ) -> Result<ResolvedHandoffs, Box<dyn std::error::Error + Send + Sync>> {
//!     let resolver = Bip353Resolver::new(state_dir);
//!     let sender = SenderCapabilities {
//!         ark_server: None,
//!         has_lightning: false,
//!         has_onchain: true,
//!     };
//!     let request = AliasHandoffRequest {
//!         recipient: alias,
//!         network: "mainnet",
//!         amount_sats: 1_000,
//!         sender: &sender,
//!         sender_ark_operator: None,
//!     };
//!     let bundle = resolve_mainnet_preflight(&resolver, &request).await?;
//!     if bundle.candidates.is_empty() {
//!         return Err("no verified on-chain candidate".into());
//!     }
//!     Ok(bundle)
//! }
//! ```

pub use satspath_core::{
    Bip353Resolution, Bip353Resolver, BitcoinNetwork, PaymentMethod, SatsPathError,
};
pub use satspath_router::{
    direct_fees::{select_lowest_direct_fee, DirectFeeQuote, DirectFeeRequest, DirectFeeSelection},
    handoff::validate_payload,
    PaymentRail, PaymentUrgency, QuoteRecipient, QuoteResponse, SenderCapabilities,
};

pub use satspath_core::bip353::resolve_bip353;
pub use satspath_router::alias_handoffs;
pub use satspath_router::bolt12_dns_handoff;

pub mod sdk_handoff {
    pub use satspath_core::sdk_handoff::*;
    pub use satspath_router::sdk_ark::{
        prepare_ark_dns_handoff_at, resolve_ark_dns_handoff, ArkNetwork,
    };
    pub use satspath_router::sdk_lightning::{
        prepare_lightning_handoff, resolve_lightning_handoff,
    };

    /// Prepare the standard test-network BOLT12 invoice in the shared SDK format.
    pub async fn resolve_bolt12_dns_handoff(
        request: &HandoffRequest,
    ) -> Result<PreparedHandoff, HandoffError> {
        use satspath_core::SatsPathError;
        if request.rail != HandoffRail::Bolt12 {
            return Err(HandoffError::UnsupportedRail(request.rail));
        }
        let handoff = satspath_router::bolt12_dns_handoff::resolve_bolt12_dns_handoff(
            &request.alias,
            request.amount_sats,
            request.network,
        )
        .await
        .map_err(|error| HandoffError::Rejected(SatsPathError::Bip353(error.to_string())))?;
        handoff
            .into_prepared()
            .map_err(|error| HandoffError::Rejected(SatsPathError::Bip353(error.to_string())))
    }
}

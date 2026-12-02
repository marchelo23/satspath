//! Type definitions for WASM bindings — must match Rust satspath-core exactly

#![allow(
    dead_code,
    clippy::new_without_default,
    clippy::needless_borrow,
    clippy::needless_question_mark
)]
use serde::{Deserialize, Serialize};

pub use satspath_core::pqc::{HybridPublicKey, HybridSignature};
pub use satspath_core::{
    ArkOwnershipProof, BitcoinNetwork, KeyRotation, MethodVerification, PaymentMethod,
    PaymentProfile, SignedPaymentProfile,
};

/// Fee estimate from mempool.space
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FeeEstimate {
    pub fastest_fee: u64,
    pub half_hour_fee: u64,
    pub hour_fee: u64,
    pub economy_fee: u64,
    pub minimum_fee: u64,
}

/// Live fee rate snapshot used in routing decision
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeeRateSnapshot {
    pub fastest_sat_vb: u64,
    pub half_hour_sat_vb: u64,
    pub hour_sat_vb: u64,
}

/// Payment urgency
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PaymentUrgency {
    Low,
    Normal,
    High,
}

/// Routing request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteRequest {
    pub alias: String,
    pub amount_sats: u64,
    pub signed_profile: SignedPaymentProfile,
    pub urgency: PaymentUrgency,
    pub max_fee_sats: Option<u64>,
    pub max_fee_percent: Option<f64>,
}

/// Execution mode for the selected route
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    Preview,
    MainnetPreview,
    TestnetExperimental,
    ManualWallet,
}

/// Swap directive for experimental swap engine
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum SwapDirective {
    LightningPayment {
        target_ln_address: Option<String>,
    },
    Bolt12Payment {
        offer: String,
        target_invoice: Option<String>,
        has_blinded_paths: bool,
    },
    SubmarineSwap {
        target_invoice: Option<String>,
    },
    ReverseSwap {
        target_address: Option<String>,
        silent_payment_pubkey: Option<String>,
    },
    ChainSwap {
        target_address: Option<String>,
        silent_payment_pubkey: Option<String>,
    },
    ArkTransfer {
        server: String,
        pubkey: String,
    },
    ArkadeManual,
}

/// Route quote result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteQuote {
    pub selected_method: PaymentMethod,
    pub reason: String,
    pub estimated_fee_sats: u64,
    pub estimated_confirmation: String,
    pub fee_snapshot: Option<FeeEstimate>,
    pub swap_directive: SwapDirective,
    pub execution: ExecutionMode,
    pub wallet_hint: String,
}

/// High-level quote response — matches Rust `QuoteResponse` exactly
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum QuoteResponse {
    Ok {
        recipient: QuoteRecipient,
        selected_method: PaymentMethod,
        fee_sats: u64,
        eta: String,
        reason: String,
        qr: String,
        execution: ExecutionMode,
        wallet_hint: String,
    },
    NotRegistered {
        invite: Invite,
    },
    NoRoute {
        reason: String,
    },
    InvalidSignature {
        recipient: QuoteRecipient,
    },
}

/// Recipient info in quote response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuoteRecipient {
    pub alias: String,
    pub verified: bool,
    pub profile_signature_verified: bool,
    pub identifier_verified: bool,
    pub identifier_verification: String,
    pub fingerprint: Option<String>,
}

/// Invite for unregistered users
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invite {
    pub alias_hash: String,
    pub amount_sats: u64,
    pub created_at: i64,
    pub expires_at: i64,
    pub claim_url: String,
    pub warning: String,
    pub sender_signature: Option<String>,
    pub sender_pubkey: Option<String>,
    pub invite_id: Option<String>,
}

// ===== Router constants (mirroring Rust satspath-router) =====

/// Fallback fees when network is unavailable (conservative estimates)
pub const FALLBACK_FEES: FeeEstimate = FeeEstimate {
    fastest_fee: 20,
    half_hour_fee: 15,
    hour_fee: 10,
    economy_fee: 5,
    minimum_fee: 1,
};

/// Lightning threshold in satoshis (below this, Lightning is preferred)
pub const LIGHTNING_THRESHOLD_SATS: u64 = 100_000;

/// Maximum acceptable on-chain fee rate in sat/vB
pub const ONCHAIN_FEE_THRESHOLD_SAT_VB: u64 = 10;

/// 10% buffer on fee estimate for safety margin
pub const ONCHAIN_FEE_BUFFER: f64 = 1.10;

impl PaymentUrgency {
    pub fn select_fee_rate(&self, fees: &FeeEstimate) -> u64 {
        match self {
            PaymentUrgency::High => fees.fastest_fee,
            PaymentUrgency::Normal => fees.half_hour_fee,
            PaymentUrgency::Low => fees.hour_fee,
        }
    }

    pub fn expected_confirmation(&self) -> &'static str {
        match self {
            PaymentUrgency::High => "~10 min",
            PaymentUrgency::Normal => "~30 min",
            PaymentUrgency::Low => "~60 min",
        }
    }
}

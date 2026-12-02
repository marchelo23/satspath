//! The UX/backend **quote response contract**.
//!
//! One call — [`quote`] — resolves a recipient, verifies the signed profile,
//! checks expiry, selects a route, and builds a payment payload, returning a
//! single JSON-serializable [`QuoteResponse`] the frontend can render directly
//! by matching on `status`. The backend owns all protocol complexity.
//!
//! # Safety
//!
//! Responses carry **public data only**: payment profiles, public keys,
//! addresses, Lightning Addresses, LNURL/BOLT11 pointers, BIP-21 URIs, Ark
//! pointers, and invites. No funds are moved, nothing is signed or broadcast,
//! and no private key, seed, xprv, macaroon, cert, or secret is ever included —
//! [`build_qr_payload`] additionally screens payloads for private material.

use satspath_core::{
    create_invite,
    crypto::{check_profile_expiry, fingerprint_pubkey, verify_signed_profile},
    identifier_hash,
    profile::PaymentProfile,
    registry::Registry,
    resolver::{ChainResolver, ProfileResolver},
    resolvers::{bip353::Bip353Resolver, http::HttpResolver, nostr::NostrResolver},
    validation::validate_amount_sats,
    BitcoinNetwork, Invite, PaymentMethod, SatsPathError,
};
use serde::{Deserialize, Serialize};

use crate::fees::{fetch_fee_estimate_for_network, FeeEstimate, FALLBACK_FEES};
use crate::handoff::{fmt_btc, validate_payload};
use crate::lightning::is_lightning_available_for_amount_sync;
use crate::router::{select_route_with_fees, RouteRequest, LIGHTNING_THRESHOLD_SATS};
use tracing::Instrument;

/// Public, frontend-facing description of the recipient.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuoteRecipient {
    pub alias: String,
    /// Backward-compatible verification flag.
    ///
    /// New clients should prefer `profile_signature_verified` and
    /// `identifier_verified`. For signed-profile quotes this mirrors profile
    /// signature verification. For direct BIP-353 previews, legacy behavior may
    /// mirror DNSSEC identifier verification instead.
    pub verified: bool,
    pub profile_signature_verified: bool,
    pub identifier_verified: bool,
    pub identifier_verification: String,
    pub fingerprint: Option<String>,
}

/// The single response the UX renders by matching on `status`.
///
/// Serializes with an internal `status` tag in `snake_case`
/// (`ok` / `not_registered` / `no_route` / `invalid_signature`).
///
/// The `Ok` variant is intentionally larger than the others: the response shape
/// is the public UX/JSON contract, which embeds `PaymentMethod` unchanged. We do
/// not box it (that would alter the Rust API for consumers); the wire shape is
/// identical either way.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum QuoteResponse {
    Ok {
        recipient: QuoteRecipient,
        /// The selected payment method, embedded unchanged.
        selected_method: PaymentMethod,
        fee_sats: Option<u64>,
        eta: Option<String>,
        reason: String,
        qr: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        execution: Option<satspath_core::ExecutionMode>,
        #[serde(skip_serializing_if = "Option::is_none")]
        wallet_hint: Option<String>,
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

impl QuoteResponse {
    /// The `status` string this response serializes to (handy for callers/tests).
    pub fn status(&self) -> &'static str {
        match self {
            QuoteResponse::Ok { .. } => "ok",
            QuoteResponse::NotRegistered { .. } => "not_registered",
            QuoteResponse::NoRoute { .. } => "no_route",
            QuoteResponse::InvalidSignature { .. } => "invalid_signature",
        }
    }
}

// ─── Public entry points ──────────────────────────────────────────────────────

/// Resolve, verify, route, and build a payment payload for `recipient`.
///
/// Uses the local registry for known aliases, otherwise the public resolver chain.
/// Only amount-bound, validated on-chain or address-backed Ark payloads are
/// emitted. Unsupported rails return `no_route`; an amount-less pointer is
/// never a payable QR.
///
/// Returns a [`QuoteResponse`] for every protocol outcome (found / not
/// registered / no route / invalid signature) — the frontend never sees a Rust
/// error type.
pub async fn quote(recipient: &str, amount_sats: u64) -> QuoteResponse {
    let resolver = match default_resolver(recipient) {
        Ok(resolver) => resolver,
        Err(error) => {
            return QuoteResponse::NoRoute {
                reason: error.to_string(),
            }
        }
    };
    quote_inner(&resolver, recipient, amount_sats, None).await
}

/// Like [`quote`], but against a caller-supplied resolver (e.g. an API server
/// that manages its own resolver chain). Uses live mempool fees.
pub async fn quote_with_resolver<R>(
    resolver: &R,
    recipient: &str,
    amount_sats: u64,
) -> QuoteResponse
where
    R: ProfileResolver + Sync + ?Sized,
{
    quote_inner(resolver, recipient, amount_sats, None).await
}

/// Route a profile only after an external transparency verifier has accepted
/// it. The allow-list contains independently verified ownership descriptors.
pub async fn quote_verified_profile(
    signed: satspath_core::SignedPaymentProfile,
    recipient: &str,
    amount_sats: u64,
    allowed_method_descriptors: &[String],
) -> QuoteResponse {
    quote_verified_profile_for_network(
        signed,
        recipient,
        amount_sats,
        allowed_method_descriptors,
        "mainnet",
    )
    .await
}

/// Network-aware variant used by the daemon. Selects fee sources for `network`
/// without mutating the process-global `SATSPATH_NETWORK` environment.
pub async fn quote_verified_profile_for_network(
    mut signed: satspath_core::SignedPaymentProfile,
    recipient: &str,
    amount_sats: u64,
    allowed_method_descriptors: &[String],
    network: &str,
) -> QuoteResponse {
    if let Err(e) = validate_amount_sats(amount_sats) {
        return QuoteResponse::NoRoute {
            reason: e.to_string(),
        };
    }
    let verified = verify_signed_profile(&signed).unwrap_or(false);
    if !verified {
        return QuoteResponse::InvalidSignature {
            recipient: recipient_of(&signed.profile, false),
        };
    }
    if signed.profile.revoked {
        return QuoteResponse::NoRoute {
            reason: "Profile revoked.".into(),
        };
    }
    signed.profile.methods.retain(|method| {
        allowed_method_descriptors
            .iter()
            .any(|descriptor| descriptor == &method.ownership_descriptor())
    });
    if signed.profile.methods.is_empty() {
        return QuoteResponse::NoRoute {
            reason: "transparency verified, but no payment method has a valid ownership proof"
                .into(),
        };
    }
    if !signed.profile.alias.eq_ignore_ascii_case(recipient)
        || check_profile_expiry(&signed.profile).is_err()
    {
        return QuoteResponse::NoRoute {
            reason: "Profile expired or recipient alias mismatch.".into(),
        };
    }
    // Fetch only after signature, alias, expiry and independent ownership gates.
    // Preserve the original signed method; never replace it with fetched data.
    let mut invoices = std::collections::HashMap::new();
    for method in &signed.profile.methods {
        if matches!(method, PaymentMethod::Lightning { .. }) {
            if let Ok(invoice) =
                crate::lightning::fetch_verified_method_invoice(method, amount_sats, network).await
            {
                invoices.insert(method.ownership_descriptor(), invoice);
            }
        }
    }
    let recipient_hash = identifier_hash(recipient);
    route_verified_signed_with_invoices(
        signed,
        recipient,
        &recipient_hash,
        amount_sats,
        None,
        network,
        &invoices,
    )
    .await
}

// ─── QR / payment payload ──────────────────────────────────────────────────────

/// Build a public payment payload for a method.
///
/// - **On-chain** — a validated Bitcoin URI with an address and/or BIP-352 `sp`
///   receive pointer, bound to the requested amount.
/// - **Ark** — a validated wallet-generated address, bound to an exact BTC amount.
/// - **Lightning, BOLT12, legacy Ark pointers** — fail closed until a
///   network- and amount-bound payload can be validated.
pub fn build_qr_payload(method: &PaymentMethod, amount_sats: u64) -> satspath_core::Result<String> {
    validate_amount_sats(amount_sats)?;
    let (payload, network) = match method {
        PaymentMethod::Lightning { .. } => {
            return Err(SatsPathError::InvalidPaymentPointer(
                "Lightning pointers cannot bind the amount; a verified invoice is required".into(),
            ));
        }
        PaymentMethod::Onchain {
            network,
            address,
            silent_payment_pubkey,
            ..
        } => {
            let network = match network {
                BitcoinNetwork::Mainnet => "mainnet",
                BitcoinNetwork::Testnet => "testnet",
                BitcoinNetwork::Signet => "signet",
                BitcoinNetwork::Regtest => "regtest",
            };
            let payload = match (silent_payment_pubkey, address) {
                (Some(sp), Some(addr)) => {
                    format!("bitcoin:{addr}?sp={sp}&amount={}", fmt_btc(amount_sats))
                }
                (Some(sp), None) => {
                    format!("bitcoin:?sp={sp}&amount={}", fmt_btc(amount_sats))
                }
                (None, Some(addr)) => {
                    format!("bitcoin:{addr}?amount={}", fmt_btc(amount_sats))
                }
                (None, None) => {
                    return Err(SatsPathError::InvalidPaymentPointer(
                        "on-chain method has no address or silent payment pubkey".into(),
                    ));
                }
            };
            (payload, network)
        }
        PaymentMethod::Ark {
            opaque_uri: Some(address),
            ..
        } => {
            let (mainnet, _, _) = crate::ark_receive::decode_ark_address(address)
                .map_err(|e| SatsPathError::InvalidPaymentPointer(e.to_string()))?;
            let network = if mainnet { "mainnet" } else { "testnet" };
            let payload =
                crate::ark_receive::ark_receive_payload(method, network, Some(amount_sats))
                    .map_err(|e| SatsPathError::InvalidPaymentPointer(e.to_string()))?;
            (payload, network)
        }
        PaymentMethod::Ark { .. } | PaymentMethod::Bolt12(_) => {
            return Err(SatsPathError::InvalidPaymentPointer(
                "experimental rail handoffs require protocol-aware wallet validation".into(),
            ));
        }
    };

    validate_payload(method, &payload, network, Some(amount_sats))
        .map_err(|e| SatsPathError::InvalidPaymentPointer(e.to_string()))?;
    Ok(payload)
}

// ─── Core orchestration ─────────────────────────────────────────────────────────

/// The shared quote pipeline.
///
/// `fees`: `Some` uses deterministic routing (no network — used by tests);
/// `None` fetches live mempool fees.
async fn quote_inner<R>(
    resolver: &R,
    recipient: &str,
    amount_sats: u64,
    fees: Option<FeeEstimate>,
) -> QuoteResponse
where
    R: ProfileResolver + Sync + ?Sized,
{
    if let Err(e) = validate_amount_sats(amount_sats) {
        return QuoteResponse::NoRoute {
            reason: e.to_string(),
        };
    }
    let recipient_hash = identifier_hash(recipient);

    // 1. Resolve. Only a definitive absence becomes an invite. A blocked
    // transport or resolver disagreement must never be silently downgraded.
    let resolve_span = tracing::info_span!("satspath.resolve", identifier_hash = %recipient_hash);
    let signed = match resolver
        .resolve_alias(recipient)
        .instrument(resolve_span)
        .await
    {
        Ok(signed) => signed,
        Err(SatsPathError::AliasNotFound(_)) => {
            return QuoteResponse::NotRegistered {
                // No sender key in preview mode; invite is unsigned (no sender identity binding)
                // TTL: 24 hours
                invite: create_invite(recipient, amount_sats, None, 24 * 3600),
            };
        }
        Err(SatsPathError::InvalidSignature) => {
            return QuoteResponse::InvalidSignature {
                recipient: QuoteRecipient {
                    alias: recipient.to_string(),
                    verified: false,
                    profile_signature_verified: false,
                    identifier_verified: false,
                    identifier_verification: "invalid profile signature".into(),
                    fingerprint: None,
                },
            };
        }
        Err(error) => {
            return QuoteResponse::NoRoute {
                reason: error.to_string(),
            };
        }
    };

    // 2. Verify signature.
    let verify_span = tracing::info_span!("satspath.verify", identifier_hash = %recipient_hash);
    let verified = {
        let _guard = verify_span.enter();
        verify_signed_profile(&signed).unwrap_or(false)
    };
    let recipient_info = recipient_of(&signed.profile, verified);
    if !verified {
        return QuoteResponse::InvalidSignature {
            recipient: recipient_info,
        };
    }

    route_verified_signed(
        signed,
        recipient,
        &recipient_hash,
        amount_sats,
        fees,
        "mainnet",
    )
    .await
}

/// Check revocation and expiry, filter payable methods, select a route, and build the [`QuoteResponse`].
async fn route_verified_signed(
    signed: satspath_core::SignedPaymentProfile,
    recipient: &str,
    recipient_hash: &str,
    amount_sats: u64,
    fees: Option<FeeEstimate>,
    network: &str,
) -> QuoteResponse {
    route_verified_signed_with_invoices(
        signed,
        recipient,
        recipient_hash,
        amount_sats,
        fees,
        network,
        &std::collections::HashMap::new(),
    )
    .await
}

async fn route_verified_signed_with_invoices(
    mut signed: satspath_core::SignedPaymentProfile,
    recipient: &str,
    recipient_hash: &str,
    amount_sats: u64,
    fees: Option<FeeEstimate>,
    network: &str,
    invoices: &std::collections::HashMap<String, String>,
) -> QuoteResponse {
    if signed.profile.revoked {
        return QuoteResponse::NoRoute {
            reason: "Profile revoked.".into(),
        };
    }
    let recipient_info = recipient_of(&signed.profile, true);

    // 3. Expiry (mapped to no_route to keep the frontend contract to four states).
    if check_profile_expiry(&signed.profile).is_err() {
        return QuoteResponse::NoRoute {
            reason: "Profile expired.".into(),
        };
    }

    // Filter to methods that can produce a validated payable QR before routing,
    // so an unpayable preferred rail (e.g. static Lightning pointer) does not
    // shadow a valid on-chain handoff.
    let mut last_payload_err = None;
    signed.profile.methods.retain(|method| {
        match prepared_payload(method, amount_sats, invoices).and_then(|payload| {
            // Public resolver quotes historically derive on-chain network from
            // the signed method. The daemon enforces its configured network at
            // its own final gate; do not silently force SDK testnet quotes onto
            // the public API's mainnet fee-source default.
            if matches!(
                method,
                PaymentMethod::Lightning { .. } | PaymentMethod::Ark { .. }
            ) {
                validate_payload(method, &payload, network, Some(amount_sats))
                    .map_err(|e| SatsPathError::InvalidPaymentPointer(e.to_string()))?;
            }
            Ok(payload)
        }) {
            Ok(_) => true,
            Err(e) => {
                last_payload_err = Some(e);
                false
            }
        }
    });
    if signed.profile.methods.is_empty() {
        return QuoteResponse::NoRoute {
            reason: match last_payload_err {
                Some(e) => format!("could not build payment payload: {e}"),
                None => "No usable rail found in profile.".into(),
            },
        };
    }

    // 4. Route.
    let route_span = tracing::info_span!(
        "satspath.route",
        identifier_hash = %recipient_hash,
        amount_sats = %amount_sats
    );
    let req = RouteRequest {
        alias: recipient.to_string(),
        amount_sats,
        signed_profile: signed.clone(),
        urgency: crate::urgency::PaymentUrgency::Normal,
        max_fee_sats: None,
        max_fee_percent: None,
    };
    let lightning_will_win = amount_sats < LIGHTNING_THRESHOLD_SATS
        && signed
            .profile
            .methods
            .iter()
            .any(|method| is_lightning_available_for_amount_sync(method, amount_sats));
    let fee_est = match fees {
        Some(fee_est) => fee_est,
        // Preserve the Lightning fast path: no fee-oracle round trip is needed
        // when route selection cannot reach the on-chain/Ark branches.
        None if lightning_will_win => FALLBACK_FEES.clone(),
        None => fetch_fee_estimate_for_network(network)
            .await
            .unwrap_or_else(|_| FALLBACK_FEES.clone()),
    };
    let route = {
        let _guard = route_span.enter();
        select_route_with_fees(&req, &fee_est)
    };
    let route = match route {
        Ok(route) => route,
        Err(SatsPathError::NoRouteFound(reason)) => return QuoteResponse::NoRoute { reason },
        Err(e) => {
            return QuoteResponse::NoRoute {
                reason: e.to_string(),
            }
        }
    };

    // 5. Build the payment payload.
    let qr =
        match prepared_payload(&route.selected_method, amount_sats, invoices).and_then(|payload| {
            if matches!(
                &route.selected_method,
                PaymentMethod::Lightning { .. } | PaymentMethod::Ark { .. }
            ) {
                validate_payload(&route.selected_method, &payload, network, Some(amount_sats))
                    .map_err(|e| SatsPathError::InvalidPaymentPointer(e.to_string()))?;
            }
            Ok(payload)
        }) {
            Ok(payload) => payload,
            Err(e) => {
                return QuoteResponse::NoRoute {
                    reason: format!("could not build payment payload: {e}"),
                }
            }
        };

    QuoteResponse::Ok {
        recipient: recipient_info,
        selected_method: route.selected_method,
        fee_sats: route.estimated_fee_sats,
        eta: route.estimated_confirmation,
        reason: route.reason,
        qr,
        execution: route.execution,
        wallet_hint: route.wallet_hint,
    }
}

fn prepared_payload(
    method: &PaymentMethod,
    amount_sats: u64,
    invoices: &std::collections::HashMap<String, String>,
) -> satspath_core::Result<String> {
    if let Some(invoice) = invoices.get(&method.ownership_descriptor()) {
        Ok(invoice.clone())
    } else {
        build_qr_payload(method, amount_sats)
    }
}

/// Builds a frontend-facing [`QuoteRecipient`] summary from a [`PaymentProfile`].
fn recipient_of(profile: &PaymentProfile, verified: bool) -> QuoteRecipient {
    QuoteRecipient {
        alias: profile.alias.clone(),
        verified,
        profile_signature_verified: verified,
        identifier_verified: false,
        identifier_verification:
            "identifier-only; no inbox/domain ownership proof in this response".into(),
        fingerprint: fingerprint_pubkey(&profile.identity_pubkey).ok(),
    }
}

/// A locally configured registry has one authoritative source; absent aliases
/// use public sources which must agree. A process's current directory is not
/// an implicit trust root for the public quote API.
fn default_resolver(recipient: &str) -> satspath_core::Result<ChainResolver> {
    let configured_dir = std::env::var("SATSPATH_DIR").ok();
    let local = configured_dir
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(std::path::Path::new);
    resolver_with_local_root(recipient, local)
}

/// Builds a [`ChainResolver`] for `recipient`, using `local` when explicitly provided and
/// falling back to [`satspath_core::default_data_dir`] for public continuity state.
fn resolver_with_local_root(
    recipient: &str,
    local: Option<&std::path::Path>,
) -> satspath_core::Result<ChainResolver> {
    let continuity_dir = local
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(satspath_core::default_data_dir);
    let mut chain = ChainResolver::with_continuity_dir(&continuity_dir);
    if let Some(local) = local.filter(|path| path.exists()) {
        let registry = Registry::open(local)?;
        if registry.is_registered(recipient) {
            return Ok(chain.push_authoritative("local-registry", registry));
        }
    }
    chain = chain.push(Bip353Resolver::new(continuity_dir));
    chain = chain.push(HttpResolver::new());
    Ok(chain.push(NostrResolver::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use satspath_core::crypto::{generate_identity_keypair, sign_profile};
    use satspath_core::{BitcoinNetwork, PaymentProfile, SignedPaymentProfile};

    /// Verifies that public quote resolution does not implicitly trust the current directory unless explicitly configured.
    #[test]
    fn public_quote_does_not_implicitly_trust_local_registry() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("registry.json"), "invalid-json").unwrap();
        assert!(resolver_with_local_root("alice@example.com", None).is_ok());
        assert!(resolver_with_local_root("alice@example.com", Some(dir.path())).is_err());
    }

    /// Deterministic fees: cheap next block (on-chain viable when a method exists).
    fn cheap_fees() -> FeeEstimate {
        FeeEstimate {
            fastest_fee: 5,
            half_hour_fee: 4,
            hour_fee: 3,
            economy_fee: 2,
            minimum_fee: 1,
        }
    }

    /// Expensive next block (> 20 sat/vB): on-chain not acceptable.
    fn expensive_fees() -> FeeEstimate {
        FeeEstimate {
            fastest_fee: 35,
            half_hour_fee: 30,
            hour_fee: 25,
            economy_fee: 20,
            minimum_fee: 10,
        }
    }

    /// Mock resolver returning a single preconfigured profile or `AliasNotFound`.
    struct MockResolver {
        signed: Option<SignedPaymentProfile>,
    }

    /// Resolver that simulates a network outage.
    struct OutageResolver;

    #[async_trait]
    impl ProfileResolver for OutageResolver {
        /// Always returns a simulated network error.
        async fn resolve_alias(&self, _: &str) -> satspath_core::Result<SignedPaymentProfile> {
            Err(SatsPathError::NetworkError("resolver unavailable".into()))
        }
    }

    /// Verifies that a resolver outage maps to `NoRoute` and never produces an invite or payment.
    #[tokio::test]
    async fn resolver_outage_never_becomes_invite_or_payment() {
        let response = quote_inner(
            &OutageResolver,
            "alice@example.com",
            1_000,
            Some(cheap_fees()),
        )
        .await;
        assert!(
            matches!(response, QuoteResponse::NoRoute { reason } if reason.contains("resolver unavailable"))
        );
    }

    #[async_trait]
    impl ProfileResolver for MockResolver {
        /// Returns the configured signed profile or `AliasNotFound`.
        async fn resolve_alias(&self, alias: &str) -> satspath_core::Result<SignedPaymentProfile> {
            self.signed
                .clone()
                .ok_or_else(|| SatsPathError::AliasNotFound(alias.to_string()))
        }
    }

    /// Signs a [`PaymentProfile`] with `secret`.
    fn sign(profile: PaymentProfile, secret: &secp256k1::SecretKey) -> SignedPaymentProfile {
        sign_profile(profile, secret).unwrap()
    }

    /// Constructs a base [`PaymentProfile`] and fresh identity secret key for tests.
    fn base_profile(
        alias: &str,
        methods: Vec<PaymentMethod>,
    ) -> (PaymentProfile, secp256k1::SecretKey) {
        let kp = generate_identity_keypair();
        let profile = PaymentProfile {
            alias: alias.to_string(),
            identity_pubkey: hex::encode(kp.public_key.serialize()),
            methods,
            updated_at: 1_700_000_000,
            expires_at: None,
            sequence: None,
            preferences: vec![],
            nonce: None,
            rotation: None,
            method_verifications: Vec::new(),
            hybrid_pubkey: None,
            pqc_required: false,
            revoked: false,
            recovery_policy: None,
            recovery: None,
        };
        (profile, kp.secret_key)
    }

    #[tokio::test]
    async fn verified_lightning_routes_with_bound_invoice_and_rechecks_modified_handoffs() {
        let (invoice, payee) = crate::lightning_tests::bound_invoice(
            lightning_invoice::Currency::BitcoinTestnet,
            2100,
            false,
        );
        let method = PaymentMethod::Lightning {
            label: "verified LN".into(),
            lightning_address: Some("alice@example.com".into()),
            lnurl: None,
            bolt12: None,
            receiver_pubkey: Some(payee),
        };
        let (profile, key) = base_profile("alice@example.com", vec![method.clone()]);
        let signed = sign(profile, &key);
        let descriptor = method.ownership_descriptor();
        let mut invoices = std::collections::HashMap::from([(descriptor.clone(), invoice.clone())]);
        for (network, amount, valid) in [
            ("testnet", 2100, true),
            ("mainnet", 2100, false),
            ("testnet", 2101, false),
        ] {
            let response = route_verified_signed_with_invoices(
                signed.clone(),
                "alice@example.com",
                "fixture",
                amount,
                Some(cheap_fees()),
                network,
                &invoices,
            )
            .await;
            assert_eq!(matches!(response, QuoteResponse::Ok { .. }), valid);
            if let QuoteResponse::Ok {
                qr,
                selected_method,
                ..
            } = response
            {
                assert_eq!(qr, invoice);
                assert_eq!(selected_method.ownership_descriptor(), descriptor);
            }
        }
        invoices.insert(descriptor, "lntb1modified".into());
        assert!(matches!(
            route_verified_signed_with_invoices(
                signed.clone(),
                "alice@example.com",
                "fixture",
                2100,
                Some(cheap_fees()),
                "testnet",
                &invoices
            )
            .await,
            QuoteResponse::NoRoute { .. }
        ));
        // An identity signature alone must never authorize network retrieval.
        assert!(matches!(
            quote_verified_profile_for_network(
                signed.clone(),
                "alice@example.com",
                2100,
                &[],
                "testnet"
            )
            .await,
            QuoteResponse::NoRoute { .. }
        ));
        assert!(matches!(
            quote_verified_profile_for_network(
                signed,
                "mallory@example.com",
                2100,
                &[method.ownership_descriptor()],
                "testnet"
            )
            .await,
            QuoteResponse::NoRoute { .. }
        ));
    }

    #[tokio::test]
    async fn domain_ownership_requires_fresh_identity_bound_body_before_allowlisting() {
        use crate::lightning::verified_method_descriptors_with_fetch;
        use satspath_core::{attach_well_known_proof, ProofType};
        let (_, payee) = crate::lightning_tests::bound_invoice(
            lightning_invoice::Currency::BitcoinTestnet,
            2100,
            false,
        );
        let method = PaymentMethod::Lightning {
            label: "domain proof".into(),
            lightning_address: Some("alice@example.com".into()),
            lnurl: None,
            bolt12: None,
            receiver_pubkey: Some(payee),
        };
        let (mut profile, key) = base_profile("alice@example.com", vec![method.clone()]);
        let now = chrono::Utc::now().timestamp();
        let body = format!("{} challenge-205", profile.identity_pubkey);
        let proof = attach_well_known_proof(
            &method,
            &profile.identity_pubkey,
            ProofType::LightningAddressChallenge,
            "https://example.com/.well-known/satspath/alice",
            "challenge-205",
            &body,
            now - 1,
            Some(now + 3600),
        )
        .unwrap();
        profile.method_verifications.push(proof.clone());
        let signed = sign(profile.clone(), &key);
        assert!(!satspath_core::verify_payment_method_states(&signed.profile, now)[0].verified);
        let allowed = verified_method_descriptors_with_fetch(&signed, |url| {
            assert_eq!(url, "https://example.com/.well-known/satspath/alice");
            let body = body.clone();
            async move { Ok(body) }
        })
        .await;
        assert_eq!(allowed, vec![method.ownership_descriptor()]);
        assert!(verified_method_descriptors_with_fetch(&signed, |_| async {
            Ok("modified body".into())
        })
        .await
        .is_empty());
        assert!(verified_method_descriptors_with_fetch(&signed, |_| async {
            anyhow::bail!("offline")
        })
        .await
        .is_empty());
        profile.method_verifications.push(proof);
        let duplicate = sign(profile, &key);
        assert!(
            verified_method_descriptors_with_fetch(&duplicate, |_| async {
                panic!("duplicate proof must not trigger network")
            })
            .await
            .is_empty()
        );
        let mut tampered = signed;
        tampered.profile.alias = "attacker@example.com".into();
        assert!(
            verified_method_descriptors_with_fetch(&tampered, |_| async {
                panic!("invalid signature must not trigger network")
            })
            .await
            .is_empty()
        );
    }

    #[tokio::test]
    async fn dedicated_lightning_proof_cannot_follow_a_replacement_receiver() {
        use crate::lightning::{
            lightning_ownership_body, lightning_ownership_url,
            verified_method_descriptors_with_fetch,
        };
        use satspath_core::{attach_well_known_proof, ProofType};

        let mut method = PaymentMethod::Lightning {
            label: "Lightning".into(),
            lightning_address: Some("alice@example.com".into()),
            lnurl: None,
            bolt12: None,
            receiver_pubkey: Some(
                satspath_core::generate_identity_keypair()
                    .public_key
                    .to_string(),
            ),
        };
        let (mut profile, key) = base_profile("alice@example.com", vec![method.clone()]);
        let nonce = "0123456789abcdef0123456789abcdef";
        let url = lightning_ownership_url(&method).unwrap();
        let body = lightning_ownership_body(&method, &profile.identity_pubkey, nonce).unwrap();
        let now = chrono::Utc::now().timestamp();
        profile.method_verifications.push(
            attach_well_known_proof(
                &method,
                &profile.identity_pubkey,
                ProofType::LightningAddressChallenge,
                &url,
                nonce,
                &body,
                now - 1,
                Some(now + 3600),
            )
            .unwrap(),
        );
        let fetch = |requested| {
            assert_eq!(requested, url);
            let body = body.clone();
            async move { Ok(body) }
        };
        assert_eq!(
            verified_method_descriptors_with_fetch(&sign(profile.clone(), &key), fetch).await,
            vec![method.ownership_descriptor()]
        );
        let PaymentMethod::Lightning {
            receiver_pubkey, ..
        } = &mut method
        else {
            unreachable!()
        };
        *receiver_pubkey = Some(
            satspath_core::generate_identity_keypair()
                .public_key
                .to_string(),
        );
        profile.methods[0] = method;
        assert!(
            verified_method_descriptors_with_fetch(&sign(profile, &key), fetch)
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    /// Valid address-backed Ark routes use normal selection, preserve ownership gates and reject a different daemon network.
    async fn address_backed_ark_uses_the_quote_router_and_final_network_gate() {
        let address = "ark1qzpq904am6clw3pgqwyh4p02708fy4xs0hcpwt7rwfdttuxsjameetl3ujgrw8089sl27rtp79aqcl0xspkahwnm4teg5lmhe47pxulw9m6rn8";
        let method = PaymentMethod::Ark {
            label: "Ark".into(),
            server: "https://ark.example.com".into(),
            pubkey: "02aff1e490371de72c3eaf0d61f17a0c7de6806ddbba7baaf28a7f77cd7c1373ee".into(),
            opaque_uri: Some(address.into()),
            vtxo_pointer: None,
            proof: None,
            expires_at: None,
        };
        let (profile, secret) = base_profile("alice@example.com", vec![method.clone()]);
        let signed = sign(profile, &secret);
        // Exercise the internal post-verification routing stage with fixed fees;
        // the public verified-profile API must still reject an empty allow-list.
        let denied = quote_verified_profile_for_network(
            signed.clone(),
            "alice@example.com",
            5000,
            &[],
            "mainnet",
        )
        .await;
        assert!(matches!(denied, QuoteResponse::NoRoute { .. }));
        for (network, valid) in [("mainnet", true), ("regtest", false)] {
            let response = route_verified_signed(
                signed.clone(),
                "alice@example.com",
                "test-hash",
                5000,
                Some(cheap_fees()),
                network,
            )
            .await;
            if valid {
                let QuoteResponse::Ok {
                    selected_method,
                    qr,
                    ..
                } = response
                else {
                    panic!("{response:?}")
                };
                assert_eq!(selected_method, method);
                assert_eq!(qr, format!("bitcoin:?ark={address}&amount=0.00005000"));
            } else {
                assert!(
                    matches!(response, QuoteResponse::NoRoute { .. }),
                    "{response:?}"
                );
            }
        }
    }

    /// A valid signature and allowed SP descriptor cannot reactivate a revoked profile.
    #[tokio::test]
    async fn revoked_silent_payment_profile_never_routes() {
        let secp = secp256k1::Secp256k1::new();
        let scan = secp256k1::PublicKey::from_secret_key(
            &secp,
            &secp256k1::SecretKey::from_slice(&[2u8; 32]).unwrap(),
        );
        let spend = secp256k1::PublicKey::from_secret_key(
            &secp,
            &secp256k1::SecretKey::from_slice(&[3u8; 32]).unwrap(),
        );
        let sp = crate::silent_payments::create_silent_payment_address_for_network(
            &scan,
            &spend,
            bitcoin::Network::Regtest,
        )
        .unwrap();
        let method = PaymentMethod::Onchain {
            label: "Silent Payments".into(),
            network: BitcoinNetwork::Regtest,
            address: None,
            silent_payment_pubkey: Some(sp),
            pubkey_hint: None,
            descriptor_hint: None,
            address_list: vec![],
        };
        build_qr_payload(&method, 21_000).expect("valid SP payment payload");
        let descriptor = method.ownership_descriptor();
        let alias = "revoked@example.com";
        let (mut profile, secret) = base_profile(alias, vec![method]);
        profile.revoked = true;
        let signed = sign(profile, &secret);
        assert!(verify_signed_profile(&signed).unwrap());

        // Both entry and routing boundary reject before filtering or building a payload.
        for allowed in [vec![descriptor], vec![]] {
            let response = quote_verified_profile_for_network(
                signed.clone(),
                alias,
                21_000,
                &allowed,
                "regtest",
            )
            .await;
            assert!(
                matches!(response, QuoteResponse::NoRoute { reason } if reason.contains("revoked"))
            );
        }
        let response = route_verified_signed(
            signed,
            alias,
            &identifier_hash(alias),
            21_000,
            Some(cheap_fees()),
            "regtest",
        )
        .await;
        assert!(
            matches!(response, QuoteResponse::NoRoute { reason } if reason.contains("revoked"))
        );
    }

    /// Builds a test Lightning [`PaymentMethod`].
    fn lightning_method(addr: &str) -> PaymentMethod {
        PaymentMethod::Lightning {
            label: "Lightning Address".into(),
            lightning_address: Some(addr.into()),
            lnurl: None,
            bolt12: None,
            receiver_pubkey: None,
        }
    }

    /// Builds a test Onchain [`PaymentMethod`].
    fn onchain_method(addr: &str) -> PaymentMethod {
        PaymentMethod::Onchain {
            label: "Bitcoin".into(),
            network: BitcoinNetwork::Mainnet,
            address: Some(addr.into()),
            silent_payment_pubkey: None,
            pubkey_hint: None,
            descriptor_hint: None,
            address_list: vec![],
        }
    }

    /// Builds a test Ark [`PaymentMethod`].
    fn ark_method(server: &str, pubkey: &str) -> PaymentMethod {
        PaymentMethod::Ark {
            label: "Ark".into(),
            server: server.into(),
            pubkey: pubkey.into(),
            opaque_uri: None,
            vtxo_pointer: None,
            proof: None,
            expires_at: None,
        }
    }

    /// Builds a [`MockResolver`] serving a single Lightning method.
    fn lightning_resolver(alias: &str, addr: &str) -> MockResolver {
        let (profile, secret) = base_profile(alias, vec![lightning_method(addr)]);
        MockResolver {
            signed: Some(sign(profile, &secret)),
        }
    }

    /// Builds a [`MockResolver`] serving a single Onchain method.
    fn onchain_resolver(alias: &str, addr: &str) -> MockResolver {
        let (profile, secret) = base_profile(alias, vec![onchain_method(addr)]);
        MockResolver {
            signed: Some(sign(profile, &secret)),
        }
    }

    /// Verifies that amount-less Lightning addresses are not presented as payable QRs.
    #[tokio::test]
    async fn registered_lightning_user_without_invoice_returns_no_route() {
        let resolver = lightning_resolver("rodrigo@satspath.dev", "rodrigo@getalby.com");
        let resp = quote_inner(&resolver, "rodrigo@satspath.dev", 1000, Some(cheap_fees())).await;

        assert!(matches!(resp, QuoteResponse::NoRoute { .. }));
    }

    /// Verifies that a profile with both static Lightning and valid Onchain routes to Onchain QR.
    #[tokio::test]
    async fn lightning_plus_onchain_profile_routes_to_onchain_qr() {
        let (profile, secret) = base_profile(
            "rodrigo@satspath.dev",
            vec![
                lightning_method("rodrigo@getalby.com"),
                onchain_method("1BoatSLRHtKNngkdXEeobR76b53LETtpyT"),
            ],
        );
        let resolver = MockResolver {
            signed: Some(sign(profile, &secret)),
        };
        let resp = quote_inner(&resolver, "rodrigo@satspath.dev", 1000, Some(cheap_fees())).await;
        match resp {
            QuoteResponse::Ok {
                selected_method,
                qr,
                ..
            } => {
                assert!(matches!(selected_method, PaymentMethod::Onchain { .. }));
                assert_eq!(
                    qr,
                    "bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT?amount=0.00001000"
                );
            }
            other => panic!("expected Ok with on-chain QR, got {}", other.status()),
        }
    }

    /// Verifies that an unknown user returns `NotRegistered` with invite fields.
    #[tokio::test]
    async fn unknown_user_returns_not_registered_with_invite() {
        let resolver = MockResolver { signed: None };
        let resp = quote_inner(&resolver, "ghost@nowhere.dev", 21_000, Some(cheap_fees())).await;
        match resp {
            QuoteResponse::NotRegistered { invite } => {
                assert!(!invite.alias_hash.is_empty());
                assert_eq!(invite.amount_sats, 21_000);
                assert!(invite.claim_url.contains("alias_hash="));
                assert!(invite.claim_url.contains("amount=21000"));
            }
            other => panic!("expected NotRegistered, got {}", other.status()),
        }
    }

    /// Verifies that invalid amounts fail closed before creating an invite or running routing.
    #[tokio::test]
    async fn invalid_amount_does_not_create_invite_or_run_routing() {
        let resolver = MockResolver { signed: None };
        for amount in [0, u64::MAX] {
            assert!(matches!(
                quote_inner(&resolver, "ghost@nowhere.dev", amount, Some(cheap_fees())).await,
                QuoteResponse::NoRoute { .. }
            ));
        }
    }

    /// Verifies that a profile with no usable route returns `NoRoute`.
    #[tokio::test]
    async fn no_usable_route_returns_no_route() {
        // On-chain only, fees too high (35 > 20), no Lightning/Ark fallback.
        let (profile, secret) = base_profile("carol@satspath.dev", vec![]);
        let resolver = MockResolver {
            signed: Some(sign(profile, &secret)),
        };
        let resp = quote_inner(
            &resolver,
            "carol@satspath.dev",
            500_000,
            Some(expensive_fees()),
        )
        .await;
        assert_eq!(resp.status(), "no_route");
        assert!(matches!(resp, QuoteResponse::NoRoute { .. }));
    }

    /// Verifies that tampered profiles return `InvalidSignature` and never `Ok`.
    #[tokio::test]
    async fn tampered_profile_returns_invalid_signature_never_ok() {
        let (profile, secret) = base_profile(
            "rodrigo@satspath.dev",
            vec![lightning_method("r@getalby.com")],
        );
        let mut signed = sign(profile, &secret);
        // Tamper after signing — signature no longer matches.
        signed.profile.alias = "evil@hacker.com".into();
        let resolver = MockResolver {
            signed: Some(signed),
        };
        let resp = quote_inner(&resolver, "evil@hacker.com", 1000, Some(cheap_fees())).await;

        assert_ne!(
            resp.status(),
            "ok",
            "a tampered profile must never return ok"
        );
        match resp {
            QuoteResponse::InvalidSignature { recipient } => {
                assert!(!recipient.verified);
                assert!(!recipient.profile_signature_verified);
                assert!(!recipient.identifier_verified);
                assert!(recipient.fingerprint.is_some());
            }
            other => panic!("expected InvalidSignature, got {}", other.status()),
        }
    }

    /// Verifies that on-chain QR payloads format as valid BIP-21 URIs.
    #[test]
    fn qr_payload_onchain_is_bip21() {
        let method = onchain_method("1BoatSLRHtKNngkdXEeobR76b53LETtpyT");
        let qr = build_qr_payload(&method, 21_000).unwrap();
        assert_eq!(
            qr,
            "bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT?amount=0.00021000"
        );
    }

    /// Verifies that experimental Ark pointers fail closed without protocol validation.
    #[test]
    fn qr_payload_ark_fails_closed() {
        let method = ark_method(
            "https://ark.example.com",
            "02c0ded4d352532ee6d5d3fb69c7f08988c0a2b9f68a10fa79b2e769c123456789",
        );
        assert!(build_qr_payload(&method, 42).is_err());
    }

    /// Verifies that JSON serialization uses snake_case `status` values.
    #[tokio::test]
    async fn json_uses_snake_case_status_values() {
        let resolver =
            onchain_resolver("rodrigo@satspath.dev", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT");
        let ok = quote_inner(
            &resolver,
            "rodrigo@satspath.dev",
            21_000,
            Some(cheap_fees()),
        )
        .await;
        let json = serde_json::to_string(&ok).unwrap();
        assert!(json.contains("\"status\":\"ok\""), "json: {json}");

        let nr = quote_inner(
            &MockResolver { signed: None },
            "x@y.z",
            1,
            Some(cheap_fees()),
        )
        .await;
        assert!(serde_json::to_string(&nr)
            .unwrap()
            .contains("\"status\":\"not_registered\""));

        let (p, s) = base_profile("c@d.e", vec![]);
        let route_resolver = MockResolver {
            signed: Some(sign(p, &s)),
        };
        let nroute = quote_inner(&route_resolver, "c@d.e", 500_000, Some(expensive_fees())).await;
        assert!(serde_json::to_string(&nroute)
            .unwrap()
            .contains("\"status\":\"no_route\""));

        let (p2, s2) = base_profile("r@s.t", vec![lightning_method("r@getalby.com")]);
        let mut tampered = sign(p2, &s2);
        tampered.profile.alias = "evil@x.y".into();
        let inv_resolver = MockResolver {
            signed: Some(tampered),
        };
        let inv = quote_inner(&inv_resolver, "evil@x.y", 1000, Some(cheap_fees())).await;
        assert!(serde_json::to_string(&inv)
            .unwrap()
            .contains("\"status\":\"invalid_signature\""));
    }

    /// Verifies that `Ok` JSON embeds `PaymentMethod` with its `type` tag unchanged.
    #[tokio::test]
    async fn ok_json_embeds_selected_method_with_type_tag() {
        let resolver =
            onchain_resolver("rodrigo@satspath.dev", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT");
        let ok = quote_inner(
            &resolver,
            "rodrigo@satspath.dev",
            21_000,
            Some(cheap_fees()),
        )
        .await;
        let v: serde_json::Value = serde_json::to_value(&ok).unwrap();
        assert_eq!(v["status"], "ok");
        assert_eq!(v["selected_method"]["type"], "Onchain");
        assert_eq!(
            v["selected_method"]["address"],
            "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"
        );
        assert_eq!(v["recipient"]["verified"], true);
        assert_eq!(v["recipient"]["profile_signature_verified"], true);
        assert_eq!(v["recipient"]["identifier_verified"], false);
    }

    /// Verifies that key continuity and revocation failures map to `QuoteResponse::NoRoute`.
    #[tokio::test]
    async fn continuity_and_revocation_errors_map_to_no_route() {
        let dir = tempfile::tempdir().unwrap();
        let (mut p1, s1) = base_profile(
            "alice@example.com",
            vec![onchain_method("1BoatSLRHtKNngkdXEeobR76b53LETtpyT")],
        );
        p1.sequence = Some(4);
        let initial_chain = ChainResolver::with_continuity_dir(dir.path()).push_authoritative(
            "https",
            MockResolver {
                signed: Some(sign(p1.clone(), &s1)),
            },
        );
        let initial = quote_inner(
            &initial_chain,
            "alice@example.com",
            21_000,
            Some(cheap_fees()),
        )
        .await;
        assert_eq!(initial.status(), "ok");

        // Unauthorized key replacement -> NoRoute
        let (mut attacker_profile, attacker_secret) = base_profile(
            "alice@example.com",
            vec![onchain_method("1BoatSLRHtKNngkdXEeobR76b53LETtpyT")],
        );
        attacker_profile.sequence = Some(5);
        let attacker_chain = ChainResolver::with_continuity_dir(dir.path()).push_authoritative(
            "https",
            MockResolver {
                signed: Some(sign(attacker_profile, &attacker_secret)),
            },
        );
        let replaced = quote_inner(
            &attacker_chain,
            "alice@example.com",
            21_000,
            Some(cheap_fees()),
        )
        .await;
        assert!(
            matches!(replaced, QuoteResponse::NoRoute { reason } if reason.contains("unauthorized identity key replacement"))
        );

        // Revoked profile -> NoRoute and persists tombstone across restarts
        let mut revoked_profile = p1.clone();
        revoked_profile.sequence = Some(5);
        revoked_profile.revoked = true;
        let revoked_chain = ChainResolver::with_continuity_dir(dir.path()).push_authoritative(
            "https",
            MockResolver {
                signed: Some(sign(revoked_profile, &s1)),
            },
        );
        let revoked = quote_inner(
            &revoked_chain,
            "alice@example.com",
            21_000,
            Some(cheap_fees()),
        )
        .await;
        assert!(matches!(revoked, QuoteResponse::NoRoute { reason } if reason.contains("revoked")));
    }
}

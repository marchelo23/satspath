//! Authenticated, preview-only mainnet cross-domain Ark quote discovery.
//!
//! Performs read-only local sender verification, exact-allowlisted HTTPS remote
//! profile verification with caller-pinned identity and minimum sequence,
//! cryptographic Ark ownership verification, and live mainnet ASP discovery
//! with an independent operator pin and SDK VTXO bounds. Never returns payable
//! payloads, never falls back to other rails, reports fees as unknown, and
//! never mutates local state.

use std::collections::BTreeSet;
use std::net::IpAddr;

use anyhow::{bail, ensure, Context, Result};
use bitcoin::secp256k1::PublicKey;
use satspath_core::{
    ark::validate_ark_server_url,
    bip353::parse_bip353_name,
    crypto::{
        canonical_profile_bytes, check_profile_expiry, fingerprint_pubkey, verify_signed_profile,
    },
    evaluate_method_trust_for_profile,
    ownership::VerificationStatus,
    privacy::validate_ascii_identifier,
    sdk_ark::{ArkAspDiscovery, ArkNetwork},
    ssrf::{pinned_http_client, read_bounded_response, validate_url},
    validation::{
        assert_no_private_material, validate_amount_sats, validate_compressed_pubkey,
        validate_public_profile,
    },
    MethodTrust, PaymentMethod, PaymentMethodVerificationState, SignedPaymentProfile, TrustTier,
};
use satspath_router::ark_receive::{ark_receive_payload, decode_ark_address, validate_ark_asp};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    config::AppState,
    handlers::{resolve::resolve_profile_read_only, wallet::load_wallet},
    types::{build_methods, now, safety_status, SafetyStatus},
};

/// Operator-configured comma-separated allowlist of exact remote HTTPS domains.
pub(crate) const REMOTE_QUOTE_ALLOWED_DOMAINS_ENV: &str = "SATSPATH_REMOTE_QUOTE_ALLOWED_DOMAINS";

const MAX_REMOTE_PROFILE_BYTES: usize = 50 * 1024;
const MAX_ASP_INFO_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RemoteQuoteRequest {
    pub(crate) recipient: String,
    pub(crate) amount_sats: u64,
    pub(crate) recipient_identity_pubkey: String,
    pub(crate) min_sequence: u64,
    pub(crate) trusted_ark_operator_pubkey: String,
    #[serde(default)]
    pub(crate) sender_alias: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct RemoteQuotePreview {
    pub(crate) mode: &'static str,
    pub(crate) network: &'static str,
    pub(crate) rail: &'static str,
    pub(crate) payable: bool,
    pub(crate) fallback_used: bool,
    pub(crate) cross_domain: bool,
    pub(crate) amount_sats: u64,
    pub(crate) fees: RemoteQuoteFees,
    pub(crate) sender: RemoteQuoteSender,
    pub(crate) recipient: RemoteQuoteRecipient,
    pub(crate) ark: RemoteQuoteArkDiscovery,
    pub(crate) proofs: RemoteQuoteProofsReadiness,
    pub(crate) safety: SafetyStatus,
    pub(crate) warnings: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct RemoteQuoteFees {
    pub(crate) known: bool,
    pub(crate) status: &'static str,
    pub(crate) fee_sats: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct RemoteQuoteSender {
    pub(crate) alias: String,
    pub(crate) identity_fingerprint: String,
    pub(crate) ark_server: String,
    pub(crate) ark_operator_xonly: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct RemoteQuoteRecipient {
    pub(crate) alias: String,
    pub(crate) domain: String,
    pub(crate) identity_pubkey: String,
    pub(crate) identity_fingerprint: String,
    pub(crate) sequence: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expires_at: Option<i64>,
    pub(crate) ark_server: String,
    pub(crate) ark_pubkey: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct RemoteQuoteArkDiscovery {
    pub(crate) server: String,
    pub(crate) network: String,
    pub(crate) operator_pubkey: String,
    pub(crate) operator_xonly: String,
    pub(crate) dust_limit_sats: u64,
    pub(crate) unilateral_exit_delay: u64,
    pub(crate) amount_within_sdk_bounds: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct RemoteQuoteProofsReadiness {
    pub(crate) preview_ready: bool,
    pub(crate) payable: bool,
    pub(crate) recipient_domain_allowlisted: bool,
    pub(crate) recipient_profile_signature_verified: bool,
    pub(crate) recipient_identity_pin_verified: bool,
    pub(crate) recipient_sequence_verified: bool,
    pub(crate) recipient_not_revoked: bool,
    pub(crate) recipient_not_expired: bool,
    pub(crate) recipient_ark_ownership_verified: bool,
    pub(crate) recipient_ark_ownership_tier: &'static str,
    pub(crate) sender_local_profile_verified: bool,
    pub(crate) sender_identifier_verified: bool,
    pub(crate) sender_ark_server_matched: bool,
    pub(crate) sender_ark_operator_matched: bool,
    pub(crate) sender_ark_ownership_verified: bool,
    pub(crate) sender_ark_ownership_reason: String,
    pub(crate) asp_operator_pin_verified: bool,
    pub(crate) asp_live_discovery_verified: bool,
    pub(crate) asp_sdk_bounds_verified: bool,
}

/// Preview a mainnet cross-domain Ark route using the operator's env-var domain allowlist.
pub(crate) async fn remote_quote_response(
    state: &AppState,
    body: RemoteQuoteRequest,
) -> Result<RemoteQuotePreview> {
    let raw_allowlist = std::env::var(REMOTE_QUOTE_ALLOWED_DOMAINS_ENV).map_err(|_| {
        anyhow::anyhow!(
            "remote quote domain allowlist is not configured ({REMOTE_QUOTE_ALLOWED_DOMAINS_ENV})"
        )
    })?;
    let allowed_domains = parse_allowed_domains(&raw_allowlist)?;
    remote_quote_response_with_allowlist(state, body, &allowed_domains).await
}

/// Core remote Ark discovery flow with an explicit parsed domain allowlist.
pub(crate) async fn remote_quote_response_with_allowlist(
    state: &AppState,
    body: RemoteQuoteRequest,
    allowed_domains: &BTreeSet<String>,
) -> Result<RemoteQuotePreview> {
    // 1. Mainnet-only preview guard.
    ensure!(
        matches!(
            state.network.trim().to_ascii_lowercase().as_str(),
            "mainnet" | "bitcoin"
        ) && ArkNetwork::from_asp_name(&state.network).ok() == Some(ArkNetwork::Bitcoin),
        "remote Ark discovery preview requires daemon network mainnet"
    );

    // 2. Validate amount, exact recipient alias, and explicit caller pins before any I/O.
    validate_amount_sats(body.amount_sats)?;
    validate_ascii_identifier(&body.recipient)?;
    let parsed_recipient = parse_bip353_name(&body.recipient)?;
    let recipient_user = parsed_recipient.user.to_ascii_lowercase();
    let recipient_domain = parsed_recipient.domain.to_ascii_lowercase();
    let canonical_recipient = format!("{recipient_user}@{recipient_domain}");
    ensure!(
        body.recipient == canonical_recipient,
        "recipient must be an exact lowercase user@domain alias"
    );
    let pinned_recipient_pubkey = parse_compressed_pubkey(&body.recipient_identity_pubkey)
        .context("invalid caller-pinned recipient_identity_pubkey")?;
    let pinned_operator_pubkey = parse_compressed_pubkey(&body.trusted_ark_operator_pubkey)
        .context("invalid caller-pinned trusted_ark_operator_pubkey")?;
    let pinned_operator_xonly = pinned_operator_pubkey.x_only_public_key().0;

    // 3. Enforce exact operator domain allowlist (no subdomains, wildcards, or arbitrary hosts).
    ensure!(
        allowed_domains.contains(&recipient_domain),
        "recipient domain '{recipient_domain}' is not in {REMOTE_QUOTE_ALLOWED_DOMAINS_ENV}"
    );

    // 4. Verify local sender alias, read-only transparency-backed profile, and Ark server/operator.
    let current_time = now();
    let wallet = load_wallet(&state.home)?;
    let local_alias = wallet
        .alias
        .as_deref()
        .map(str::trim)
        .filter(|alias| !alias.is_empty())
        .ok_or_else(|| anyhow::anyhow!("local sender alias is not configured"))?;
    if let Some(requested_sender) = body.sender_alias.as_deref() {
        ensure!(
            requested_sender == local_alias,
            "requested sender_alias does not match local configured alias"
        );
    }
    let sender_parsed = parse_bip353_name(local_alias)
        .context("local sender alias must be a valid user@domain alias")?;
    let sender_domain = sender_parsed.domain.to_ascii_lowercase();

    let sender_resolved = resolve_profile_read_only(state, local_alias)
        .context("local sender profile verification failed")?;
    let sender_profile = &sender_resolved.signed_profile.profile;
    ensure!(!sender_profile.revoked, "local sender profile is revoked");
    require_profile_expiry(sender_profile, current_time, "local sender")?;
    ensure!(
        wallet.identity_pubkey.as_deref() == Some(sender_profile.identity_pubkey.as_str()),
        "local sender wallet identity does not match stored signed profile"
    );
    ensure!(
        sender_profile.methods == build_methods(&wallet, &state.network),
        "local sender stored profile methods are stale"
    );

    let sender_ark_method = sender_profile
        .methods
        .iter()
        .find(|method| matches!(method, PaymentMethod::Ark { .. }))
        .ok_or_else(|| anyhow::anyhow!("local sender has no configured Ark method"))?;
    let (sender_ark_server, sender_ark_address, _) =
        extract_mainnet_ark_method(sender_ark_method, current_time, "local sender")?;
    let (sender_mainnet, sender_operator_xonly, _) = decode_ark_address(sender_ark_address)?;
    ensure!(
        sender_mainnet,
        "local sender Ark address is not on Bitcoin mainnet"
    );
    ensure!(
        sender_operator_xonly == pinned_operator_xonly,
        "local sender Ark operator does not match caller trusted_ark_operator_pubkey"
    );
    let sender_ark_descriptor = sender_ark_method.ownership_descriptor();
    let (sender_ark_ownership_verified, sender_ark_ownership_reason) = sender_ark_ownership_state(
        &sender_resolved.verification.payment_method_states,
        &sender_ark_descriptor,
    );

    // 5. Fetch remote signed profile from the exact allowlisted HTTPS domain without redirects.
    let profile_url = format!("https://{recipient_domain}/.well-known/satspath/{recipient_user}");
    let remote_bytes = fetch_https_no_redirect(
        state,
        &profile_url,
        MAX_REMOTE_PROFILE_BYTES,
        "remote recipient profile",
    )
    .await?;
    let remote_signed: SignedPaymentProfile =
        serde_json::from_slice(&remote_bytes).context("decoding remote signed profile JSON")?;

    // 6. Verify remote profile signature, revoked/expiry, exact alias, identity pin, min sequence.
    let verify_time = now();
    ensure!(
        verify_signed_profile(&remote_signed)?,
        "remote profile signature is invalid"
    );
    let remote_profile = &remote_signed.profile;
    ensure!(!remote_profile.revoked, "remote profile has been revoked");
    ensure!(
        remote_profile.alias == body.recipient,
        "remote profile alias does not match requested recipient"
    );
    let actual_recipient_pubkey = parse_compressed_pubkey(&remote_profile.identity_pubkey)
        .context("remote profile has invalid identity_pubkey")?;
    ensure!(
        actual_recipient_pubkey == pinned_recipient_pubkey,
        "remote profile identity_pubkey does not match caller pin"
    );
    let sequence = remote_profile
        .sequence
        .ok_or_else(|| anyhow::anyhow!("remote profile is missing a sequence number"))?;
    ensure!(
        sequence >= body.min_sequence,
        "remote profile sequence {sequence} is below caller min_sequence {}",
        body.min_sequence
    );
    require_profile_expiry(remote_profile, verify_time, "remote")?;
    validate_public_profile(remote_profile)?;
    let canonical_bytes = canonical_profile_bytes(remote_profile)?;
    assert_no_private_material(
        std::str::from_utf8(&canonical_bytes).context("remote profile is not valid UTF-8")?,
    )?;

    // 7. Select recipient Ark method matching sender's Ark server (never fall back to other rails)
    //    and evaluate cryptographic ownership verification (missing proof yields unverified preview).
    let recipient_ark_methods: Vec<&PaymentMethod> = remote_profile
        .methods
        .iter()
        .filter(|method| matches!(method, PaymentMethod::Ark { .. }))
        .collect();
    ensure!(
        !recipient_ark_methods.is_empty(),
        "remote profile has no Ark payment method (rail fallback is disabled)"
    );
    let matching_ark_methods: Vec<&PaymentMethod> = recipient_ark_methods
        .into_iter()
        .filter(|method| {
            matches!(
                method,
                PaymentMethod::Ark { server, .. }
                    if validate_ark_origin(server).ok().as_deref() == Some(sender_ark_server.as_str())
            )
        })
        .collect();
    ensure!(
        !matching_ark_methods.is_empty(),
        "remote recipient Ark server does not match local sender Ark server"
    );
    ensure!(
        matching_ark_methods.len() == 1,
        "remote profile contains ambiguous Ark methods for the same server"
    );
    let recipient_ark_method = matching_ark_methods[0];
    let (recipient_ark_server, recipient_ark_address, recipient_ark_pubkey) =
        extract_mainnet_ark_method(recipient_ark_method, verify_time, "remote recipient")?;
    let (recipient_mainnet, recipient_operator_xonly, _) =
        decode_ark_address(recipient_ark_address)?;
    ensure!(
        recipient_mainnet,
        "remote recipient Ark address is not on Bitcoin mainnet"
    );
    ensure!(
        recipient_operator_xonly == pinned_operator_xonly,
        "remote recipient Ark operator does not match caller trusted_ark_operator_pubkey"
    );

    let _ = verify_recipient_ark_ownership(remote_profile, recipient_ark_method, verify_time)?;

    // 8. Live mainnet ASP discovery against the matched sender/recipient ASP origin,
    //    enforcing the independent operator pin and SDK VTXO minimum/maximum bounds.
    let asp_info_url = format!("{sender_ark_server}/v1/info");
    let asp_bytes =
        fetch_https_no_redirect(state, &asp_info_url, MAX_ASP_INFO_BYTES, "Ark ASP /v1/info")
            .await?;
    let discovery = ArkAspDiscovery::from_arkd_json(&asp_bytes)?;
    let asp_info = discovery.info();
    ensure!(
        ArkNetwork::from_asp_name(&asp_info.network)? == ArkNetwork::Bitcoin,
        "discovered Ark ASP network '{}' is not Bitcoin mainnet",
        asp_info.network
    );
    let discovered_operator_pubkey =
        parse_compressed_pubkey(&asp_info.pubkey).context("invalid discovered ASP pubkey")?;
    ensure!(
        discovered_operator_pubkey == pinned_operator_pubkey,
        "discovered Ark ASP operator pubkey does not match caller trusted_ark_operator_pubkey"
    );
    validate_ark_asp(recipient_ark_address, asp_info)
        .context("remote recipient Ark address failed live ASP binding")?;
    validate_ark_asp(sender_ark_address, asp_info)
        .context("local sender Ark address failed live ASP binding")?;
    discovery.validate_vtxo_amount(body.amount_sats)?;

    // Recheck expiry after ASP discovery so evidence that expired in flight cannot pass.
    let post_asp_time = now();
    require_profile_expiry(sender_profile, post_asp_time, "local sender")?;
    ensure_ark_method_not_expired(sender_ark_method, post_asp_time, "local sender")?;
    if sender_ark_ownership_verified {
        ensure!(
            matches!(
                evaluate_method_trust_for_profile(
                    sender_profile,
                    sender_ark_method,
                    post_asp_time,
                    None
                ),
                MethodTrust::Verified(TrustTier::Cryptographic)
            ),
            "local sender Ark ownership proof is no longer valid"
        );
    }
    let recipient_expires_at = require_profile_expiry(remote_profile, post_asp_time, "remote")?;
    ensure_ark_method_not_expired(recipient_ark_method, post_asp_time, "remote recipient")?;
    let (recipient_ark_ownership_verified, recipient_ark_ownership_tier) =
        verify_recipient_ark_ownership(remote_profile, recipient_ark_method, post_asp_time)?;

    // 9. Build non-payable, no-fallback, unknown-fee structured preview.
    let mut warnings = vec![
        "mainnet preview only: not payable and never returns a payment handoff",
        "no rail fallback: only matching mainnet Ark discovery is evaluated",
        "Ark transfer fees are unknown in preview discovery",
        "read-only discovery: no local profile, checkpoint, or wallet state was modified",
    ];
    if !recipient_ark_ownership_verified {
        warnings.push(
            "recipient Ark ownership is unverified: no cryptographic ownership proof is attached",
        );
    }
    let preview = RemoteQuotePreview {
        mode: "preview_only",
        network: "mainnet",
        rail: "ark",
        payable: false,
        fallback_used: false,
        cross_domain: sender_domain != recipient_domain,
        amount_sats: body.amount_sats,
        fees: RemoteQuoteFees {
            known: false,
            status: "unknown",
            fee_sats: None,
        },
        sender: RemoteQuoteSender {
            alias: local_alias.to_string(),
            identity_fingerprint: fingerprint_pubkey(&sender_profile.identity_pubkey)?,
            ark_server: sender_ark_server.clone(),
            ark_operator_xonly: sender_operator_xonly.to_string(),
        },
        recipient: RemoteQuoteRecipient {
            alias: remote_profile.alias.clone(),
            domain: recipient_domain,
            identity_pubkey: remote_profile.identity_pubkey.clone(),
            identity_fingerprint: fingerprint_pubkey(&remote_profile.identity_pubkey)?,
            sequence,
            expires_at: Some(recipient_expires_at),
            ark_server: recipient_ark_server,
            ark_pubkey: recipient_ark_pubkey,
        },
        ark: RemoteQuoteArkDiscovery {
            server: sender_ark_server,
            network: asp_info.network.clone(),
            operator_pubkey: asp_info.pubkey.clone(),
            operator_xonly: pinned_operator_xonly.to_string(),
            dust_limit_sats: asp_info.dust_limit_sats,
            unilateral_exit_delay: asp_info.unilateral_exit_delay,
            amount_within_sdk_bounds: true,
        },
        proofs: RemoteQuoteProofsReadiness {
            preview_ready: recipient_ark_ownership_verified,
            payable: false,
            recipient_domain_allowlisted: true,
            recipient_profile_signature_verified: true,
            recipient_identity_pin_verified: true,
            recipient_sequence_verified: true,
            recipient_not_revoked: true,
            recipient_not_expired: true,
            recipient_ark_ownership_verified,
            recipient_ark_ownership_tier,
            sender_local_profile_verified: true,
            sender_identifier_verified: sender_resolved.verification.identifier_verified,
            sender_ark_server_matched: true,
            sender_ark_operator_matched: true,
            sender_ark_ownership_verified,
            sender_ark_ownership_reason,
            asp_operator_pin_verified: true,
            asp_live_discovery_verified: true,
            asp_sdk_bounds_verified: true,
        },
        safety: safety_status(),
        warnings,
    };

    assert_no_private_material(&serde_json::to_string(&preview)?)?;
    Ok(preview)
}

/// Parse a strict comma-separated list of exact HTTPS domain names.
/// Rejects empty config, wildcards, schemes, ports, paths, IPs, and blocked internal hosts.
pub(crate) fn parse_allowed_domains(raw: &str) -> Result<BTreeSet<String>> {
    let trimmed = raw.trim();
    ensure!(
        !trimmed.is_empty(),
        "{REMOTE_QUOTE_ALLOWED_DOMAINS_ENV} must list at least one exact HTTPS domain"
    );
    let mut domains = BTreeSet::new();
    for entry in trimmed.split(',') {
        let domain = entry.trim();
        ensure!(
            !domain.is_empty(),
            "empty domain entry in {REMOTE_QUOTE_ALLOWED_DOMAINS_ENV}"
        );
        ensure!(
            domain.is_ascii()
                && !domain.chars().any(|c| c.is_whitespace() || c.is_control())
                && !domain.contains(['/', '\\', ':', '@', '?', '#', '*', '%']),
            "invalid domain '{domain}' in {REMOTE_QUOTE_ALLOWED_DOMAINS_ENV}"
        );
        ensure!(
            domain.parse::<IpAddr>().is_err(),
            "IP literals are forbidden in {REMOTE_QUOTE_ALLOWED_DOMAINS_ENV}: '{domain}'"
        );
        let probe = parse_bip353_name(&format!("u@{domain}")).with_context(|| {
            format!("invalid domain '{domain}' in {REMOTE_QUOTE_ALLOWED_DOMAINS_ENV}")
        })?;
        let normalized = probe.domain.to_ascii_lowercase();
        validate_url(
            &format!("https://{normalized}/.well-known/satspath/u"),
            false,
        )
        .with_context(|| {
            format!("blocked domain '{domain}' in {REMOTE_QUOTE_ALLOWED_DOMAINS_ENV}")
        })?;
        domains.insert(normalized);
    }
    Ok(domains)
}

fn parse_compressed_pubkey(pubkey_hex: &str) -> Result<PublicKey> {
    validate_compressed_pubkey(pubkey_hex)?;
    let bytes = hex::decode(pubkey_hex)?;
    PublicKey::from_slice(&bytes).context("invalid compressed secp256k1 public key")
}

fn validate_ark_origin(origin: &str) -> Result<String> {
    ensure!(
        origin == origin.trim() && !origin.is_empty(),
        "Ark ASP server must be a plain HTTPS origin"
    );
    let (_, authority) = origin
        .split_once("://")
        .context("missing Ark ASP authority")?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    ensure!(
        !authority.contains(['/', '\\', '@']) && !authority.chars().any(char::is_control),
        "Ark ASP server must be a plain HTTPS origin"
    );
    validate_ark_server_url(origin)?;
    validate_url(origin, false).map_err(|e| anyhow::anyhow!("blocked Ark ASP origin: {e}"))?;
    let parsed = Url::parse(origin).context("invalid Ark ASP origin")?;
    ensure!(
        parsed.scheme() == "https"
            && matches!(parsed.host(), Some(url::Host::Domain(_)))
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none()
            && parsed.path() == "/",
        "Ark ASP server must be a plain HTTPS domain origin without path, query, fragment, or credentials"
    );
    Ok(parsed.origin().ascii_serialization())
}

fn ensure_ark_method_not_expired(
    method: &PaymentMethod,
    current_time: i64,
    role: &str,
) -> Result<()> {
    if let PaymentMethod::Ark {
        expires_at: Some(exp),
        ..
    } = method
    {
        ensure!(*exp > current_time, "{role} Ark method expired");
    }
    Ok(())
}

fn extract_mainnet_ark_method<'a>(
    method: &'a PaymentMethod,
    current_time: i64,
    role: &str,
) -> Result<(String, &'a str, String)> {
    let PaymentMethod::Ark {
        server,
        pubkey,
        vtxo_pointer,
        opaque_uri: Some(address),
        ..
    } = method
    else {
        bail!("{role} Ark method requires a wallet-generated mainnet Ark address");
    };
    let canonical_server =
        validate_ark_origin(server).with_context(|| format!("{role} Ark server invalid"))?;
    let parsed_pubkey =
        parse_compressed_pubkey(pubkey).with_context(|| format!("{role} Ark pubkey invalid"))?;
    ensure!(
        vtxo_pointer.is_none(),
        "{role} Ark method must not carry an unsupported VTXO pointer"
    );
    ensure_ark_method_not_expired(method, current_time, role)?;
    // Reuse the router's canonical Ark address/key/network binding validation without emitting it.
    ark_receive_payload(method, "mainnet", None)
        .with_context(|| format!("{role} Ark method failed mainnet binding validation"))?;
    Ok((
        canonical_server,
        address.as_str(),
        hex::encode(parsed_pubkey.serialize()),
    ))
}

fn require_profile_expiry(
    profile: &satspath_core::PaymentProfile,
    current_time: i64,
    role: &str,
) -> Result<i64> {
    let expires_at = profile
        .expires_at
        .ok_or_else(|| anyhow::anyhow!("{role} profile is missing expires_at"))?;
    check_profile_expiry(profile).with_context(|| format!("{role} profile expired"))?;
    ensure!(expires_at > current_time, "{role} profile expired");
    Ok(expires_at)
}

fn sender_ark_ownership_state(
    states: &[PaymentMethodVerificationState],
    descriptor: &str,
) -> (bool, String) {
    states
        .iter()
        .find(|entry| entry.descriptor == descriptor)
        .map(|entry| {
            let verified = entry.verified && entry.trust_tier == Some(TrustTier::Cryptographic);
            let reason = if entry.verified && entry.trust_tier != Some(TrustTier::Cryptographic) {
                "sender Ark ownership proof must be cryptographic".into()
            } else {
                entry.reason.clone()
            };
            (verified, reason)
        })
        .unwrap_or_else(|| (false, "sender Ark ownership proof state unavailable".into()))
}

fn verify_recipient_ark_ownership(
    profile: &satspath_core::PaymentProfile,
    method: &PaymentMethod,
    current_time: i64,
) -> Result<(bool, &'static str)> {
    let descriptor = method.ownership_descriptor();
    let matching_verifications: Vec<_> = profile
        .method_verifications
        .iter()
        .filter(|entry| entry.method_descriptor == descriptor)
        .collect();
    ensure!(
        matching_verifications.len() <= 1,
        "remote recipient Ark ownership proof rejected: duplicate ownership proofs"
    );
    for verification in &matching_verifications {
        if let VerificationStatus::Verified { verified_at, .. } = verification.status {
            ensure!(
                verified_at <= current_time,
                "remote recipient Ark ownership proof is not valid yet"
            );
        }
    }
    match evaluate_method_trust_for_profile(profile, method, current_time, None) {
        MethodTrust::Verified(TrustTier::Cryptographic) => {
            Ok((true, TrustTier::Cryptographic.label()))
        }
        MethodTrust::Unverified if matches!(method, PaymentMethod::Ark { proof: None, .. }) => {
            Ok((false, "unverified"))
        }
        MethodTrust::Unverified => {
            bail!("remote recipient Ark ownership proof rejected: inline proof did not verify")
        }
        MethodTrust::Expired => {
            bail!("remote recipient Ark ownership proof rejected: ownership proof expired")
        }
        MethodTrust::Invalid(reason) => {
            bail!("remote recipient Ark ownership proof rejected: {reason}")
        }
        MethodTrust::SelfAsserted => {
            bail!(
                "remote recipient Ark ownership proof rejected: self-attestation is not independent ownership proof"
            )
        }
        MethodTrust::NeedsNetworkCheck(tier) | MethodTrust::Verified(tier) => {
            bail!(
                "remote recipient Ark ownership proof rejected: {} tier is insufficient for Ark ownership",
                tier.label()
            )
        }
    }
}

async fn fetch_https_no_redirect(
    state: &AppState,
    url: &str,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    validate_url(url, false).with_context(|| format!("blocked {label} URL"))?;
    let client = {
        #[cfg(test)]
        if let Some(client) = &state.alias_test_client {
            client.clone()
        } else {
            pinned_http_client(url, false).await?
        }
        #[cfg(not(test))]
        {
            let _ = state;
            pinned_http_client(url, false).await?
        }
    };
    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("fetching {label}"))?;
    ensure!(
        !response.status().is_redirection(),
        "redirects are forbidden when fetching {label} (HTTP {})",
        response.status()
    );
    ensure!(
        response.status() != reqwest::StatusCode::NOT_FOUND,
        "{label} not found (HTTP 404)"
    );
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "{label} returned HTTP {}",
        response.status()
    );
    read_bounded_response(response, max_bytes)
        .await
        .with_context(|| format!("reading bounded {label} body"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };
    use std::time::Duration;

    use bech32::ToBase32;
    use reqwest::Client;
    use satspath_core::{
        crypto::{generate_identity_keypair, sign_profile, IdentityKeypair},
        ownership::{build_manual_attestation, build_signature_attestation, ProofType},
        BitcoinNetwork, PaymentProfile,
    };

    use crate::{
        handlers::{
            profile::sign_and_store,
            wallet::{load_or_create_identity, save_wallet},
        },
        rate_limit,
        server::serve_server,
    };

    const SENDER_ALIAS: &str = "sender@sender.example";
    const RECIPIENT_ALIAS: &str = "receiver@partner.example";
    const RECIPIENT_HOST: &str = "partner.example";
    const ASP_HOST: &str = "asp.example";
    const ASP_ORIGIN: &str = "https://asp.example";
    const AUTH_TOKEN: &str = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";

    static ENV_SEMAPHORE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

    struct EnvGuard {
        prev: Option<std::ffi::OsString>,
    }

    impl EnvGuard {
        fn set(value: &str) -> Self {
            let prev = std::env::var_os(REMOTE_QUOTE_ALLOWED_DOMAINS_ENV);
            std::env::set_var(REMOTE_QUOTE_ALLOWED_DOMAINS_ENV, value);
            Self { prev }
        }

        fn unset() -> Self {
            let prev = std::env::var_os(REMOTE_QUOTE_ALLOWED_DOMAINS_ENV);
            std::env::remove_var(REMOTE_QUOTE_ALLOWED_DOMAINS_ENV);
            Self { prev }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(val) => std::env::set_var(REMOTE_QUOTE_ALLOWED_DOMAINS_ENV, val),
                None => std::env::remove_var(REMOTE_QUOTE_ALLOWED_DOMAINS_ENV),
            }
        }
    }

    fn ark_address(hrp: &str, operator: &IdentityKeypair, output: &IdentityKeypair) -> String {
        let op_xonly = PublicKey::from_slice(&operator.public_key.serialize())
            .unwrap()
            .x_only_public_key()
            .0;
        let out_xonly = PublicKey::from_slice(&output.public_key.serialize())
            .unwrap()
            .x_only_public_key()
            .0;
        let mut bytes = Vec::with_capacity(65);
        bytes.push(0);
        bytes.extend_from_slice(&op_xonly.serialize());
        bytes.extend_from_slice(&out_xonly.serialize());
        bech32::encode(hrp, bytes.to_base32(), bech32::Variant::Bech32m).unwrap()
    }

    fn arkd_info_json(
        operator: &IdentityKeypair,
        network: &str,
        min_sats: u64,
        max_sats: i64,
    ) -> String {
        serde_json::json!({
            "signerPubkey": hex::encode(operator.public_key.serialize()),
            "network": network,
            "unilateralExitDelay": "512",
            "dust": "330",
            "vtxoMinAmount": min_sats.to_string(),
            "vtxoMaxAmount": max_sats.to_string(),
            "fees": {
                "intentFee": {
                    "offchainInput": "0",
                    "offchainOutput": "amount * 0.001",
                    "onchainInput": "250",
                    "onchainOutput": "350"
                },
                "txFeeRate": "1.5"
            }
        })
        .to_string()
    }

    struct MockHttpsServer {
        addr: std::net::SocketAddr,
        cert_pem: Vec<u8>,
        status: Arc<Mutex<u16>>,
        body: Arc<Mutex<String>>,
        redirect_to: Arc<Mutex<Option<String>>>,
        delay: Arc<Mutex<Duration>>,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl MockHttpsServer {
        fn start(host: &str, expected_path: &'static str, initial_body: String) -> Self {
            let cert = rcgen::generate_simple_self_signed(vec![host.into()]).unwrap();
            let cert_pem = cert.cert.pem().into_bytes();
            let key_pem = cert.key_pair.serialize_pem().into_bytes();
            let server = tiny_http::Server::https(
                "127.0.0.1:0",
                tiny_http::SslConfig {
                    certificate: cert_pem.clone(),
                    private_key: key_pem,
                },
            )
            .unwrap();
            let addr = server.server_addr().to_ip().unwrap();
            let status = Arc::new(Mutex::new(200u16));
            let body = Arc::new(Mutex::new(initial_body));
            let redirect_to = Arc::new(Mutex::new(None::<String>));
            let delay = Arc::new(Mutex::new(Duration::ZERO));
            let stop = Arc::new(AtomicBool::new(false));
            let (st, bd, rd, dl, done) = (
                status.clone(),
                body.clone(),
                redirect_to.clone(),
                delay.clone(),
                stop.clone(),
            );
            let thread = std::thread::spawn(move || {
                while !done.load(Ordering::SeqCst) {
                    if let Some(req) = server.recv_timeout(Duration::from_millis(25)).unwrap() {
                        if req.url() != expected_path {
                            let _ = req.respond(
                                tiny_http::Response::from_string("not found").with_status_code(404),
                            );
                            continue;
                        }
                        let wait = *dl.lock().unwrap();
                        if !wait.is_zero() {
                            std::thread::sleep(wait);
                        }
                        let code = *st.lock().unwrap();
                        let text = bd.lock().unwrap().clone();
                        let mut resp =
                            tiny_http::Response::from_string(text).with_status_code(code);
                        if let Some(location) = rd.lock().unwrap().clone() {
                            resp = resp.with_header(
                                tiny_http::Header::from_bytes("Location", location).unwrap(),
                            );
                        }
                        let _ = req.respond(resp);
                    }
                }
            });
            Self {
                addr,
                cert_pem,
                status,
                body,
                redirect_to,
                delay,
                stop,
                thread: Some(thread),
            }
        }

        fn set_body(&self, body: String) {
            *self.body.lock().unwrap() = body;
        }

        fn set_delay(&self, delay: Duration) {
            *self.delay.lock().unwrap() = delay;
        }

        fn set_redirect(&self, status: u16, location: &str) {
            *self.status.lock().unwrap() = status;
            *self.redirect_to.lock().unwrap() = Some(location.to_string());
        }

        fn clear_redirect(&self) {
            *self.status.lock().unwrap() = 200;
            *self.redirect_to.lock().unwrap() = None;
        }
    }

    impl Drop for MockHttpsServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        state: AppState,
        operator: IdentityKeypair,
        recipient_id: IdentityKeypair,
        recipient_ark: IdentityKeypair,
        profile_server: MockHttpsServer,
        asp_server: MockHttpsServer,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let operator = generate_identity_keypair();
            let sender_ark = generate_identity_keypair();
            let recipient_id = generate_identity_keypair();
            let recipient_ark = generate_identity_keypair();

            let mut wallet = load_or_create_identity(dir.path()).unwrap();
            wallet.alias = Some(SENDER_ALIAS.into());
            wallet.ark_server = Some(ASP_ORIGIN.into());
            wallet.ark_pubkey = Some(hex::encode(sender_ark.public_key.serialize()));
            wallet.ark_address = Some(ark_address("ark", &operator, &sender_ark));
            sign_and_store(dir.path(), &mut wallet, "mainnet").unwrap();
            save_wallet(dir.path(), &wallet).unwrap();

            let signed_remote = Self::make_signed_profile(
                RECIPIENT_ALIAS,
                &recipient_id,
                &recipient_ark,
                &operator,
                ASP_ORIGIN,
                "ark",
                Some(3),
                Some(now() + 3_600),
                false,
                true,
            );
            let profile_server = MockHttpsServer::start(
                RECIPIENT_HOST,
                "/.well-known/satspath/receiver",
                serde_json::to_string(&signed_remote).unwrap(),
            );
            let asp_server = MockHttpsServer::start(
                ASP_HOST,
                "/v1/info",
                arkd_info_json(&operator, "bitcoin", 1_000, 50_000),
            );

            let client = Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .add_root_certificate(
                    reqwest::Certificate::from_pem(&profile_server.cert_pem).unwrap(),
                )
                .add_root_certificate(reqwest::Certificate::from_pem(&asp_server.cert_pem).unwrap())
                .resolve(RECIPIENT_HOST, profile_server.addr)
                .resolve(ASP_HOST, asp_server.addr)
                .build()
                .unwrap();

            let state = AppState {
                payment_drafts: Default::default(),
                alias_test_client: Some(client),
                p2p: crate::p2p::Bridge::new(false),
                home: dir.path().to_path_buf(),
                bind: "127.0.0.1:0".parse().unwrap(),
                allowed_hosts: Vec::new(),
                network: "mainnet".into(),
                open_ui: false,
                auth_token: AUTH_TOKEN.into(),
                allow_mock_alias_verification: false,
                mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
                anchor_lock: Arc::new(tokio::sync::Mutex::new(())),
                rate_limiter: Arc::new(rate_limit::RateLimiter::new(
                    rate_limit::RateLimiterConfig::default(),
                )),
                is_tls: false,
            };

            Self {
                _dir: dir,
                state,
                operator,
                recipient_id,
                recipient_ark,
                profile_server,
                asp_server,
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn make_signed_profile(
            alias: &str,
            identity: &IdentityKeypair,
            ark_key: &IdentityKeypair,
            operator: &IdentityKeypair,
            server: &str,
            hrp: &str,
            sequence: Option<u64>,
            expires_at: Option<i64>,
            revoked: bool,
            with_ownership_proof: bool,
        ) -> SignedPaymentProfile {
            let id_hex = hex::encode(identity.public_key.serialize());
            let ark_method = PaymentMethod::Ark {
                label: "Ark".into(),
                server: server.into(),
                pubkey: hex::encode(ark_key.public_key.serialize()),
                vtxo_pointer: None,
                proof: None,
                expires_at: None,
                opaque_uri: Some(ark_address(hrp, operator, ark_key)),
            };
            let t = now();
            let method_verifications = if with_ownership_proof {
                vec![build_signature_attestation(
                    &ark_method,
                    &id_hex,
                    ProofType::ArkPubkeySignature,
                    &ark_key.secret_key,
                    t - 10,
                    Some(t + 3_600),
                )
                .unwrap()]
            } else {
                Vec::new()
            };
            let profile = PaymentProfile {
                alias: alias.into(),
                identity_pubkey: id_hex,
                methods: vec![ark_method],
                updated_at: t - 60,
                expires_at,
                sequence,
                preferences: vec!["ark".into()],
                nonce: None,
                rotation: None,
                method_verifications,
                hybrid_pubkey: None,
                pqc_required: false,
                revoked,
                recovery_policy: None,
                recovery: None,
            };
            sign_profile(profile, &identity.secret_key).unwrap()
        }

        fn request(&self) -> RemoteQuoteRequest {
            RemoteQuoteRequest {
                recipient: RECIPIENT_ALIAS.into(),
                amount_sats: 2_500,
                recipient_identity_pubkey: hex::encode(self.recipient_id.public_key.serialize()),
                min_sequence: 3,
                trusted_ark_operator_pubkey: hex::encode(self.operator.public_key.serialize()),
                sender_alias: Some(SENDER_ALIAS.into()),
            }
        }

        fn allowlist(&self) -> BTreeSet<String> {
            parse_allowed_domains(RECIPIENT_HOST).unwrap()
        }
    }

    fn snapshot_dir(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = BTreeMap::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files.extend(snapshot_dir(&path));
            } else {
                let name = path.file_name().unwrap().to_string_lossy();
                if name.ends_with(".sqlite3-shm") || name.ends_with(".sqlite3-wal") {
                    continue;
                }
                files.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
        files
    }

    #[test]
    fn allowlist_parser_enforces_exact_https_domains() {
        let parsed = parse_allowed_domains("Partner.Example, second.example").unwrap();
        assert!(parsed.contains("partner.example"));
        assert!(parsed.contains("second.example"));
        assert!(!parsed.contains("sub.partner.example"));

        for bad in [
            "",
            "   ",
            "partner.example,,other.example",
            "*.partner.example",
            "https://partner.example",
            "partner.example:443",
            "partner.example/path",
            "localhost",
            "127.0.0.1",
            "169.254.169.254",
            "metadata.google.internal",
            "nodot",
        ] {
            assert!(parse_allowed_domains(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[tokio::test]
    async fn happy_path_returns_structured_non_payable_preview_without_mutations() {
        let fx = Fixture::new();
        let before = snapshot_dir(&fx.state.home);

        let preview =
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &fx.allowlist())
                .await
                .unwrap();

        assert_eq!(preview.mode, "preview_only");
        assert_eq!(preview.network, "mainnet");
        assert_eq!(preview.rail, "ark");
        assert!(!preview.payable);
        assert!(!preview.fallback_used);
        assert!(preview.cross_domain);
        assert_eq!(preview.amount_sats, 2_500);
        assert!(!preview.fees.known);
        assert_eq!(preview.fees.status, "unknown");
        assert_eq!(preview.fees.fee_sats, None);
        assert_eq!(preview.sender.alias, SENDER_ALIAS);
        assert_eq!(preview.recipient.alias, RECIPIENT_ALIAS);
        assert_eq!(preview.recipient.sequence, 3);
        assert_eq!(preview.ark.server, ASP_ORIGIN);
        assert_eq!(preview.ark.dust_limit_sats, 330);
        assert!(preview.ark.amount_within_sdk_bounds);
        assert!(preview.proofs.preview_ready);
        assert!(!preview.proofs.payable);
        assert!(preview.proofs.recipient_domain_allowlisted);
        assert!(preview.proofs.recipient_profile_signature_verified);
        assert!(preview.proofs.recipient_identity_pin_verified);
        assert!(preview.proofs.recipient_sequence_verified);
        assert!(preview.proofs.recipient_not_revoked);
        assert!(preview.proofs.recipient_not_expired);
        assert!(preview.proofs.recipient_ark_ownership_verified);
        assert_eq!(preview.proofs.recipient_ark_ownership_tier, "cryptographic");
        assert!(preview.proofs.sender_local_profile_verified);
        assert!(preview.proofs.sender_ark_server_matched);
        assert!(preview.proofs.sender_ark_operator_matched);
        assert!(preview.proofs.asp_operator_pin_verified);
        assert!(preview.proofs.asp_live_discovery_verified);
        assert!(preview.proofs.asp_sdk_bounds_verified);
        assert!(!preview.safety.moves_funds);

        let serialized = serde_json::to_string(&preview).unwrap();
        assert!(!serialized.contains("bitcoin:"));
        assert!(!serialized.contains("ark1"));
        assert_eq!(snapshot_dir(&fx.state.home), before);
    }

    #[tokio::test]
    async fn rejects_non_mainnet_disallowed_domains_and_redirects() {
        let mut fx = Fixture::new();

        // Non-mainnet daemon rejected.
        fx.state.network = "signet".into();
        assert!(
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &fx.allowlist())
                .await
                .is_err()
        );
        fx.state.network = "mainnet".into();

        // Subdomain is not matched by parent domain allowlist.
        let mut sub_req = fx.request();
        sub_req.recipient = "receiver@sub.partner.example".into();
        assert!(
            remote_quote_response_with_allowlist(&fx.state, sub_req, &fx.allowlist())
                .await
                .is_err()
        );

        // Arbitrary host outside allowlist rejected.
        let mut other_req = fx.request();
        other_req.recipient = "receiver@unlisted.example".into();
        assert!(
            remote_quote_response_with_allowlist(&fx.state, other_req, &fx.allowlist())
                .await
                .is_err()
        );

        // Redirect on remote profile rejected.
        fx.profile_server
            .set_redirect(302, "https://other.example/.well-known/satspath/receiver");
        let err = remote_quote_response_with_allowlist(&fx.state, fx.request(), &fx.allowlist())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("redirects are forbidden"));
        fx.profile_server.clear_redirect();

        // Redirect on ASP discovery rejected.
        fx.asp_server
            .set_redirect(307, "https://other-asp.example/v1/info");
        let err = remote_quote_response_with_allowlist(&fx.state, fx.request(), &fx.allowlist())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("redirects are forbidden"));
        fx.asp_server.clear_redirect();
    }

    #[tokio::test]
    async fn rejects_profile_pin_sequence_alias_signature_expiry_revoked_and_ownership_failures() {
        let fx = Fixture::new();
        let allow = fx.allowlist();

        // Wrong recipient identity pin.
        let mut bad_pin = fx.request();
        bad_pin.recipient_identity_pubkey =
            hex::encode(generate_identity_keypair().public_key.serialize());
        assert!(
            remote_quote_response_with_allowlist(&fx.state, bad_pin, &allow)
                .await
                .is_err()
        );

        // Sequence below min_sequence.
        let mut high_seq = fx.request();
        high_seq.min_sequence = 4;
        assert!(
            remote_quote_response_with_allowlist(&fx.state, high_seq, &allow)
                .await
                .is_err()
        );

        // Missing sequence.
        let no_seq = Fixture::make_signed_profile(
            RECIPIENT_ALIAS,
            &fx.recipient_id,
            &fx.recipient_ark,
            &fx.operator,
            ASP_ORIGIN,
            "ark",
            None,
            Some(now() + 3_600),
            false,
            true,
        );
        fx.profile_server
            .set_body(serde_json::to_string(&no_seq).unwrap());
        assert!(
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &allow)
                .await
                .is_err()
        );

        // Substituted alias inside signed profile.
        let wrong_alias = Fixture::make_signed_profile(
            "impostor@partner.example",
            &fx.recipient_id,
            &fx.recipient_ark,
            &fx.operator,
            ASP_ORIGIN,
            "ark",
            Some(3),
            Some(now() + 3_600),
            false,
            true,
        );
        fx.profile_server
            .set_body(serde_json::to_string(&wrong_alias).unwrap());
        assert!(
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &allow)
                .await
                .is_err()
        );

        // Tampered profile signature.
        let mut tampered = Fixture::make_signed_profile(
            RECIPIENT_ALIAS,
            &fx.recipient_id,
            &fx.recipient_ark,
            &fx.operator,
            ASP_ORIGIN,
            "ark",
            Some(3),
            Some(now() + 3_600),
            false,
            true,
        );
        let tail = tampered.signature.pop().unwrap();
        tampered.signature.push(if tail == '0' { '1' } else { '0' });
        fx.profile_server
            .set_body(serde_json::to_string(&tampered).unwrap());
        assert!(
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &allow)
                .await
                .is_err()
        );

        // Expired profile (even within the 60s grace window).
        let expired = Fixture::make_signed_profile(
            RECIPIENT_ALIAS,
            &fx.recipient_id,
            &fx.recipient_ark,
            &fx.operator,
            ASP_ORIGIN,
            "ark",
            Some(3),
            Some(now() - 5),
            false,
            true,
        );
        fx.profile_server
            .set_body(serde_json::to_string(&expired).unwrap());
        assert!(
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &allow)
                .await
                .is_err()
        );

        // Revoked profile.
        let revoked = Fixture::make_signed_profile(
            RECIPIENT_ALIAS,
            &fx.recipient_id,
            &fx.recipient_ark,
            &fx.operator,
            ASP_ORIGIN,
            "ark",
            Some(3),
            Some(now() + 3_600),
            true,
            true,
        );
        fx.profile_server
            .set_body(serde_json::to_string(&revoked).unwrap());
        assert!(
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &allow)
                .await
                .is_err()
        );

        // Missing recipient profile expiry must be rejected.
        let no_expiry = Fixture::make_signed_profile(
            RECIPIENT_ALIAS,
            &fx.recipient_id,
            &fx.recipient_ark,
            &fx.operator,
            ASP_ORIGIN,
            "ark",
            Some(3),
            None,
            false,
            true,
        );
        fx.profile_server
            .set_body(serde_json::to_string(&no_expiry).unwrap());
        assert!(
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &allow)
                .await
                .is_err()
        );

        // Missing Ark ownership proof still checks live ASP and returns unverified preview.
        let unproven = Fixture::make_signed_profile(
            RECIPIENT_ALIAS,
            &fx.recipient_id,
            &fx.recipient_ark,
            &fx.operator,
            ASP_ORIGIN,
            "ark",
            Some(3),
            Some(now() + 3_600),
            false,
            false,
        );
        fx.profile_server
            .set_body(serde_json::to_string(&unproven).unwrap());
        let unverified_preview =
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &allow)
                .await
                .unwrap();
        assert!(!unverified_preview.payable);
        assert!(!unverified_preview.proofs.payable);
        assert!(!unverified_preview.proofs.preview_ready);
        assert!(!unverified_preview.proofs.recipient_ark_ownership_verified);
        assert_eq!(
            unverified_preview.proofs.recipient_ark_ownership_tier,
            "unverified"
        );
        assert!(unverified_preview.proofs.asp_live_discovery_verified);
        assert!(unverified_preview.proofs.asp_operator_pin_verified);
        assert!(unverified_preview.proofs.asp_sdk_bounds_verified);
        assert!(unverified_preview
            .warnings
            .iter()
            .any(|warning| warning.contains("recipient Ark ownership is unverified")));

        // Even with missing proof, live ASP validation failures must still error.
        let rogue_operator = generate_identity_keypair();
        fx.asp_server
            .set_body(arkd_info_json(&rogue_operator, "bitcoin", 1_000, 50_000));
        assert!(
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &allow)
                .await
                .is_err()
        );
        fx.asp_server
            .set_body(arkd_info_json(&fx.operator, "bitcoin", 1_000, 50_000));

        // Existing expired Ark ownership proof must still error.
        let mut expired_proof = Fixture::make_signed_profile(
            RECIPIENT_ALIAS,
            &fx.recipient_id,
            &fx.recipient_ark,
            &fx.operator,
            ASP_ORIGIN,
            "ark",
            Some(3),
            Some(now() + 3_600),
            false,
            false,
        );
        let expired_att = build_signature_attestation(
            &expired_proof.profile.methods[0],
            &expired_proof.profile.identity_pubkey,
            ProofType::ArkPubkeySignature,
            &fx.recipient_ark.secret_key,
            now() - 120,
            Some(now() - 10),
        )
        .unwrap();
        expired_proof.profile.method_verifications.push(expired_att);
        let expired_proof_signed =
            sign_profile(expired_proof.profile, &fx.recipient_id.secret_key).unwrap();
        fx.profile_server
            .set_body(serde_json::to_string(&expired_proof_signed).unwrap());
        assert!(
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &allow)
                .await
                .is_err()
        );

        // Existing invalid Ark ownership proof must still error.
        let mut invalid_proof = Fixture::make_signed_profile(
            RECIPIENT_ALIAS,
            &fx.recipient_id,
            &fx.recipient_ark,
            &fx.operator,
            ASP_ORIGIN,
            "ark",
            Some(3),
            Some(now() + 3_600),
            false,
            true,
        );
        if let VerificationStatus::Verified {
            proof: satspath_core::OwnershipProof::MessageSignature { signature, .. },
            ..
        } = &mut invalid_proof.profile.method_verifications[0].status
        {
            let tail = signature.pop().unwrap();
            signature.push(if tail == '0' { '1' } else { '0' });
        }
        let invalid_proof_signed =
            sign_profile(invalid_proof.profile, &fx.recipient_id.secret_key).unwrap();
        fx.profile_server
            .set_body(serde_json::to_string(&invalid_proof_signed).unwrap());
        assert!(
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &allow)
                .await
                .is_err()
        );

        // Self-asserted ManualAttestation must not satisfy Ark ownership proof.
        let mut manual = Fixture::make_signed_profile(
            RECIPIENT_ALIAS,
            &fx.recipient_id,
            &fx.recipient_ark,
            &fx.operator,
            ASP_ORIGIN,
            "ark",
            Some(3),
            Some(now() + 3_600),
            false,
            false,
        );
        let manual_proof = build_manual_attestation(
            &manual.profile.methods[0],
            &manual.profile.identity_pubkey,
            &fx.recipient_id.secret_key,
            now() - 5,
            Some(now() + 3_600),
        )
        .unwrap();
        manual.profile.method_verifications.push(manual_proof);
        let manual_signed = sign_profile(manual.profile, &fx.recipient_id.secret_key).unwrap();
        fx.profile_server
            .set_body(serde_json::to_string(&manual_signed).unwrap());
        assert!(
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &allow)
                .await
                .is_err()
        );

        // No fallback to Onchain when Ark method is absent.
        let id_hex = hex::encode(fx.recipient_id.public_key.serialize());
        let onchain_only = sign_profile(
            PaymentProfile {
                alias: RECIPIENT_ALIAS.into(),
                identity_pubkey: id_hex,
                methods: vec![PaymentMethod::Onchain {
                    label: "BTC".into(),
                    network: BitcoinNetwork::Mainnet,
                    address: Some("1BoatSLRHtKNngkdXEeobR76b53LETtpyT".into()),
                    silent_payment_pubkey: None,
                    pubkey_hint: None,
                    descriptor_hint: None,
                    address_list: vec![],
                }],
                updated_at: now() - 60,
                expires_at: Some(now() + 3_600),
                sequence: Some(3),
                preferences: vec![],
                nonce: None,
                rotation: None,
                method_verifications: vec![],
                hybrid_pubkey: None,
                pqc_required: false,
                revoked: false,
                recovery_policy: None,
                recovery: None,
            },
            &fx.recipient_id.secret_key,
        )
        .unwrap();
        fx.profile_server
            .set_body(serde_json::to_string(&onchain_only).unwrap());
        assert!(
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &allow)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn rejects_sender_operator_asp_network_and_sdk_bound_mismatches() {
        let fx = Fixture::new();
        let allow = fx.allowlist();

        // Sender alias mismatch.
        let mut wrong_sender = fx.request();
        wrong_sender.sender_alias = Some("other@sender.example".into());
        assert!(
            remote_quote_response_with_allowlist(&fx.state, wrong_sender, &allow)
                .await
                .is_err()
        );

        // Trusted operator pin mismatch.
        let mut wrong_op = fx.request();
        wrong_op.trusted_ark_operator_pubkey =
            hex::encode(generate_identity_keypair().public_key.serialize());
        assert!(
            remote_quote_response_with_allowlist(&fx.state, wrong_op, &allow)
                .await
                .is_err()
        );

        // Amount below SDK vtxoMinAmount (1000 sats) and above vtxoMaxAmount (50000 sats).
        let mut too_small = fx.request();
        too_small.amount_sats = 999;
        assert!(
            remote_quote_response_with_allowlist(&fx.state, too_small, &allow)
                .await
                .is_err()
        );

        let mut too_large = fx.request();
        too_large.amount_sats = 50_001;
        assert!(
            remote_quote_response_with_allowlist(&fx.state, too_large, &allow)
                .await
                .is_err()
        );

        // Live ASP reports wrong signerPubkey.
        let rogue_operator = generate_identity_keypair();
        fx.asp_server
            .set_body(arkd_info_json(&rogue_operator, "bitcoin", 1_000, 50_000));
        assert!(
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &allow)
                .await
                .is_err()
        );

        // Live ASP reports non-mainnet network.
        fx.asp_server
            .set_body(arkd_info_json(&fx.operator, "signet", 1_000, 50_000));
        assert!(
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &allow)
                .await
                .is_err()
        );

        // Restore valid ASP and check recipient Ark server mismatch.
        fx.asp_server
            .set_body(arkd_info_json(&fx.operator, "bitcoin", 1_000, 50_000));
        let different_server = Fixture::make_signed_profile(
            RECIPIENT_ALIAS,
            &fx.recipient_id,
            &fx.recipient_ark,
            &fx.operator,
            "https://other-asp.example",
            "ark",
            Some(3),
            Some(now() + 3_600),
            false,
            true,
        );
        fx.profile_server
            .set_body(serde_json::to_string(&different_server).unwrap());
        assert!(
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &allow)
                .await
                .is_err()
        );
    }

    #[test]
    fn enforces_profile_expiry_and_sender_cryptographic_tier() {
        let operator = generate_identity_keypair();
        let identity = generate_identity_keypair();
        let ark = generate_identity_keypair();
        let missing_expiry = Fixture::make_signed_profile(
            SENDER_ALIAS,
            &identity,
            &ark,
            &operator,
            ASP_ORIGIN,
            "ark",
            Some(1),
            None,
            false,
            false,
        );
        assert!(require_profile_expiry(&missing_expiry.profile, now(), "local sender").is_err());

        let descriptor = "ark:test";
        let crypto_state = vec![PaymentMethodVerificationState {
            descriptor: descriptor.into(),
            verified: true,
            trust_tier: Some(TrustTier::Cryptographic),
            reason: "valid cryptographic ownership proof".into(),
        }];
        assert!(sender_ark_ownership_state(&crypto_state, descriptor).0);

        let domain_state = vec![PaymentMethodVerificationState {
            descriptor: descriptor.into(),
            verified: true,
            trust_tier: Some(TrustTier::DomainControl),
            reason: "valid domain control ownership proof".into(),
        }];
        let (verified, reason) = sender_ark_ownership_state(&domain_state, descriptor);
        assert!(!verified);
        assert!(reason.contains("cryptographic"));
    }

    #[tokio::test]
    async fn http_route_requires_auth_uses_env_allowlist_and_returns_preview() {
        let _permit = ENV_SEMAPHORE.acquire().await.unwrap();

        let mut fx = Fixture::new();
        let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
        let bind = server.server_addr().to_ip().unwrap();
        fx.state.bind = bind;
        let handle = tokio::spawn(serve_server(Arc::new(fx.state.clone()), server.clone()));

        let http = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let url = format!("http://{bind}/v1/quote/remote");
        let payload = serde_json::json!({
            "recipient": RECIPIENT_ALIAS,
            "amount_sats": 2_500,
            "recipient_identity_pubkey": hex::encode(fx.recipient_id.public_key.serialize()),
            "min_sequence": 3,
            "trusted_ark_operator_pubkey": hex::encode(fx.operator.public_key.serialize()),
            "sender_alias": SENDER_ALIAS,
        });

        // Unset allowlist fails closed with 400.
        {
            let _unset = EnvGuard::unset();
            let missing_env = http
                .post(&url)
                .bearer_auth(AUTH_TOKEN)
                .json(&payload)
                .send()
                .await
                .unwrap();
            assert_eq!(missing_env.status(), reqwest::StatusCode::BAD_REQUEST);
        }

        let _env = EnvGuard::set(RECIPIENT_HOST);

        // Unauthenticated POST must fail with 401.
        let unauth = http.post(&url).json(&payload).send().await.unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Authenticated POST succeeds with preview-only JSON.
        let authed = http
            .post(&url)
            .bearer_auth(AUTH_TOKEN)
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(authed.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = authed.json().await.unwrap();
        assert_eq!(body["mode"], "preview_only");
        assert_eq!(body["payable"], false);
        assert_eq!(body["fallback_used"], false);
        assert_eq!(body["fees"]["known"], false);
        assert_eq!(body["proofs"]["preview_ready"], true);

        // Unknown field rejected with 400.
        let mut extra = payload.clone();
        extra["unexpected"] = serde_json::json!(true);
        let bad_req = http
            .post(&url)
            .bearer_auth(AUTH_TOKEN)
            .json(&extra)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_req.status(), reqwest::StatusCode::BAD_REQUEST);

        server.unblock();
        handle.abort();
    }

    #[tokio::test]
    async fn matches_equivalent_ark_origins_and_serializes_lowercase_receiver_pubkey() {
        assert_eq!(
            validate_ark_origin("https://asp.example/").unwrap(),
            ASP_ORIGIN
        );
        assert_eq!(
            validate_ark_origin("https://asp.example:443").unwrap(),
            ASP_ORIGIN
        );
        assert_eq!(
            validate_ark_origin("https://ASP.EXAMPLE:443/").unwrap(),
            ASP_ORIGIN
        );
        assert!(validate_ark_origin("https://asp.example/v1").is_err());
        assert!(validate_ark_origin("https://asp.example/v1/../").is_err());

        let fx = Fixture::new();
        let mut wallet = load_wallet(&fx.state.home).unwrap();
        wallet.ark_server = Some("https://asp.example/".into());
        sign_and_store(&fx.state.home, &mut wallet, "mainnet").unwrap();
        save_wallet(&fx.state.home, &wallet).unwrap();

        let expected_lower_pubkey = hex::encode(fx.recipient_ark.public_key.serialize());
        let mut remote = Fixture::make_signed_profile(
            RECIPIENT_ALIAS,
            &fx.recipient_id,
            &fx.recipient_ark,
            &fx.operator,
            "https://asp.example:443",
            "ark",
            Some(3),
            Some(now() + 3_600),
            false,
            false,
        );
        if let PaymentMethod::Ark { pubkey, .. } = &mut remote.profile.methods[0] {
            *pubkey = expected_lower_pubkey.to_ascii_uppercase();
        }
        let signed = sign_profile(remote.profile, &fx.recipient_id.secret_key).unwrap();
        fx.profile_server
            .set_body(serde_json::to_string(&signed).unwrap());

        let preview =
            remote_quote_response_with_allowlist(&fx.state, fx.request(), &fx.allowlist())
                .await
                .unwrap();
        assert_eq!(preview.sender.ark_server, ASP_ORIGIN);
        assert_eq!(preview.recipient.ark_server, ASP_ORIGIN);
        assert_eq!(preview.ark.server, ASP_ORIGIN);
        assert_eq!(preview.recipient.ark_pubkey, expected_lower_pubkey);
        assert!(!preview.proofs.preview_ready);
    }

    #[tokio::test]
    async fn rejects_recipient_ownership_proof_expiring_during_asp_discovery() {
        let fx = Fixture::new();
        fx.asp_server.set_delay(Duration::from_millis(1_200));

        let mut remote = Fixture::make_signed_profile(
            RECIPIENT_ALIAS,
            &fx.recipient_id,
            &fx.recipient_ark,
            &fx.operator,
            ASP_ORIGIN,
            "ark",
            Some(3),
            Some(now() + 3_600),
            false,
            false,
        );
        let t = now();
        let short_lived = build_signature_attestation(
            &remote.profile.methods[0],
            &remote.profile.identity_pubkey,
            ProofType::ArkPubkeySignature,
            &fx.recipient_ark.secret_key,
            t - 10,
            Some(t + 1),
        )
        .unwrap();
        remote.profile.method_verifications.push(short_lived);
        let signed = sign_profile(remote.profile, &fx.recipient_id.secret_key).unwrap();
        fx.profile_server
            .set_body(serde_json::to_string(&signed).unwrap());

        let err = remote_quote_response_with_allowlist(&fx.state, fx.request(), &fx.allowlist())
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("ownership proof expired"),
            "unexpected error: {err:#}"
        );
    }
}

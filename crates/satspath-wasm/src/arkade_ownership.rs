//! Automatic Arkade contract ownership challenge and verification bindings for WASM.

use satspath_core::crypto::{signed_profile_hash, verify_signed_profile};
use satspath_core::ownership::arkade::{
    arkade_contract_challenge_for_method, attach_arkade_contract_proof,
};
use satspath_core::ownership::ProofType;
use satspath_core::privacy::{canonical_identifier, validate_ascii_identifier};
use satspath_core::validation::validate_compressed_pubkey;
use satspath_core::{BitcoinNetwork, PaymentMethod, SignedPaymentProfile};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;

pub const DEFAULT_ARKADE_OWNERSHIP_TTL_SECS: i64 = 300;
pub const MAX_ARKADE_OWNERSHIP_TTL_SECS: i64 = 900;
const MAX_INPUT_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArkadeRail {
    Ark,
    Onchain,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeRequest {
    signed_profile: SignedPaymentProfile,
    expected_alias: String,
    expected_identity_pubkey: String,
    rail: ArkadeRail,
    wallet_address: String,
    wallet_signer_pubkey: String,
    operator_pubkey: String,
    sequence: u32,
    #[serde(default)]
    ttl_seconds: Option<i64>,
    #[cfg(test)]
    #[serde(default)]
    now: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachRequest {
    signed_profile: SignedPaymentProfile,
    expected_alias: String,
    expected_identity_pubkey: String,
    #[serde(default)]
    expected_profile_hash: Option<String>,
    rail: ArkadeRail,
    wallet_address: String,
    wallet_signer_pubkey: String,
    operator_pubkey: String,
    sequence: u32,
    verified_at: i64,
    expires_at: i64,
    signature: String,
    #[cfg(test)]
    #[serde(default)]
    now: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedChallenge {
    pub alias: String,
    pub identity_pubkey: String,
    pub profile_hash: String,
    pub rail: ArkadeRail,
    pub proof_type: ProofType,
    pub address: String,
    pub method_descriptor: String,
    pub wallet_signer_pubkey: String,
    pub operator_pubkey: String,
    pub sequence: u32,
    pub verified_at: i64,
    pub expires_at: i64,
    pub message: String,
    pub digest_hex: String,
}

fn resolve_trusted_now() -> Result<i64, String> {
    let now = crate::handoff::current_time();
    (now > 0)
        .then_some(now)
        .ok_or_else(|| "clock unavailable".into())
}

#[cfg(test)]
fn resolve_request_now(explicit: Option<i64>) -> Result<i64, String> {
    match explicit {
        Some(now) => (now > 0)
            .then_some(now)
            .ok_or_else(|| "clock unavailable".into()),
        None => resolve_trusted_now(),
    }
}

fn clean_str(v: &str, name: &str) -> Result<(), String> {
    if v.is_empty() || v.trim() != v || v.chars().any(char::is_control) {
        return Err(format!("invalid {name}"));
    }
    Ok(())
}

fn validate_and_select<'a>(
    signed: &'a SignedPaymentProfile,
    expected_alias: &str,
    expected_identity_pubkey: &str,
    expected_profile_hash: Option<&str>,
    rail: ArkadeRail,
    wallet_address: &str,
    now: i64,
) -> Result<(String, String, &'a PaymentMethod, ProofType, i64), String> {
    clean_str(expected_alias, "expected_alias")?;
    validate_ascii_identifier(expected_alias).map_err(|e| e.to_string())?;
    validate_compressed_pubkey(expected_identity_pubkey).map_err(|e| e.to_string())?;
    clean_str(wallet_address, "wallet_address")?;

    let p = &signed.profile;
    clean_str(&p.alias, "profile.alias")?;
    validate_ascii_identifier(&p.alias).map_err(|e| e.to_string())?;
    validate_compressed_pubkey(&p.identity_pubkey).map_err(|e| e.to_string())?;

    let alias = canonical_identifier(expected_alias);
    if alias != canonical_identifier(&p.alias)
        || !p
            .identity_pubkey
            .eq_ignore_ascii_case(expected_identity_pubkey)
    {
        return Err("signed profile does not match expected alias or identity pin".into());
    }
    if p.revoked {
        return Err("signed profile is revoked".into());
    }
    let profile_expires_at = p
        .expires_at
        .ok_or_else(|| "signed profile requires expires_at".to_string())?;
    if now >= profile_expires_at {
        return Err("signed profile is expired".into());
    }
    if p.updated_at > now {
        return Err("signed profile updated_at is in the future".into());
    }
    if !verify_signed_profile(signed).map_err(|e| e.to_string())? {
        return Err("signed profile signature verification failed".into());
    }
    let profile_hash = signed_profile_hash(signed).map_err(|e| e.to_string())?;
    if expected_profile_hash.is_some_and(|h| h != profile_hash) {
        return Err("signed profile hash mismatch".into());
    }

    let (method, proof_type, method_expires_at) = match rail {
        ArkadeRail::Ark => {
            let mut it = p.methods.iter().filter(|m| {
                matches!(m, PaymentMethod::Ark { opaque_uri: Some(a), .. } if a == wallet_address)
            });
            let m = it.next().ok_or("no matching mainnet Ark method")?;
            if it.next().is_some() {
                return Err("ambiguous Ark methods for wallet address".into());
            }
            let method_expires_at = match m {
                PaymentMethod::Ark { expires_at, .. } => *expires_at,
                _ => None,
            };
            if method_expires_at.is_some_and(|e| now >= e) {
                return Err("matched Ark method is expired".into());
            }
            (m, ProofType::ArkPubkeySignature, method_expires_at)
        }
        ArkadeRail::Onchain => {
            let mut it = p.methods.iter().filter(|m| {
                matches!(m, PaymentMethod::Onchain { address: Some(a), .. } if a == wallet_address)
            });
            let m = it.next().ok_or("no matching mainnet on-chain method")?;
            if it.next().is_some() {
                return Err("ambiguous on-chain methods for wallet address".into());
            }
            if !matches!(
                m,
                PaymentMethod::Onchain {
                    network: BitcoinNetwork::Mainnet,
                    silent_payment_pubkey: None,
                    ..
                }
            ) {
                return Err("matched on-chain method must be mainnet P2TR boarding".into());
            }
            (m, ProofType::OnchainAddressSignature, None)
        }
    };

    let descriptor = method.ownership_descriptor();
    if p.methods
        .iter()
        .filter(|candidate| candidate.ownership_descriptor() == descriptor)
        .count()
        != 1
    {
        return Err("ambiguous methods sharing ownership descriptor".into());
    }

    let max_expires_at =
        method_expires_at.map_or(profile_expires_at, |e| profile_expires_at.min(e));
    Ok((alias, profile_hash, method, proof_type, max_expires_at))
}

pub fn prepare_arkade_ownership_challenge_json(input_json: &str) -> Result<String, String> {
    if input_json.len() > MAX_INPUT_BYTES {
        return Err("input exceeds size limit".into());
    }
    let req: ChallengeRequest = serde_json::from_str(input_json).map_err(|e| e.to_string())?;
    #[cfg(test)]
    let now = resolve_request_now(req.now)?;
    #[cfg(not(test))]
    let now = resolve_trusted_now()?;
    let ttl = req.ttl_seconds.unwrap_or(DEFAULT_ARKADE_OWNERSHIP_TTL_SECS);
    if !(1..=MAX_ARKADE_OWNERSHIP_TTL_SECS).contains(&ttl) {
        return Err("ttl_seconds out of short TTL bounds".into());
    }
    let (alias, profile_hash, method, proof_type, max_expires_at) = validate_and_select(
        &req.signed_profile,
        &req.expected_alias,
        &req.expected_identity_pubkey,
        None,
        req.rail,
        &req.wallet_address,
        now,
    )?;
    let expires_at = now
        .checked_add(ttl)
        .ok_or("timestamp overflow")?
        .min(max_expires_at);
    let message = arkade_contract_challenge_for_method(
        method,
        &req.signed_profile.profile.identity_pubkey,
        &req.wallet_signer_pubkey,
        &req.operator_pubkey,
        req.sequence,
        now,
        expires_at,
    )
    .map_err(|e| e.to_string())?;
    let method_descriptor = method.ownership_descriptor();
    let digest_hex = hex::encode(Sha256::digest(message.as_bytes()));
    serde_json::to_string(&PreparedChallenge {
        alias,
        identity_pubkey: req.signed_profile.profile.identity_pubkey.clone(),
        profile_hash,
        rail: req.rail,
        proof_type,
        address: req.wallet_address,
        method_descriptor,
        wallet_signer_pubkey: req.wallet_signer_pubkey,
        operator_pubkey: req.operator_pubkey,
        sequence: req.sequence,
        verified_at: now,
        expires_at,
        message,
        digest_hex,
    })
    .map_err(|e| e.to_string())
}

pub fn attach_arkade_ownership_proof_json(input_json: &str) -> Result<String, String> {
    if input_json.len() > MAX_INPUT_BYTES {
        return Err("input exceeds size limit".into());
    }
    let req: AttachRequest = serde_json::from_str(input_json).map_err(|e| e.to_string())?;
    #[cfg(test)]
    let now = resolve_request_now(req.now)?;
    #[cfg(not(test))]
    let now = resolve_trusted_now()?;
    let ttl = req
        .expires_at
        .checked_sub(req.verified_at)
        .ok_or("timestamp overflow")?;
    if !(1..=MAX_ARKADE_OWNERSHIP_TTL_SECS).contains(&ttl) {
        return Err("proof TTL out of short TTL bounds".into());
    }
    let (_, _, method, proof_type, max_expires_at) = validate_and_select(
        &req.signed_profile,
        &req.expected_alias,
        &req.expected_identity_pubkey,
        req.expected_profile_hash.as_deref(),
        req.rail,
        &req.wallet_address,
        now,
    )?;
    if req.expires_at > max_expires_at {
        return Err("proof expires_at exceeds profile or method expiry".into());
    }
    let verification = attach_arkade_contract_proof(
        method,
        &req.signed_profile.profile.identity_pubkey,
        proof_type,
        &req.wallet_signer_pubkey,
        &req.operator_pubkey,
        req.sequence,
        &req.signature,
        req.verified_at,
        req.expires_at,
        now,
    )
    .map_err(|e| e.to_string())?;
    serde_json::to_string(&verification).map_err(|e| e.to_string())
}

#[wasm_bindgen]
pub fn prepare_arkade_ownership_challenge(input_json: &str) -> Result<String, JsValue> {
    prepare_arkade_ownership_challenge_json(input_json).map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
pub fn attach_arkade_ownership_proof(input_json: &str) -> Result<String, JsValue> {
    attach_arkade_ownership_proof_json(input_json).map_err(|e| JsValue::from_str(&e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bech32::ToBase32;
    use bitcoin::{Address, Network, XOnlyPublicKey};
    use satspath_core::crypto::{sign_message, sign_profile};
    use satspath_core::ownership::arkade::derive_default_vtxo_spend_info;
    use satspath_core::ownership::{MethodVerification, OwnershipProof, VerificationStatus};
    use satspath_core::PaymentProfile;
    use secp256k1::{PublicKey, SecretKey, SECP256K1};

    const NOW: i64 = 1_750_000_000;
    const SEQ: u32 = 144;

    fn key(seed: u8) -> (SecretKey, String, XOnlyPublicKey, String) {
        let sk = SecretKey::from_slice(&[seed; 32]).unwrap();
        let pk = PublicKey::from_secret_key(SECP256K1, &sk);
        let (x, _) = pk.x_only_public_key();
        (
            sk,
            hex::encode(pk.serialize()),
            x,
            hex::encode(x.serialize()),
        )
    }

    fn ark_addr(hrp: &str, op: XOnlyPublicKey, out: XOnlyPublicKey) -> String {
        let mut raw = Vec::with_capacity(65);
        raw.push(0);
        raw.extend_from_slice(&op.serialize());
        raw.extend_from_slice(&out.serialize());
        bech32::encode(hrp, raw.to_base32(), bech32::Variant::Bech32m).unwrap()
    }

    fn signed_fixture_at(
        id_sk: &SecretKey,
        id_pk: &str,
        methods: Vec<PaymentMethod>,
        updated_at: i64,
        expires_at: Option<i64>,
        revoked: bool,
    ) -> SignedPaymentProfile {
        sign_profile(
            PaymentProfile {
                alias: "alice@example.com".into(),
                identity_pubkey: id_pk.into(),
                methods,
                updated_at,
                expires_at,
                sequence: Some(1),
                preferences: vec![],
                nonce: Some("nonce".into()),
                rotation: None,
                method_verifications: vec![],
                hybrid_pubkey: None,
                pqc_required: false,
                revoked,
                recovery_policy: None,
                recovery: None,
            },
            id_sk,
        )
        .unwrap()
    }

    fn signed_fixture(
        id_sk: &SecretKey,
        id_pk: &str,
        methods: Vec<PaymentMethod>,
        expires_at: Option<i64>,
        revoked: bool,
    ) -> SignedPaymentProfile {
        signed_fixture_at(id_sk, id_pk, methods, NOW - 60, expires_at, revoked)
    }

    #[test]
    fn mainnet_ark_and_boarding_roundtrip() {
        let (id_sk, id_pk, _, _) = key(1);
        let (w_sk, _, w_x, w_hex) = key(2);
        let (_, _, op_x, op_hex) = key(3);
        let spend = derive_default_vtxo_spend_info(w_x, op_x, SEQ).unwrap();
        let out = spend.output_key().to_x_only_public_key();
        let ark = ark_addr("ark", op_x, out);
        let boarding = Address::p2tr_tweaked(spend.output_key(), Network::Bitcoin).to_string();
        let mut comp = [0u8; 33];
        comp[0] = 0x02;
        comp[1..].copy_from_slice(&out.serialize());
        let signed = signed_fixture(
            &id_sk,
            &id_pk,
            vec![
                PaymentMethod::Ark {
                    label: "Ark".into(),
                    server: "https://ark.example.com".into(),
                    pubkey: hex::encode(comp),
                    vtxo_pointer: None,
                    proof: None,
                    expires_at: Some(NOW + 3600),
                    opaque_uri: Some(ark.clone()),
                },
                PaymentMethod::Onchain {
                    label: "Boarding".into(),
                    network: BitcoinNetwork::Mainnet,
                    address: Some(boarding.clone()),
                    silent_payment_pubkey: None,
                    pubkey_hint: None,
                    descriptor_hint: None,
                    address_list: vec![],
                },
            ],
            Some(NOW + 3600),
            false,
        );

        for (rail, addr, expected_type) in [
            ("ark", ark, ProofType::ArkPubkeySignature),
            ("onchain", boarding, ProofType::OnchainAddressSignature),
        ] {
            let prep: PreparedChallenge = serde_json::from_str(
                &prepare_arkade_ownership_challenge_json(
                    &serde_json::json!({
                        "signed_profile": signed,
                        "expected_alias": "Alice@Example.com",
                        "expected_identity_pubkey": id_pk,
                        "rail": rail,
                        "wallet_address": addr,
                        "wallet_signer_pubkey": w_hex,
                        "operator_pubkey": op_hex,
                        "sequence": SEQ,
                        "ttl_seconds": 300,
                        "now": NOW
                    })
                    .to_string(),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(prep.alias, "alice@example.com");
            assert_eq!(
                prep.digest_hex,
                hex::encode(Sha256::digest(prep.message.as_bytes()))
            );
            let sig = sign_message(&prep.message, &w_sk);
            let verified: MethodVerification = serde_json::from_str(
                &attach_arkade_ownership_proof_json(
                    &serde_json::json!({
                        "signed_profile": signed,
                        "expected_alias": "alice@example.com",
                        "expected_identity_pubkey": id_pk,
                        "expected_profile_hash": prep.profile_hash,
                        "rail": rail,
                        "wallet_address": addr,
                        "wallet_signer_pubkey": w_hex,
                        "operator_pubkey": op_hex,
                        "sequence": SEQ,
                        "verified_at": prep.verified_at,
                        "expires_at": prep.expires_at,
                        "signature": sig,
                        "now": NOW + 5
                    })
                    .to_string(),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(verified.method_descriptor, prep.method_descriptor);
            assert!(matches!(
                verified.status,
                VerificationStatus::Verified {
                    proof_type,
                    proof: OwnershipProof::ArkadeContractSignature { signature, .. },
                    ..
                } if proof_type == expected_type && signature == sig
            ));
        }
    }

    #[test]
    fn rejects_pin_expiry_revocation_duplicates_and_ttl_violations() {
        let (id_sk, id_pk, _, _) = key(1);
        let (_, other_pk, _, _) = key(9);
        let (_, _, w_x, w_hex) = key(2);
        let (_, _, op_x, op_hex) = key(3);
        let spend = derive_default_vtxo_spend_info(w_x, op_x, SEQ).unwrap();
        let out = spend.output_key().to_x_only_public_key();
        let ark = ark_addr("ark", op_x, out);
        let mut comp = [0u8; 33];
        comp[0] = 0x02;
        comp[1..].copy_from_slice(&out.serialize());
        let method = PaymentMethod::Ark {
            label: "Ark".into(),
            server: "https://ark.example.com".into(),
            pubkey: hex::encode(comp),
            vtxo_pointer: None,
            proof: None,
            expires_at: None,
            opaque_uri: Some(ark.clone()),
        };
        let same_descriptor_other_uri = PaymentMethod::Ark {
            label: "Ark Secondary".into(),
            server: "https://ark.example.com".into(),
            pubkey: hex::encode(comp),
            vtxo_pointer: None,
            proof: None,
            expires_at: None,
            opaque_uri: None,
        };
        let ok = signed_fixture(&id_sk, &id_pk, vec![method.clone()], Some(NOW + 600), false);
        let missing_exp = signed_fixture(&id_sk, &id_pk, vec![method.clone()], None, false);
        let future_updated = signed_fixture_at(
            &id_sk,
            &id_pk,
            vec![method.clone()],
            NOW + 1,
            Some(NOW + 600),
            false,
        );
        let rev = signed_fixture(&id_sk, &id_pk, vec![method.clone()], Some(NOW + 600), true);
        let exp = signed_fixture(&id_sk, &id_pk, vec![method.clone()], Some(NOW), false);
        let dup = signed_fixture(
            &id_sk,
            &id_pk,
            vec![method.clone(), method.clone()],
            Some(NOW + 600),
            false,
        );
        let dup_desc = signed_fixture(
            &id_sk,
            &id_pk,
            vec![method, same_descriptor_other_uri],
            Some(NOW + 600),
            false,
        );

        for (signed, alias, pin, ttl) in [
            (&ok, "bob@example.com", id_pk.as_str(), 300),
            (&ok, "alice@example.com", other_pk.as_str(), 300),
            (&ok, "alice@example.com", id_pk.as_str(), 901),
            (&missing_exp, "alice@example.com", id_pk.as_str(), 300),
            (&future_updated, "alice@example.com", id_pk.as_str(), 300),
            (&rev, "alice@example.com", id_pk.as_str(), 300),
            (&exp, "alice@example.com", id_pk.as_str(), 300),
            (&dup, "alice@example.com", id_pk.as_str(), 300),
            (&dup_desc, "alice@example.com", id_pk.as_str(), 300),
        ] {
            assert!(prepare_arkade_ownership_challenge_json(
                &serde_json::json!({
                    "signed_profile": signed,
                    "expected_alias": alias,
                    "expected_identity_pubkey": pin,
                    "rail": "ark",
                    "wallet_address": ark,
                    "wallet_signer_pubkey": w_hex,
                    "operator_pubkey": op_hex,
                    "sequence": SEQ,
                    "ttl_seconds": ttl,
                    "now": NOW
                })
                .to_string(),
            )
            .is_err());
        }
    }

    #[test]
    fn caps_proof_expiry_and_rejects_attach_past_profile_or_method_expiry() {
        let (id_sk, id_pk, _, _) = key(1);
        let (w_sk, _, w_x, w_hex) = key(2);
        let (_, _, op_x, op_hex) = key(3);
        let spend = derive_default_vtxo_spend_info(w_x, op_x, SEQ).unwrap();
        let out = spend.output_key().to_x_only_public_key();
        let ark = ark_addr("ark", op_x, out);
        let mut comp = [0u8; 33];
        comp[0] = 0x02;
        comp[1..].copy_from_slice(&out.serialize());

        let method_long = PaymentMethod::Ark {
            label: "Ark".into(),
            server: "https://ark.example.com".into(),
            pubkey: hex::encode(comp),
            vtxo_pointer: None,
            proof: None,
            expires_at: Some(NOW + 3600),
            opaque_uri: Some(ark.clone()),
        };
        let profile_short = signed_fixture(
            &id_sk,
            &id_pk,
            vec![method_long.clone()],
            Some(NOW + 120),
            false,
        );
        let prep_profile_cap: PreparedChallenge = serde_json::from_str(
            &prepare_arkade_ownership_challenge_json(
                &serde_json::json!({
                    "signed_profile": profile_short,
                    "expected_alias": "alice@example.com",
                    "expected_identity_pubkey": id_pk,
                    "rail": "ark",
                    "wallet_address": ark,
                    "wallet_signer_pubkey": w_hex,
                    "operator_pubkey": op_hex,
                    "sequence": SEQ,
                    "ttl_seconds": 300,
                    "now": NOW
                })
                .to_string(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(prep_profile_cap.expires_at, NOW + 120);
        let sig_profile_cap = sign_message(&prep_profile_cap.message, &w_sk);
        assert!(attach_arkade_ownership_proof_json(
            &serde_json::json!({
                "signed_profile": profile_short,
                "expected_alias": "alice@example.com",
                "expected_identity_pubkey": id_pk,
                "expected_profile_hash": prep_profile_cap.profile_hash,
                "rail": "ark",
                "wallet_address": ark,
                "wallet_signer_pubkey": w_hex,
                "operator_pubkey": op_hex,
                "sequence": SEQ,
                "verified_at": prep_profile_cap.verified_at,
                "expires_at": prep_profile_cap.expires_at,
                "signature": sig_profile_cap,
                "now": NOW + 5
            })
            .to_string(),
        )
        .is_ok());

        let method_short = PaymentMethod::Ark {
            label: "Ark".into(),
            server: "https://ark.example.com".into(),
            pubkey: hex::encode(comp),
            vtxo_pointer: None,
            proof: None,
            expires_at: Some(NOW + 90),
            opaque_uri: Some(ark.clone()),
        };
        let profile_long = signed_fixture(
            &id_sk,
            &id_pk,
            vec![method_short.clone()],
            Some(NOW + 3600),
            false,
        );
        let prep_method_cap: PreparedChallenge = serde_json::from_str(
            &prepare_arkade_ownership_challenge_json(
                &serde_json::json!({
                    "signed_profile": profile_long,
                    "expected_alias": "alice@example.com",
                    "expected_identity_pubkey": id_pk,
                    "rail": "ark",
                    "wallet_address": ark,
                    "wallet_signer_pubkey": w_hex,
                    "operator_pubkey": op_hex,
                    "sequence": SEQ,
                    "ttl_seconds": 300,
                    "now": NOW
                })
                .to_string(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(prep_method_cap.expires_at, NOW + 90);
        let sig_method_cap = sign_message(&prep_method_cap.message, &w_sk);
        assert!(attach_arkade_ownership_proof_json(
            &serde_json::json!({
                "signed_profile": profile_long,
                "expected_alias": "alice@example.com",
                "expected_identity_pubkey": id_pk,
                "expected_profile_hash": prep_method_cap.profile_hash,
                "rail": "ark",
                "wallet_address": ark,
                "wallet_signer_pubkey": w_hex,
                "operator_pubkey": op_hex,
                "sequence": SEQ,
                "verified_at": prep_method_cap.verified_at,
                "expires_at": prep_method_cap.expires_at,
                "signature": sig_method_cap,
                "now": NOW + 5
            })
            .to_string(),
        )
        .is_ok());

        let over_profile_exp = NOW + 121;
        let msg_over_profile = arkade_contract_challenge_for_method(
            &method_long,
            &id_pk,
            &w_hex,
            &op_hex,
            SEQ,
            NOW,
            over_profile_exp,
        )
        .unwrap();
        let sig_over_profile = sign_message(&msg_over_profile, &w_sk);
        assert!(attach_arkade_ownership_proof_json(
            &serde_json::json!({
                "signed_profile": profile_short,
                "expected_alias": "alice@example.com",
                "expected_identity_pubkey": id_pk,
                "rail": "ark",
                "wallet_address": ark,
                "wallet_signer_pubkey": w_hex,
                "operator_pubkey": op_hex,
                "sequence": SEQ,
                "verified_at": NOW,
                "expires_at": over_profile_exp,
                "signature": sig_over_profile,
                "now": NOW + 5
            })
            .to_string(),
        )
        .is_err());

        let over_method_exp = NOW + 91;
        let msg_over_method = arkade_contract_challenge_for_method(
            &method_short,
            &id_pk,
            &w_hex,
            &op_hex,
            SEQ,
            NOW,
            over_method_exp,
        )
        .unwrap();
        let sig_over_method = sign_message(&msg_over_method, &w_sk);
        assert!(attach_arkade_ownership_proof_json(
            &serde_json::json!({
                "signed_profile": profile_long,
                "expected_alias": "alice@example.com",
                "expected_identity_pubkey": id_pk,
                "rail": "ark",
                "wallet_address": ark,
                "wallet_signer_pubkey": w_hex,
                "operator_pubkey": op_hex,
                "sequence": SEQ,
                "verified_at": NOW,
                "expires_at": over_method_exp,
                "signature": sig_over_method,
                "now": NOW + 5
            })
            .to_string(),
        )
        .is_err());

        assert!(resolve_trusted_now().unwrap() > 0);
    }
}

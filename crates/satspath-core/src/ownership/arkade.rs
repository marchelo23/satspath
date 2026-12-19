//! Defensive Arkade contract ownership interoperability.
//!
//! Verifies Schnorr signatures produced by an Arkade wallet signer key over a
//! domain-separated ownership challenge and binds that signer key to the exact
//! two-leaf Arkade `DefaultVtxo.Script` (also used for Arkade boarding outputs):
//!
//! * Internal key: standard BIP-341 unspendable NUMS point `H`
//! * Depth 1 collaborative leaf: `<wallet> OP_CHECKSIGVERIFY <operator> OP_CHECKSIG`
//! * Depth 1 unilateral-exit leaf: `<BIP68 sequence> OP_CSV OP_DROP <wallet> OP_CHECKSIG`
//!
//! Only public material (x-only public keys, BIP-68 sequence, address, challenge
//! message, and Schnorr signature) is handled here — never wallet spend keys or
//! live wallet data.

use bitcoin::opcodes::all::{OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CSV, OP_DROP};
use bitcoin::script::Builder as ScriptBuilder;
use bitcoin::taproot::{TaprootBuilder, TaprootSpendInfo};
use bitcoin::{Address, Network, ScriptBuf, Sequence, XOnlyPublicKey};

use crate::crypto::verify_message_signature;
use crate::errors::{Result, SatsPathError};
use crate::ownership::{
    verify_method_verification, MethodVerification, OwnershipProof, ProofType, VerificationStatus,
};
use crate::pointer::BitcoinNetwork;
use crate::profile::PaymentMethod;
use crate::validation::{assert_no_private_material, validate_compressed_pubkey};

/// Current version embedded in Arkade contract ownership challenges.
pub const ARKADE_CONTRACT_CHALLENGE_VERSION: u8 = 1;

/// Maximum permitted lifetime (`expires_at - verified_at`) for an Arkade
/// contract ownership proof: 24 hours.
pub const MAX_ARKADE_PROOF_TTL_SECS: i64 = 24 * 60 * 60;

/// Standard BIP-341 unspendable NUMS internal key `H`:
/// `50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`.
pub const BIP341_NUMS_INTERNAL_KEY_BYTES: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

const BIP68_DISABLE_FLAG: u32 = 1 << 31;
const BIP68_TYPE_FLAG: u32 = 1 << 22;
const BIP68_VALUE_MASK: u32 = 0x0000_ffff;
const BIP68_CANONICAL_MASK: u32 = BIP68_TYPE_FLAG | BIP68_VALUE_MASK;

/// Return the standard BIP-341 unspendable NUMS internal key.
pub fn bip341_nums_internal_key() -> XOnlyPublicKey {
    XOnlyPublicKey::from_slice(&BIP341_NUMS_INTERNAL_KEY_BYTES)
        .expect("standard BIP-341 NUMS internal key is a valid x-only secp256k1 point")
}

/// Validate a canonical, enabled, non-zero BIP-68 relative locktime sequence.
///
/// Rejects:
/// - disabled relative locktimes (bit 31 set),
/// - non-canonical encodings (any reserved bits outside bit 22 and bits 0..=15 set),
/// - zero delays (both `0` blocks and `0x0040_0000` zero 512-second intervals).
pub fn validate_bip68_sequence(sequence: u32) -> Result<Sequence> {
    if sequence & BIP68_DISABLE_FLAG != 0 {
        return Err(SatsPathError::OwnershipProofInvalid(
            "Arkade BIP-68 sequence has disable flag set".into(),
        ));
    }
    if sequence & !BIP68_CANONICAL_MASK != 0 {
        return Err(SatsPathError::OwnershipProofInvalid(
            "Arkade BIP-68 sequence has non-canonical bits set".into(),
        ));
    }
    if sequence & BIP68_VALUE_MASK == 0 {
        return Err(SatsPathError::OwnershipProofInvalid(
            "Arkade BIP-68 sequence delay must be non-zero".into(),
        ));
    }

    let seq = Sequence::from_consensus(sequence);
    let lock_time = seq.to_relative_lock_time().ok_or_else(|| {
        SatsPathError::OwnershipProofInvalid("Arkade BIP-68 sequence is disabled".into())
    })?;
    if lock_time.to_consensus_u32() != sequence {
        return Err(SatsPathError::OwnershipProofInvalid(
            "Arkade BIP-68 sequence is not canonical".into(),
        ));
    }
    Ok(seq)
}

/// Parse a canonical 32-byte lowercase hex x-only secp256k1 public key.
pub fn parse_xonly_pubkey(pubkey_hex: &str, field_name: &str) -> Result<XOnlyPublicKey> {
    if pubkey_hex.is_empty() {
        return Err(SatsPathError::OwnershipProofInvalid(format!(
            "missing {field_name}"
        )));
    }
    if pubkey_hex.len() != 64 || pubkey_hex != pubkey_hex.to_ascii_lowercase() {
        return Err(SatsPathError::OwnershipProofInvalid(format!(
            "{field_name} must be a 32-byte canonical lowercase hex x-only public key"
        )));
    }
    let bytes = hex::decode(pubkey_hex)
        .map_err(|e| SatsPathError::OwnershipProofInvalid(format!("{field_name} hex: {e}")))?;
    XOnlyPublicKey::from_slice(&bytes)
        .map_err(|e| SatsPathError::OwnershipProofInvalid(format!("{field_name} point: {e}")))
}

/// Build the Arkade `DefaultVtxo.Script` collaborative leaf:
/// `<wallet> OP_CHECKSIGVERIFY <operator> OP_CHECKSIG`.
pub fn default_vtxo_collab_script(
    wallet_signer: XOnlyPublicKey,
    operator: XOnlyPublicKey,
) -> ScriptBuf {
    ScriptBuilder::new()
        .push_x_only_key(&wallet_signer)
        .push_opcode(OP_CHECKSIGVERIFY)
        .push_x_only_key(&operator)
        .push_opcode(OP_CHECKSIG)
        .into_script()
}

/// Build the Arkade `DefaultVtxo.Script` unilateral-exit leaf:
/// `<BIP68 sequence> OP_CSV OP_DROP <wallet> OP_CHECKSIG`.
pub fn default_vtxo_exit_script(wallet_signer: XOnlyPublicKey, sequence: Sequence) -> ScriptBuf {
    ScriptBuilder::new()
        .push_sequence(sequence)
        .push_opcode(OP_CSV)
        .push_opcode(OP_DROP)
        .push_x_only_key(&wallet_signer)
        .push_opcode(OP_CHECKSIG)
        .into_script()
}

/// Reconstruct the exact Arkade two-leaf `DefaultVtxo.Script` (also used for
/// boarding) Taproot spend info using `TaprootBuilder` with the standard
/// BIP-341 NUMS internal key and two depth-1 Tapscript leaves.
pub fn derive_default_vtxo_spend_info(
    wallet_signer: XOnlyPublicKey,
    operator: XOnlyPublicKey,
    sequence: u32,
) -> Result<TaprootSpendInfo> {
    if wallet_signer == operator {
        return Err(SatsPathError::OwnershipProofInvalid(
            "Arkade wallet signer key and operator key must be distinct".into(),
        ));
    }
    let nums = bip341_nums_internal_key();
    if wallet_signer == nums || operator == nums {
        return Err(SatsPathError::OwnershipProofInvalid(
            "Arkade contract keys must not equal the BIP-341 NUMS internal key".into(),
        ));
    }

    let seq = validate_bip68_sequence(sequence)?;
    let collab_leaf = default_vtxo_collab_script(wallet_signer, operator);
    let exit_leaf = default_vtxo_exit_script(wallet_signer, seq);

    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    TaprootBuilder::new()
        .add_leaf(1, collab_leaf)
        .map_err(|e| {
            SatsPathError::OwnershipProofInvalid(format!(
                "failed to add Arkade collaborative leaf: {e}"
            ))
        })?
        .add_leaf(1, exit_leaf)
        .map_err(|e| {
            SatsPathError::OwnershipProofInvalid(format!("failed to add Arkade exit leaf: {e}"))
        })?
        .finalize(&secp, nums)
        .map_err(|_| {
            SatsPathError::OwnershipProofInvalid("failed to finalize Arkade Taproot tree".into())
        })
}

/// Validate mandatory expiry bounds for an Arkade contract proof:
/// `expires_at` must be present, strictly after `verified_at`, and at most
/// 24 hours (`MAX_ARKADE_PROOF_TTL_SECS`) after `verified_at`.
pub fn validate_arkade_contract_window(verified_at: i64, expires_at: Option<i64>) -> Result<i64> {
    let exp = expires_at.ok_or_else(|| {
        SatsPathError::OwnershipProofInvalid(
            "Arkade contract ownership proof requires expires_at".into(),
        )
    })?;
    let ttl = exp.checked_sub(verified_at).ok_or_else(|| {
        SatsPathError::OwnershipProofInvalid("Arkade contract proof timestamp overflow".into())
    })?;
    if ttl <= 0 {
        return Err(SatsPathError::OwnershipProofInvalid(
            "expires_at must be after verified_at".into(),
        ));
    }
    if ttl > MAX_ARKADE_PROOF_TTL_SECS {
        return Err(SatsPathError::OwnershipProofInvalid(format!(
            "Arkade contract proof expiry exceeds maximum 24h window ({MAX_ARKADE_PROOF_TTL_SECS}s)"
        )));
    }
    Ok(exp)
}

/// Validate mandatory expiry bounds and reject future (`verified_at > now`) or
/// expired (`now >= expires_at`) proofs.
pub fn check_arkade_contract_time(
    verified_at: i64,
    expires_at: Option<i64>,
    now: i64,
) -> Result<i64> {
    let exp = validate_arkade_contract_window(verified_at, expires_at)?;
    if now >= exp {
        return Err(SatsPathError::OwnershipProofExpired);
    }
    if verified_at > now {
        return Err(SatsPathError::OwnershipProofInvalid(
            "Arkade contract proof verified_at is in the future".into(),
        ));
    }
    Ok(exp)
}

fn validate_challenge_field(value: &str, field_name: &str) -> Result<()> {
    if value.is_empty() {
        return Err(SatsPathError::OwnershipProofInvalid(format!(
            "missing {field_name}"
        )));
    }
    if value.trim() != value || value.chars().any(char::is_control) {
        return Err(SatsPathError::OwnershipProofInvalid(format!(
            "{field_name} contains disallowed whitespace or control characters"
        )));
    }
    assert_no_private_material(value)?;
    Ok(())
}

fn validate_schnorr_signature_hex(signature_hex: &str) -> Result<()> {
    if signature_hex.is_empty() {
        return Err(SatsPathError::OwnershipProofInvalid(
            "missing signature".into(),
        ));
    }
    let bytes = hex::decode(signature_hex)
        .map_err(|e| SatsPathError::OwnershipProofInvalid(format!("signature hex: {e}")))?;
    if bytes.len() != 64 {
        return Err(SatsPathError::OwnershipProofInvalid(
            "Arkade contract signature must be a 64-byte Schnorr signature".into(),
        ));
    }
    secp256k1::schnorr::Signature::from_slice(&bytes).map_err(|e| {
        SatsPathError::OwnershipProofInvalid(format!("invalid Schnorr signature: {e}"))
    })?;
    Ok(())
}

/// Build the domain-separated signing challenge for an Arkade `DefaultVtxo.Script`
/// (or boarding) ownership proof.
///
/// Binds version, identity, method descriptor, full address, x-only wallet
/// signer public key, x-only operator public key, canonical BIP-68 sequence,
/// `verified_at`, and mandatory `expires_at` (strictly after `verified_at`,
/// max 24 hours).
#[allow(clippy::too_many_arguments)]
pub fn arkade_contract_challenge_message(
    identity_pubkey: &str,
    method_descriptor: &str,
    full_address: &str,
    wallet_signer_pubkey: &str,
    operator_pubkey: &str,
    sequence: u32,
    verified_at: i64,
    expires_at: i64,
) -> Result<String> {
    validate_challenge_field(identity_pubkey, "identity_pubkey")?;
    validate_compressed_pubkey(identity_pubkey)?;
    validate_challenge_field(method_descriptor, "method_descriptor")?;
    validate_challenge_field(full_address, "full_address")?;

    let wallet_signer = parse_xonly_pubkey(wallet_signer_pubkey, "wallet_signer_pubkey")?;
    let operator = parse_xonly_pubkey(operator_pubkey, "operator_pubkey")?;
    let _ = derive_default_vtxo_spend_info(wallet_signer, operator, sequence)?;
    let _ = validate_arkade_contract_window(verified_at, Some(expires_at))?;

    Ok(format!(
        "SatsPath Arkade Contract Ownership Proof v{ARKADE_CONTRACT_CHALLENGE_VERSION}\n\
         version={ARKADE_CONTRACT_CHALLENGE_VERSION}\n\
         identity={identity_pubkey}\n\
         method={method_descriptor}\n\
         address={full_address}\n\
         signer={wallet_signer_pubkey}\n\
         operator={operator_pubkey}\n\
         sequence={sequence}\n\
         verified_at={verified_at}\n\
         expires_at={expires_at}"
    ))
}

fn match_ark_method_contract<'a>(
    method: &'a PaymentMethod,
    operator: XOnlyPublicKey,
    spend_info: &TaprootSpendInfo,
) -> Result<&'a str> {
    let PaymentMethod::Ark {
        pubkey: method_pubkey,
        opaque_uri,
        ..
    } = method
    else {
        return Err(SatsPathError::OwnershipProofInvalid(
            "ArkPubkeySignature applied to a non-Ark method".into(),
        ));
    };

    let ark_addr = opaque_uri.as_deref().ok_or_else(|| {
        SatsPathError::OwnershipProofInvalid(
            "Arkade contract proof requires a mainnet Ark address on the Ark method".into(),
        )
    })?;
    if ark_addr.is_empty() {
        return Err(SatsPathError::OwnershipProofInvalid(
            "missing Ark address".into(),
        ));
    }

    let (is_mainnet, addr_operator, addr_output) = satspath_handoff::ark_address(ark_addr)
        .map_err(|e| SatsPathError::OwnershipProofInvalid(format!("invalid Ark address: {e}")))?;
    if !is_mainnet {
        return Err(SatsPathError::OwnershipProofInvalid(
            "Arkade contract proof requires a mainnet Ark address".into(),
        ));
    }
    if addr_operator != operator {
        return Err(SatsPathError::OwnershipProofInvalid(
            "Ark address operator key does not match proof operator".into(),
        ));
    }

    let reconstructed_output = spend_info.output_key().to_x_only_public_key();
    if addr_output != reconstructed_output {
        return Err(SatsPathError::OwnershipProofInvalid(
            "reconstructed Arkade Taproot output key does not match Ark address".into(),
        ));
    }

    if method_pubkey.is_empty() {
        return Err(SatsPathError::OwnershipProofInvalid(
            "Ark method missing pubkey".into(),
        ));
    }
    validate_compressed_pubkey(method_pubkey)?;
    let method_pubkey_bytes =
        hex::decode(method_pubkey).map_err(|e| SatsPathError::InvalidPublicKey(e.to_string()))?;
    let method_xonly = secp256k1::PublicKey::from_slice(&method_pubkey_bytes)
        .map_err(|e| SatsPathError::InvalidPublicKey(e.to_string()))?
        .x_only_public_key()
        .0;
    if method_xonly != reconstructed_output {
        return Err(SatsPathError::OwnershipProofInvalid(
            "reconstructed Arkade Taproot output key does not match Ark method pubkey".into(),
        ));
    }

    Ok(ark_addr)
}

fn match_onchain_boarding_contract<'a>(
    method: &'a PaymentMethod,
    spend_info: &TaprootSpendInfo,
) -> Result<&'a str> {
    let PaymentMethod::Onchain {
        network,
        address,
        silent_payment_pubkey,
        ..
    } = method
    else {
        return Err(SatsPathError::OwnershipProofInvalid(
            "OnchainAddressSignature applied to a non-onchain method".into(),
        ));
    };

    if silent_payment_pubkey.is_some() {
        return Err(SatsPathError::OwnershipProofInvalid(
            "Arkade contract proof is unsupported for silent payment methods".into(),
        ));
    }
    if *network != BitcoinNetwork::Mainnet {
        return Err(SatsPathError::OwnershipProofInvalid(
            "Arkade boarding contract proof requires Bitcoin mainnet".into(),
        ));
    }

    let addr_str = address.as_deref().ok_or_else(|| {
        SatsPathError::OwnershipProofInvalid(
            "Arkade boarding contract proof requires an on-chain P2TR address".into(),
        )
    })?;
    if addr_str.is_empty() {
        return Err(SatsPathError::OwnershipProofInvalid(
            "missing on-chain address".into(),
        ));
    }
    if addr_str.starts_with("sp1") || addr_str.starts_with("tsp1") {
        return Err(SatsPathError::OwnershipProofInvalid(
            "Arkade contract proof is unsupported for silent payment addresses".into(),
        ));
    }

    let expected_address =
        Address::p2tr_tweaked(spend_info.output_key(), Network::Bitcoin).to_string();
    if addr_str != expected_address {
        return Err(SatsPathError::OwnershipProofInvalid(
            "reconstructed Arkade Taproot output does not match mainnet P2TR address".into(),
        ));
    }

    Ok(addr_str)
}

/// Build the domain-separated Arkade contract signing challenge for a specific
/// mainnet Ark or mainnet P2TR boarding `PaymentMethod`, after confirming the
/// reconstructed two-leaf contract matches the method.
#[allow(clippy::too_many_arguments)]
pub fn arkade_contract_challenge_for_method(
    method: &PaymentMethod,
    identity_pubkey: &str,
    wallet_signer_pubkey: &str,
    operator_pubkey: &str,
    sequence: u32,
    verified_at: i64,
    expires_at: i64,
) -> Result<String> {
    let wallet_signer = parse_xonly_pubkey(wallet_signer_pubkey, "wallet_signer_pubkey")?;
    let operator = parse_xonly_pubkey(operator_pubkey, "operator_pubkey")?;
    let spend_info = derive_default_vtxo_spend_info(wallet_signer, operator, sequence)?;

    let full_address = match method {
        PaymentMethod::Ark { .. } => match_ark_method_contract(method, operator, &spend_info)?,
        PaymentMethod::Onchain { .. } => match_onchain_boarding_contract(method, &spend_info)?,
        _ => {
            return Err(SatsPathError::OwnershipProofUnsupported(
                "Arkade contract challenge only supports Ark and on-chain P2TR boarding methods"
                    .into(),
            ));
        }
    };

    let descriptor = method.ownership_descriptor();
    arkade_contract_challenge_message(
        identity_pubkey,
        &descriptor,
        full_address,
        wallet_signer_pubkey,
        operator_pubkey,
        sequence,
        verified_at,
        expires_at,
    )
}

/// Build a verified [`MethodVerification`] from externally produced public
/// Arkade contract signature material. Never handles spend keys.
///
/// Re-verifies the resulting attestation at `now` before returning so invalid,
/// future, expired, or mismatched proofs are rejected up front.
#[allow(clippy::too_many_arguments)]
pub fn attach_arkade_contract_proof(
    method: &PaymentMethod,
    identity_pubkey: &str,
    proof_type: ProofType,
    wallet_signer_pubkey: &str,
    operator_pubkey: &str,
    sequence: u32,
    signature_hex: &str,
    verified_at: i64,
    expires_at: i64,
    now: i64,
) -> Result<MethodVerification> {
    if !matches!(
        proof_type,
        ProofType::ArkPubkeySignature | ProofType::OnchainAddressSignature
    ) {
        return Err(SatsPathError::OwnershipProofUnsupported(
            "attach_arkade_contract_proof only supports ArkPubkeySignature and OnchainAddressSignature"
                .into(),
        ));
    }

    let message = arkade_contract_challenge_for_method(
        method,
        identity_pubkey,
        wallet_signer_pubkey,
        operator_pubkey,
        sequence,
        verified_at,
        expires_at,
    )?;
    let verification = MethodVerification {
        method_descriptor: method.ownership_descriptor(),
        status: VerificationStatus::Verified {
            proof_type,
            verified_at,
            expires_at: Some(expires_at),
            proof: OwnershipProof::ArkadeContractSignature {
                wallet_signer_pubkey: wallet_signer_pubkey.to_string(),
                operator_pubkey: operator_pubkey.to_string(),
                sequence,
                signature: signature_hex.to_string(),
                message,
            },
        },
    };
    verify_method_verification(method, identity_pubkey, &verification, now, None)?;
    Ok(verification)
}

/// Structural validation for [`OwnershipProof::ArkadeContractSignature`].
pub(crate) fn validate_arkade_contract_proof(proof: &OwnershipProof) -> Result<()> {
    let OwnershipProof::ArkadeContractSignature {
        wallet_signer_pubkey,
        operator_pubkey,
        sequence,
        signature,
        message,
    } = proof
    else {
        return Err(SatsPathError::OwnershipProofInvalid(
            "expected an ArkadeContractSignature proof".into(),
        ));
    };

    if message.trim().is_empty() {
        return Err(SatsPathError::OwnershipProofInvalid(
            "missing Arkade contract challenge message".into(),
        ));
    }
    assert_no_private_material(message)?;

    let wallet_signer = parse_xonly_pubkey(wallet_signer_pubkey, "wallet_signer_pubkey")?;
    let operator = parse_xonly_pubkey(operator_pubkey, "operator_pubkey")?;
    let _ = derive_default_vtxo_spend_info(wallet_signer, operator, *sequence)?;
    validate_schnorr_signature_hex(signature)?;
    Ok(())
}

/// Structural status validation for [`OwnershipProof::ArkadeContractSignature`].
pub(crate) fn validate_arkade_contract_status(
    proof_type: ProofType,
    verified_at: i64,
    expires_at: Option<i64>,
) -> Result<()> {
    if !matches!(
        proof_type,
        ProofType::ArkPubkeySignature | ProofType::OnchainAddressSignature
    ) {
        return Err(SatsPathError::OwnershipProofInvalid(
            "ArkadeContractSignature requires ProofType::ArkPubkeySignature or ProofType::OnchainAddressSignature"
                .into(),
        ));
    }
    let _ = validate_arkade_contract_window(verified_at, expires_at)?;
    Ok(())
}

fn verify_contract_common(
    method: &PaymentMethod,
    identity_pubkey: &str,
    verified_at: i64,
    expires_at: Option<i64>,
    now: i64,
    proof: &OwnershipProof,
    is_ark_rail: bool,
) -> Result<()> {
    let OwnershipProof::ArkadeContractSignature {
        wallet_signer_pubkey,
        operator_pubkey,
        sequence,
        signature,
        message,
    } = proof
    else {
        return Err(SatsPathError::OwnershipProofInvalid(
            "expected an ArkadeContractSignature proof".into(),
        ));
    };

    let exp = check_arkade_contract_time(verified_at, expires_at, now)?;
    validate_arkade_contract_proof(proof)?;

    let wallet_signer = parse_xonly_pubkey(wallet_signer_pubkey, "wallet_signer_pubkey")?;
    let operator = parse_xonly_pubkey(operator_pubkey, "operator_pubkey")?;
    let spend_info = derive_default_vtxo_spend_info(wallet_signer, operator, *sequence)?;

    let full_address = if is_ark_rail {
        match_ark_method_contract(method, operator, &spend_info)?
    } else {
        match_onchain_boarding_contract(method, &spend_info)?
    };

    let descriptor = method.ownership_descriptor();
    let expected_challenge = arkade_contract_challenge_message(
        identity_pubkey,
        &descriptor,
        full_address,
        wallet_signer_pubkey,
        operator_pubkey,
        *sequence,
        verified_at,
        exp,
    )?;
    if message != &expected_challenge {
        return Err(SatsPathError::OwnershipProofInvalid(
            "signed message does not match the expected Arkade contract challenge".into(),
        ));
    }

    if !verify_message_signature(message, signature, wallet_signer_pubkey)? {
        return Err(SatsPathError::OwnershipProofInvalid(
            "Arkade contract signature does not verify".into(),
        ));
    }
    Ok(())
}

/// Verify an [`OwnershipProof::ArkadeContractSignature`] dispatched under
/// [`ProofType::ArkPubkeySignature`].
pub(crate) fn verify_ark_arkade_contract_proof(
    method: &PaymentMethod,
    identity_pubkey: &str,
    verified_at: i64,
    expires_at: Option<i64>,
    now: i64,
    proof: &OwnershipProof,
) -> Result<()> {
    verify_contract_common(
        method,
        identity_pubkey,
        verified_at,
        expires_at,
        now,
        proof,
        true,
    )
}

/// Verify an [`OwnershipProof::ArkadeContractSignature`] dispatched under
/// [`ProofType::OnchainAddressSignature`] (mainnet P2TR boarding address).
pub(crate) fn verify_onchain_arkade_contract_proof(
    method: &PaymentMethod,
    identity_pubkey: &str,
    verified_at: i64,
    expires_at: Option<i64>,
    now: i64,
    proof: &OwnershipProof,
) -> Result<()> {
    verify_contract_common(
        method,
        identity_pubkey,
        verified_at,
        expires_at,
        now,
        proof,
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sign_message;
    use crate::ownership::{
        evaluate_method_trust, ownership_challenge_message, validate_method_verification,
        validate_ownership_proof, MethodTrust, TrustTier,
    };
    use bech32::ToBase32;
    use secp256k1::{PublicKey, Secp256k1, SecretKey};

    const NOW: i64 = 1_750_000_000;
    const EXPIRY: i64 = NOW + 3_600;
    const BLOCK_DELAY_144: u32 = 144;
    const TIME_DELAY_1_UNIT: u32 = 0x0040_0001;

    /// Deterministic synthetic key fixture for unit tests only.
    struct FixtureKey {
        secret: SecretKey,
        compressed_hex: String,
        xonly: XOnlyPublicKey,
        xonly_hex: String,
    }

    fn fixture_key(seed_byte: u8) -> FixtureKey {
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[seed_byte; 32]).unwrap();
        let pubkey = PublicKey::from_secret_key(&secp, &secret);
        let (xonly, _) = pubkey.x_only_public_key();
        FixtureKey {
            secret,
            compressed_hex: hex::encode(pubkey.serialize()),
            xonly,
            xonly_hex: hex::encode(xonly.serialize()),
        }
    }

    fn compressed_from_xonly(xonly: XOnlyPublicKey, odd_parity: bool) -> String {
        let mut bytes = [0u8; 33];
        bytes[0] = if odd_parity { 0x03 } else { 0x02 };
        bytes[1..].copy_from_slice(&xonly.serialize());
        hex::encode(bytes)
    }

    fn encode_ark_address(
        hrp: &str,
        version: u8,
        operator: XOnlyPublicKey,
        output: XOnlyPublicKey,
    ) -> String {
        let mut bytes = Vec::with_capacity(65);
        bytes.push(version);
        bytes.extend_from_slice(&operator.serialize());
        bytes.extend_from_slice(&output.serialize());
        bech32::encode(hrp, bytes.to_base32(), bech32::Variant::Bech32m).unwrap()
    }

    fn synthetic_silent_payment_address(key: &FixtureKey) -> String {
        let pk = hex::decode(&key.compressed_hex).unwrap();
        let mut payload = vec![bech32::u5::try_from_u8(0).unwrap()];
        payload.extend([pk.clone(), pk].concat().to_base32());
        bech32::encode("sp", payload, bech32::Variant::Bech32m).unwrap()
    }

    fn ark_fixture_method(
        wallet: &FixtureKey,
        operator: &FixtureKey,
        sequence: u32,
        hrp: &str,
        odd_method_pubkey: bool,
    ) -> (PaymentMethod, String) {
        let spend_info = derive_default_vtxo_spend_info(wallet.xonly, operator.xonly, sequence)
            .expect("valid fixture contract");
        let output = spend_info.output_key().to_x_only_public_key();
        let ark_addr = encode_ark_address(hrp, 0, operator.xonly, output);
        let method = PaymentMethod::Ark {
            label: "Arkade Mainnet".into(),
            server: "https://ark.example.com".into(),
            pubkey: compressed_from_xonly(output, odd_method_pubkey),
            vtxo_pointer: None,
            proof: None,
            expires_at: None,
            opaque_uri: Some(ark_addr.clone()),
        };
        (method, ark_addr)
    }

    fn boarding_fixture_method(
        wallet: &FixtureKey,
        operator: &FixtureKey,
        sequence: u32,
        network: BitcoinNetwork,
    ) -> (PaymentMethod, String) {
        let spend_info = derive_default_vtxo_spend_info(wallet.xonly, operator.xonly, sequence)
            .expect("valid fixture contract");
        let btc_net = match network {
            BitcoinNetwork::Mainnet => Network::Bitcoin,
            BitcoinNetwork::Testnet => Network::Testnet,
            BitcoinNetwork::Regtest => Network::Regtest,
            BitcoinNetwork::Signet => Network::Signet,
        };
        let p2tr = Address::p2tr_tweaked(spend_info.output_key(), btc_net).to_string();
        let method = PaymentMethod::Onchain {
            label: "Arkade Boarding".into(),
            network,
            address: Some(p2tr.clone()),
            silent_payment_pubkey: None,
            pubkey_hint: None,
            descriptor_hint: None,
            address_list: vec![],
        };
        (method, p2tr)
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_fixture_verification(
        method: &PaymentMethod,
        identity: &FixtureKey,
        proof_type: ProofType,
        wallet: &FixtureKey,
        operator: &FixtureKey,
        sequence: u32,
        verified_at: i64,
        expires_at: i64,
    ) -> MethodVerification {
        let challenge = arkade_contract_challenge_for_method(
            method,
            &identity.compressed_hex,
            &wallet.xonly_hex,
            &operator.xonly_hex,
            sequence,
            verified_at,
            expires_at,
        )
        .unwrap();
        let signature = sign_message(&challenge, &wallet.secret);
        MethodVerification {
            method_descriptor: method.ownership_descriptor(),
            status: VerificationStatus::Verified {
                proof_type,
                verified_at,
                expires_at: Some(expires_at),
                proof: OwnershipProof::ArkadeContractSignature {
                    wallet_signer_pubkey: wallet.xonly_hex.clone(),
                    operator_pubkey: operator.xonly_hex.clone(),
                    sequence,
                    signature,
                    message: challenge,
                },
            },
        }
    }

    // ── Script and Taproot construction ───────────────────────────────────────

    #[test]
    fn default_vtxo_scripts_match_exact_opcodes_and_leaf_symmetry() {
        let wallet = fixture_key(1);
        let operator = fixture_key(2);

        // Collaborative leaf: <wallet> OP_CHECKSIGVERIFY <operator> OP_CHECKSIG
        let collab = default_vtxo_collab_script(wallet.xonly, operator.xonly);
        let mut expected_collab = Vec::new();
        expected_collab.push(0x20);
        expected_collab.extend_from_slice(&wallet.xonly.serialize());
        expected_collab.push(0xad); // OP_CHECKSIGVERIFY
        expected_collab.push(0x20);
        expected_collab.extend_from_slice(&operator.xonly.serialize());
        expected_collab.push(0xac); // OP_CHECKSIG
        assert_eq!(collab.as_bytes(), expected_collab.as_slice());

        // Exit leaf with delay = 1 (OP_1)
        let exit_1 = default_vtxo_exit_script(wallet.xonly, validate_bip68_sequence(1).unwrap());
        let mut expected_exit_1 = vec![0x51, 0xb2, 0x75, 0x20];
        expected_exit_1.extend_from_slice(&wallet.xonly.serialize());
        expected_exit_1.push(0xac);
        assert_eq!(exit_1.as_bytes(), expected_exit_1.as_slice());

        // Exit leaf with delay = 144 (0x90 -> minimal signed LE push [0x02, 0x90, 0x00])
        let exit_144 =
            default_vtxo_exit_script(wallet.xonly, validate_bip68_sequence(144).unwrap());
        let mut expected_exit_144 = vec![0x02, 0x90, 0x00, 0xb2, 0x75, 0x20];
        expected_exit_144.extend_from_slice(&wallet.xonly.serialize());
        expected_exit_144.push(0xac);
        assert_eq!(exit_144.as_bytes(), expected_exit_144.as_slice());

        // Exit leaf with time delay = 0x0040_0001 -> minimal LE push [0x03, 0x01, 0x00, 0x40]
        let exit_time = default_vtxo_exit_script(
            wallet.xonly,
            validate_bip68_sequence(TIME_DELAY_1_UNIT).unwrap(),
        );
        let mut expected_exit_time = vec![0x03, 0x01, 0x00, 0x40, 0xb2, 0x75, 0x20];
        expected_exit_time.extend_from_slice(&wallet.xonly.serialize());
        expected_exit_time.push(0xac);
        assert_eq!(exit_time.as_bytes(), expected_exit_time.as_slice());

        // Taproot output key must be invariant to depth-1 leaf insertion order.
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        let reversed = TaprootBuilder::new()
            .add_leaf(1, exit_144)
            .unwrap()
            .add_leaf(1, collab)
            .unwrap()
            .finalize(&secp, bip341_nums_internal_key())
            .unwrap();
        let canonical =
            derive_default_vtxo_spend_info(wallet.xonly, operator.xonly, BLOCK_DELAY_144).unwrap();
        assert_eq!(canonical.output_key(), reversed.output_key());
        assert_eq!(canonical.internal_key(), bip341_nums_internal_key());
    }

    // ── Positive verification: Ark and Onchain boarding rails ─────────────────

    #[test]
    fn ark_mainnet_contract_signature_verifies_for_block_and_time_sequences() {
        let identity = fixture_key(10);
        let wallet = fixture_key(11);
        let operator = fixture_key(12);

        for (seq, odd_parity) in [
            (1u32, false),
            (16u32, true),
            (BLOCK_DELAY_144, false),
            (0x0000_ffffu32, true),
            (TIME_DELAY_1_UNIT, false),
            (0x0040_ffffu32, true),
        ] {
            let (method, ark_addr) = ark_fixture_method(&wallet, &operator, seq, "ark", odd_parity);
            let challenge = arkade_contract_challenge_message(
                &identity.compressed_hex,
                &method.ownership_descriptor(),
                &ark_addr,
                &wallet.xonly_hex,
                &operator.xonly_hex,
                seq,
                NOW,
                NOW + MAX_ARKADE_PROOF_TTL_SECS,
            )
            .unwrap();
            let sig = sign_message(&challenge, &wallet.secret);

            let verification = attach_arkade_contract_proof(
                &method,
                &identity.compressed_hex,
                ProofType::ArkPubkeySignature,
                &wallet.xonly_hex,
                &operator.xonly_hex,
                seq,
                &sig,
                NOW,
                NOW + MAX_ARKADE_PROOF_TTL_SECS,
                NOW,
            )
            .unwrap();

            validate_method_verification(&verification).unwrap();
            let tier = verify_method_verification(
                &method,
                &identity.compressed_hex,
                &verification,
                NOW + MAX_ARKADE_PROOF_TTL_SECS - 1,
                None,
            )
            .unwrap();
            assert_eq!(tier, TrustTier::Cryptographic);
            assert_eq!(
                evaluate_method_trust(
                    &method,
                    &identity.compressed_hex,
                    std::slice::from_ref(&verification),
                    NOW,
                    None,
                ),
                MethodTrust::Verified(TrustTier::Cryptographic)
            );
            assert!(verification.status.is_currently_valid(NOW));

            // Round-trip through JSON serialization.
            let encoded = serde_json::to_string(&verification).unwrap();
            let decoded: MethodVerification = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, verification);
            assert_eq!(
                verify_method_verification(&method, &identity.compressed_hex, &decoded, NOW, None)
                    .unwrap(),
                TrustTier::Cryptographic
            );
        }
    }

    #[test]
    fn onchain_mainnet_boarding_p2tr_contract_signature_verifies() {
        let identity = fixture_key(20);
        let wallet = fixture_key(21);
        let operator = fixture_key(22);

        let (method, p2tr) =
            boarding_fixture_method(&wallet, &operator, BLOCK_DELAY_144, BitcoinNetwork::Mainnet);
        assert!(p2tr.starts_with("bc1p"));

        let challenge = arkade_contract_challenge_message(
            &identity.compressed_hex,
            &method.ownership_descriptor(),
            &p2tr,
            &wallet.xonly_hex,
            &operator.xonly_hex,
            BLOCK_DELAY_144,
            NOW,
            EXPIRY,
        )
        .unwrap();
        let sig = sign_message(&challenge, &wallet.secret);

        let verification = attach_arkade_contract_proof(
            &method,
            &identity.compressed_hex,
            ProofType::OnchainAddressSignature,
            &wallet.xonly_hex,
            &operator.xonly_hex,
            BLOCK_DELAY_144,
            &sig,
            NOW,
            EXPIRY,
            NOW,
        )
        .unwrap();

        validate_method_verification(&verification).unwrap();
        let tier = verify_method_verification(
            &method,
            &identity.compressed_hex,
            &verification,
            EXPIRY - 1,
            None,
        )
        .unwrap();
        assert_eq!(tier, TrustTier::Cryptographic);
        assert_eq!(
            evaluate_method_trust(
                &method,
                &identity.compressed_hex,
                std::slice::from_ref(&verification),
                NOW,
                None,
            ),
            MethodTrust::Verified(TrustTier::Cryptographic)
        );
    }

    // ── Sequence validation rejections ────────────────────────────────────────

    #[test]
    fn rejects_disabled_zero_and_noncanonical_bip68_sequences() {
        let identity = fixture_key(30);
        let wallet = fixture_key(31);
        let operator = fixture_key(32);

        let bad_sequences = [
            0u32,        // zero block delay
            0x0040_0000, // zero time delay
            0x8000_0000, // disable flag set, zero
            0x8000_0001, // disable flag set, block delay
            0x8040_0001, // disable flag set, time delay
            0xffff_fffe, // ENABLE_LOCKTIME_NO_RBF (disabled)
            u32::MAX,    // Sequence::MAX (disabled)
            0x0001_0000, // reserved bit 16 set, zero value
            0x0001_0001, // reserved bit 16 set
            0x0020_0001, // reserved bit 21 set
            0x0080_0001, // reserved bit 23 set
            0x4000_0001, // reserved bit 30 set
            0x0041_0001, // type flag + reserved bit 16 set
        ];

        for seq in bad_sequences {
            assert!(
                validate_bip68_sequence(seq).is_err(),
                "sequence 0x{seq:08x} must be rejected"
            );
            assert!(
                derive_default_vtxo_spend_info(wallet.xonly, operator.xonly, seq).is_err(),
                "spend info for 0x{seq:08x} must be rejected"
            );
            assert!(
                arkade_contract_challenge_message(
                    &identity.compressed_hex,
                    "ark:dummy",
                    "bc1pdummy",
                    &wallet.xonly_hex,
                    &operator.xonly_hex,
                    seq,
                    NOW,
                    EXPIRY,
                )
                .is_err(),
                "challenge for 0x{seq:08x} must be rejected"
            );
        }
    }

    // ── Missing, malformed, equal, and NUMS key rejections ────────────────────

    #[test]
    fn rejects_missing_malformed_equal_and_nums_keys() {
        let identity = fixture_key(40);
        let wallet = fixture_key(41);
        let operator = fixture_key(42);
        let nums_hex = hex::encode(BIP341_NUMS_INTERNAL_KEY_BYTES);

        // Equal wallet and operator keys.
        assert!(
            derive_default_vtxo_spend_info(wallet.xonly, wallet.xonly, BLOCK_DELAY_144).is_err()
        );
        assert!(arkade_contract_challenge_message(
            &identity.compressed_hex,
            "ark:dummy",
            "bc1pdummy",
            &wallet.xonly_hex,
            &wallet.xonly_hex,
            BLOCK_DELAY_144,
            NOW,
            EXPIRY,
        )
        .is_err());

        // NUMS key as signer or operator.
        assert!(derive_default_vtxo_spend_info(
            bip341_nums_internal_key(),
            operator.xonly,
            BLOCK_DELAY_144
        )
        .is_err());
        assert!(derive_default_vtxo_spend_info(
            wallet.xonly,
            bip341_nums_internal_key(),
            BLOCK_DELAY_144
        )
        .is_err());

        let (method, _) = ark_fixture_method(&wallet, &operator, BLOCK_DELAY_144, "ark", false);
        let valid_v = sign_fixture_verification(
            &method,
            &identity,
            ProofType::ArkPubkeySignature,
            &wallet,
            &operator,
            BLOCK_DELAY_144,
            NOW,
            EXPIRY,
        );
        let VerificationStatus::Verified {
            proof:
                OwnershipProof::ArkadeContractSignature {
                    signature: valid_sig,
                    message: valid_msg,
                    ..
                },
            ..
        } = &valid_v.status
        else {
            unreachable!();
        };

        let bad_proofs = [
            // Missing wallet key
            OwnershipProof::ArkadeContractSignature {
                wallet_signer_pubkey: String::new(),
                operator_pubkey: operator.xonly_hex.clone(),
                sequence: BLOCK_DELAY_144,
                signature: valid_sig.clone(),
                message: valid_msg.clone(),
            },
            // Missing operator key
            OwnershipProof::ArkadeContractSignature {
                wallet_signer_pubkey: wallet.xonly_hex.clone(),
                operator_pubkey: String::new(),
                sequence: BLOCK_DELAY_144,
                signature: valid_sig.clone(),
                message: valid_msg.clone(),
            },
            // Compressed 33-byte key instead of x-only
            OwnershipProof::ArkadeContractSignature {
                wallet_signer_pubkey: wallet.compressed_hex.clone(),
                operator_pubkey: operator.xonly_hex.clone(),
                sequence: BLOCK_DELAY_144,
                signature: valid_sig.clone(),
                message: valid_msg.clone(),
            },
            // Uppercase non-canonical hex
            OwnershipProof::ArkadeContractSignature {
                wallet_signer_pubkey: wallet.xonly_hex.to_ascii_uppercase(),
                operator_pubkey: operator.xonly_hex.clone(),
                sequence: BLOCK_DELAY_144,
                signature: valid_sig.clone(),
                message: valid_msg.clone(),
            },
            // Equal keys
            OwnershipProof::ArkadeContractSignature {
                wallet_signer_pubkey: wallet.xonly_hex.clone(),
                operator_pubkey: wallet.xonly_hex.clone(),
                sequence: BLOCK_DELAY_144,
                signature: valid_sig.clone(),
                message: valid_msg.clone(),
            },
            // NUMS operator key
            OwnershipProof::ArkadeContractSignature {
                wallet_signer_pubkey: wallet.xonly_hex.clone(),
                operator_pubkey: nums_hex,
                sequence: BLOCK_DELAY_144,
                signature: valid_sig.clone(),
                message: valid_msg.clone(),
            },
            // Missing signature
            OwnershipProof::ArkadeContractSignature {
                wallet_signer_pubkey: wallet.xonly_hex.clone(),
                operator_pubkey: operator.xonly_hex.clone(),
                sequence: BLOCK_DELAY_144,
                signature: String::new(),
                message: valid_msg.clone(),
            },
            // Truncated signature
            OwnershipProof::ArkadeContractSignature {
                wallet_signer_pubkey: wallet.xonly_hex.clone(),
                operator_pubkey: operator.xonly_hex.clone(),
                sequence: BLOCK_DELAY_144,
                signature: "00".repeat(32),
                message: valid_msg.clone(),
            },
            // Empty message
            OwnershipProof::ArkadeContractSignature {
                wallet_signer_pubkey: wallet.xonly_hex.clone(),
                operator_pubkey: operator.xonly_hex.clone(),
                sequence: BLOCK_DELAY_144,
                signature: valid_sig.clone(),
                message: String::new(),
            },
            // Private material in message
            OwnershipProof::ArkadeContractSignature {
                wallet_signer_pubkey: wallet.xonly_hex.clone(),
                operator_pubkey: operator.xonly_hex.clone(),
                sequence: BLOCK_DELAY_144,
                signature: valid_sig.clone(),
                message: "leaked xprv9s21ZrQH143K".into(),
            },
        ];

        for bad in bad_proofs {
            assert!(validate_ownership_proof(&bad).is_err(), "{bad:?}");
        }
    }

    // ── Exact Taproot script / internal key / tree shape rejections ───────────

    #[test]
    fn rejects_non_arkade_taproot_variants_and_keypath_p2tr() {
        let identity = fixture_key(50);
        let wallet = fixture_key(51);
        let operator = fixture_key(52);
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        let seq = validate_bip68_sequence(BLOCK_DELAY_144).unwrap();

        let collab = default_vtxo_collab_script(wallet.xonly, operator.xonly);
        let exit = default_vtxo_exit_script(wallet.xonly, seq);

        // 1. Plain key-path P2TR (wallet as internal key, no scripts)
        let keypath_addr = Address::p2tr(&secp, wallet.xonly, None, Network::Bitcoin).to_string();

        // 2. Same two leaves but non-NUMS internal key (wallet key instead of BIP-341 H)
        let wrong_internal = TaprootBuilder::new()
            .add_leaf(1, collab.clone())
            .unwrap()
            .add_leaf(1, exit.clone())
            .unwrap()
            .finalize(&secp, wallet.xonly)
            .unwrap();
        let wrong_internal_addr =
            Address::p2tr_tweaked(wrong_internal.output_key(), Network::Bitcoin).to_string();

        // 3. Swapped collaborative leaf (<operator> CHECKSIGVERIFY <wallet> CHECKSIG)
        let swapped_collab = default_vtxo_collab_script(operator.xonly, wallet.xonly);
        let swapped_tree = TaprootBuilder::new()
            .add_leaf(1, swapped_collab)
            .unwrap()
            .add_leaf(1, exit.clone())
            .unwrap()
            .finalize(&secp, bip341_nums_internal_key())
            .unwrap();
        let swapped_addr =
            Address::p2tr_tweaked(swapped_tree.output_key(), Network::Bitcoin).to_string();

        // 4. Single-leaf tree (depth 0, collab only)
        let single_leaf = TaprootBuilder::new()
            .add_leaf(0, collab.clone())
            .unwrap()
            .finalize(&secp, bip341_nums_internal_key())
            .unwrap();
        let single_leaf_addr =
            Address::p2tr_tweaked(single_leaf.output_key(), Network::Bitcoin).to_string();

        // 5. Three-leaf tree (extra leaf at depth 2)
        let extra_leaf = default_vtxo_exit_script(operator.xonly, seq);
        let three_leaf = TaprootBuilder::new()
            .add_leaf(1, collab)
            .unwrap()
            .add_leaf(2, exit)
            .unwrap()
            .add_leaf(2, extra_leaf)
            .unwrap()
            .finalize(&secp, bip341_nums_internal_key())
            .unwrap();
        let three_leaf_addr =
            Address::p2tr_tweaked(three_leaf.output_key(), Network::Bitcoin).to_string();

        for bad_addr in [
            keypath_addr,
            wrong_internal_addr,
            swapped_addr,
            single_leaf_addr,
            three_leaf_addr,
        ] {
            let method = PaymentMethod::Onchain {
                label: "Wrong Taproot".into(),
                network: BitcoinNetwork::Mainnet,
                address: Some(bad_addr.clone()),
                silent_payment_pubkey: None,
                pubkey_hint: None,
                descriptor_hint: None,
                address_list: vec![],
            };
            let challenge = arkade_contract_challenge_message(
                &identity.compressed_hex,
                &method.ownership_descriptor(),
                &bad_addr,
                &wallet.xonly_hex,
                &operator.xonly_hex,
                BLOCK_DELAY_144,
                NOW,
                EXPIRY,
            )
            .unwrap();
            let sig = sign_message(&challenge, &wallet.secret);
            let v = MethodVerification {
                method_descriptor: method.ownership_descriptor(),
                status: VerificationStatus::Verified {
                    proof_type: ProofType::OnchainAddressSignature,
                    verified_at: NOW,
                    expires_at: Some(EXPIRY),
                    proof: OwnershipProof::ArkadeContractSignature {
                        wallet_signer_pubkey: wallet.xonly_hex.clone(),
                        operator_pubkey: operator.xonly_hex.clone(),
                        sequence: BLOCK_DELAY_144,
                        signature: sig,
                        message: challenge,
                    },
                },
            };
            assert!(
                verify_method_verification(&method, &identity.compressed_hex, &v, NOW, None)
                    .is_err(),
                "non-DefaultVtxo Taproot address {bad_addr} must be rejected"
            );
        }
    }

    // ── Address, operator, pubkey, network, and silent-payment rejections ─────

    #[test]
    fn ark_rail_requires_mainnet_matching_address_operator_and_method_pubkey() {
        let identity = fixture_key(60);
        let wallet = fixture_key(61);
        let operator = fixture_key(62);
        let other = fixture_key(63);

        let spend_info =
            derive_default_vtxo_spend_info(wallet.xonly, operator.xonly, BLOCK_DELAY_144).unwrap();
        let output = spend_info.output_key().to_x_only_public_key();
        let valid_ark_addr = encode_ark_address("ark", 0, operator.xonly, output);

        let verify_ark = |method: &PaymentMethod, addr_for_challenge: &str| {
            let challenge = arkade_contract_challenge_message(
                &identity.compressed_hex,
                &method.ownership_descriptor(),
                addr_for_challenge,
                &wallet.xonly_hex,
                &operator.xonly_hex,
                BLOCK_DELAY_144,
                NOW,
                EXPIRY,
            )
            .unwrap();
            let sig = sign_message(&challenge, &wallet.secret);
            let v = MethodVerification {
                method_descriptor: method.ownership_descriptor(),
                status: VerificationStatus::Verified {
                    proof_type: ProofType::ArkPubkeySignature,
                    verified_at: NOW,
                    expires_at: Some(EXPIRY),
                    proof: OwnershipProof::ArkadeContractSignature {
                        wallet_signer_pubkey: wallet.xonly_hex.clone(),
                        operator_pubkey: operator.xonly_hex.clone(),
                        sequence: BLOCK_DELAY_144,
                        signature: sig,
                        message: challenge,
                    },
                },
            };
            verify_method_verification(method, &identity.compressed_hex, &v, NOW, None)
        };

        // 1. Testnet Ark address (`tark1...`) rejected.
        let (tark_method, tark_addr) =
            ark_fixture_method(&wallet, &operator, BLOCK_DELAY_144, "tark", false);
        assert!(verify_ark(&tark_method, &tark_addr).is_err());

        // 2. Missing Ark address (`opaque_uri: None`) rejected.
        let missing_addr_method = PaymentMethod::Ark {
            label: "Ark".into(),
            server: "https://ark.example.com".into(),
            pubkey: compressed_from_xonly(output, false),
            vtxo_pointer: None,
            proof: None,
            expires_at: None,
            opaque_uri: None,
        };
        assert!(verify_ark(&missing_addr_method, &valid_ark_addr).is_err());

        // 3. Ark address matches output, but operator in ark address differs.
        let wrong_op_addr = encode_ark_address("ark", 0, other.xonly, output);
        let wrong_op_method = PaymentMethod::Ark {
            label: "Ark".into(),
            server: "https://ark.example.com".into(),
            pubkey: compressed_from_xonly(output, false),
            vtxo_pointer: None,
            proof: None,
            expires_at: None,
            opaque_uri: Some(wrong_op_addr.clone()),
        };
        assert!(verify_ark(&wrong_op_method, &wrong_op_addr).is_err());

        // 4. Ark address matches output & operator, but method.pubkey does NOT match output.
        let wrong_method_pk = PaymentMethod::Ark {
            label: "Ark".into(),
            server: "https://ark.example.com".into(),
            pubkey: other.compressed_hex.clone(),
            vtxo_pointer: None,
            proof: None,
            expires_at: None,
            opaque_uri: Some(valid_ark_addr.clone()),
        };
        assert!(verify_ark(&wrong_method_pk, &valid_ark_addr).is_err());

        // 5. method.pubkey matches output, but Ark address output key differs.
        let wrong_out_addr = encode_ark_address("ark", 0, operator.xonly, other.xonly);
        let wrong_addr_out_method = PaymentMethod::Ark {
            label: "Ark".into(),
            server: "https://ark.example.com".into(),
            pubkey: compressed_from_xonly(output, false),
            vtxo_pointer: None,
            proof: None,
            expires_at: None,
            opaque_uri: Some(wrong_out_addr.clone()),
        };
        assert!(verify_ark(&wrong_addr_out_method, &wrong_out_addr).is_err());

        // 6. Ark method with empty pubkey sentinel rejected.
        let empty_pk_method = PaymentMethod::Ark {
            label: "Ark".into(),
            server: String::new(),
            pubkey: String::new(),
            vtxo_pointer: None,
            proof: None,
            expires_at: None,
            opaque_uri: Some(valid_ark_addr.clone()),
        };
        assert!(verify_ark(&empty_pk_method, &valid_ark_addr).is_err());
    }

    #[test]
    fn onchain_rail_rejects_non_mainnet_non_p2tr_uppercase_and_silent_payments() {
        let identity = fixture_key(70);
        let wallet = fixture_key(71);
        let operator = fixture_key(72);

        let (_, valid_p2tr) =
            boarding_fixture_method(&wallet, &operator, BLOCK_DELAY_144, BitcoinNetwork::Mainnet);

        let verify_onchain = |method: &PaymentMethod, challenge_addr: &str| {
            let challenge = arkade_contract_challenge_message(
                &identity.compressed_hex,
                &method.ownership_descriptor(),
                challenge_addr,
                &wallet.xonly_hex,
                &operator.xonly_hex,
                BLOCK_DELAY_144,
                NOW,
                EXPIRY,
            )
            .unwrap();
            let sig = sign_message(&challenge, &wallet.secret);
            let v = MethodVerification {
                method_descriptor: method.ownership_descriptor(),
                status: VerificationStatus::Verified {
                    proof_type: ProofType::OnchainAddressSignature,
                    verified_at: NOW,
                    expires_at: Some(EXPIRY),
                    proof: OwnershipProof::ArkadeContractSignature {
                        wallet_signer_pubkey: wallet.xonly_hex.clone(),
                        operator_pubkey: operator.xonly_hex.clone(),
                        sequence: BLOCK_DELAY_144,
                        signature: sig,
                        message: challenge,
                    },
                },
            };
            verify_method_verification(method, &identity.compressed_hex, &v, NOW, None)
        };

        // Non-mainnet boarding methods rejected.
        for net in [
            BitcoinNetwork::Testnet,
            BitcoinNetwork::Signet,
            BitcoinNetwork::Regtest,
        ] {
            let (m, addr) = boarding_fixture_method(&wallet, &operator, BLOCK_DELAY_144, net);
            assert!(
                verify_onchain(&m, &addr).is_err(),
                "{net:?} must be rejected"
            );
        }

        // Silent payment field present alongside exact mainnet P2TR address -> rejected.
        let synthetic_sp = synthetic_silent_payment_address(&wallet);
        let with_sp = PaymentMethod::Onchain {
            label: "Boarding + SP".into(),
            network: BitcoinNetwork::Mainnet,
            address: Some(valid_p2tr.clone()),
            silent_payment_pubkey: Some(synthetic_sp.clone()),
            pubkey_hint: None,
            descriptor_hint: None,
            address_list: vec![],
        };
        assert!(verify_onchain(&with_sp, &valid_p2tr).is_err());

        // Silent payment address in `address` field -> rejected.
        let sp_in_address = PaymentMethod::Onchain {
            label: "SP in address".into(),
            network: BitcoinNetwork::Mainnet,
            address: Some(synthetic_sp.clone()),
            silent_payment_pubkey: None,
            pubkey_hint: None,
            descriptor_hint: None,
            address_list: vec![],
        };
        assert!(verify_onchain(&sp_in_address, &synthetic_sp).is_err());

        // Missing address rejected.
        let missing_addr = PaymentMethod::Onchain {
            label: "Missing".into(),
            network: BitcoinNetwork::Mainnet,
            address: None,
            silent_payment_pubkey: None,
            pubkey_hint: None,
            descriptor_hint: None,
            address_list: vec![],
        };
        assert!(verify_onchain(&missing_addr, &valid_p2tr).is_err());

        // Uppercase P2TR rejected (exact canonical mainnet P2TR required).
        let upper_p2tr = valid_p2tr.to_ascii_uppercase();
        let upper_method = PaymentMethod::Onchain {
            label: "Upper".into(),
            network: BitcoinNetwork::Mainnet,
            address: Some(upper_p2tr.clone()),
            silent_payment_pubkey: None,
            pubkey_hint: None,
            descriptor_hint: None,
            address_list: vec![],
        };
        assert!(verify_onchain(&upper_method, &upper_p2tr).is_err());

        // Mainnet P2WPKH rejected.
        let cpk =
            bitcoin::CompressedPublicKey::from_slice(&hex::decode(&wallet.compressed_hex).unwrap())
                .unwrap();
        let wpkh = Address::p2wpkh(&cpk, Network::Bitcoin).to_string();
        let wpkh_method = PaymentMethod::Onchain {
            label: "WPKH".into(),
            network: BitcoinNetwork::Mainnet,
            address: Some(wpkh.clone()),
            silent_payment_pubkey: None,
            pubkey_hint: None,
            descriptor_hint: None,
            address_list: vec![],
        };
        assert!(verify_onchain(&wpkh_method, &wpkh).is_err());
    }

    // ── Dispatch, replay, signature, and expiry/future rejections ─────────────

    #[test]
    fn rejects_wrong_proof_type_cross_rail_and_cross_method_replay() {
        let identity = fixture_key(80);
        let wallet = fixture_key(81);
        let operator = fixture_key(82);

        let (ark_method, _) = ark_fixture_method(&wallet, &operator, BLOCK_DELAY_144, "ark", false);
        let (boarding_method, _) =
            boarding_fixture_method(&wallet, &operator, BLOCK_DELAY_144, BitcoinNetwork::Mainnet);

        let ark_v = sign_fixture_verification(
            &ark_method,
            &identity,
            ProofType::ArkPubkeySignature,
            &wallet,
            &operator,
            BLOCK_DELAY_144,
            NOW,
            EXPIRY,
        );
        let boarding_v = sign_fixture_verification(
            &boarding_method,
            &identity,
            ProofType::OnchainAddressSignature,
            &wallet,
            &operator,
            BLOCK_DELAY_144,
            NOW,
            EXPIRY,
        );

        // Cross-rail replay (same keys + sequence + output key, different rail/address).
        assert!(verify_method_verification(
            &boarding_method,
            &identity.compressed_hex,
            &ark_v,
            NOW,
            None
        )
        .is_err());
        assert!(verify_method_verification(
            &ark_method,
            &identity.compressed_hex,
            &boarding_v,
            NOW,
            None
        )
        .is_err());

        // Even if method_descriptor and proof_type are rewritten, the signed
        // challenge still commits to the original method descriptor & address.
        let mut forged_boarding = ark_v.clone();
        forged_boarding.method_descriptor = boarding_method.ownership_descriptor();
        if let VerificationStatus::Verified { proof_type, .. } = &mut forged_boarding.status {
            *proof_type = ProofType::OnchainAddressSignature;
        }
        assert!(verify_method_verification(
            &boarding_method,
            &identity.compressed_hex,
            &forged_boarding,
            NOW,
            None
        )
        .is_err());

        // Mismatched ProofType on Ark method (OnchainAddressSignature, Manual, WellKnown, etc.).
        for bad_type in [
            ProofType::OnchainAddressSignature,
            ProofType::ManualAttestation,
            ProofType::DomainWellKnown,
            ProofType::LightningAddressChallenge,
            ProofType::Bip353Dnssec,
        ] {
            let mut wrong = ark_v.clone();
            if let VerificationStatus::Verified { proof_type, .. } = &mut wrong.status {
                *proof_type = bad_type;
            }
            assert!(
                verify_method_verification(
                    &ark_method,
                    &identity.compressed_hex,
                    &wrong,
                    NOW,
                    Some("dummy")
                )
                .is_err(),
                "{bad_type:?} on Ark method must fail"
            );
            if !matches!(bad_type, ProofType::OnchainAddressSignature) {
                assert!(validate_method_verification(&wrong).is_err());
            }
        }
    }

    #[test]
    fn rejects_operator_signature_legacy_challenge_future_expired_and_over_24h() {
        let identity = fixture_key(90);
        let other_identity = fixture_key(91);
        let wallet = fixture_key(92);
        let operator = fixture_key(93);

        let (method, _) = ark_fixture_method(&wallet, &operator, BLOCK_DELAY_144, "ark", false);
        let valid = sign_fixture_verification(
            &method,
            &identity,
            ProofType::ArkPubkeySignature,
            &wallet,
            &operator,
            BLOCK_DELAY_144,
            NOW,
            EXPIRY,
        );

        // 1. Operator signing the wallet challenge must fail.
        let mut op_signed = valid.clone();
        if let VerificationStatus::Verified {
            proof:
                OwnershipProof::ArkadeContractSignature {
                    signature, message, ..
                },
            ..
        } = &mut op_signed.status
        {
            *signature = sign_message(message, &operator.secret);
        }
        assert!(verify_method_verification(
            &method,
            &identity.compressed_hex,
            &op_signed,
            NOW,
            None
        )
        .is_err());

        // 2. Legacy v1 ownership challenge signed by wallet must fail domain separation.
        let legacy_msg = ownership_challenge_message(
            &identity.compressed_hex,
            &method.ownership_descriptor(),
            NOW,
        );
        let legacy_sig = sign_message(&legacy_msg, &wallet.secret);
        let legacy_v = MethodVerification {
            method_descriptor: method.ownership_descriptor(),
            status: VerificationStatus::Verified {
                proof_type: ProofType::ArkPubkeySignature,
                verified_at: NOW,
                expires_at: Some(EXPIRY),
                proof: OwnershipProof::ArkadeContractSignature {
                    wallet_signer_pubkey: wallet.xonly_hex.clone(),
                    operator_pubkey: operator.xonly_hex.clone(),
                    sequence: BLOCK_DELAY_144,
                    signature: legacy_sig,
                    message: legacy_msg,
                },
            },
        };
        assert!(verify_method_verification(
            &method,
            &identity.compressed_hex,
            &legacy_v,
            NOW,
            None
        )
        .is_err());

        // 3. Cross-identity replay rejected.
        assert!(verify_method_verification(
            &method,
            &other_identity.compressed_hex,
            &valid,
            NOW,
            None
        )
        .is_err());

        // 4. Future proof (verified_at > now) rejected.
        assert!(verify_method_verification(
            &method,
            &identity.compressed_hex,
            &valid,
            NOW - 1,
            None
        )
        .is_err());
        assert!(!valid.status.is_currently_valid(NOW - 1));
        assert!(matches!(
            evaluate_method_trust(
                &method,
                &identity.compressed_hex,
                std::slice::from_ref(&valid),
                NOW - 1,
                None,
            ),
            MethodTrust::Invalid(_)
        ));

        // 5. Expired proof (now == expires_at and now > expires_at) rejected.
        for expired_now in [EXPIRY, EXPIRY + 1] {
            let err = verify_method_verification(
                &method,
                &identity.compressed_hex,
                &valid,
                expired_now,
                None,
            )
            .unwrap_err();
            assert!(matches!(err, SatsPathError::OwnershipProofExpired));
            assert!(!valid.status.is_currently_valid(expired_now));
            assert_eq!(
                evaluate_method_trust(
                    &method,
                    &identity.compressed_hex,
                    std::slice::from_ref(&valid),
                    expired_now,
                    None,
                ),
                MethodTrust::Expired
            );
        }

        // 6. Missing expiry rejected everywhere.
        let mut no_expiry = valid.clone();
        if let VerificationStatus::Verified { expires_at, .. } = &mut no_expiry.status {
            *expires_at = None;
        }
        assert!(validate_method_verification(&no_expiry).is_err());
        assert!(!no_expiry.status.is_currently_valid(NOW));
        assert!(verify_method_verification(
            &method,
            &identity.compressed_hex,
            &no_expiry,
            NOW,
            None
        )
        .is_err());

        // 7. Expiry > 24h rejected by challenge builder, validation, and verification.
        let over_24h = NOW + MAX_ARKADE_PROOF_TTL_SECS + 1;
        assert!(arkade_contract_challenge_for_method(
            &method,
            &identity.compressed_hex,
            &wallet.xonly_hex,
            &operator.xonly_hex,
            BLOCK_DELAY_144,
            NOW,
            over_24h,
        )
        .is_err());

        let mut too_long = valid.clone();
        if let VerificationStatus::Verified { expires_at, .. } = &mut too_long.status {
            *expires_at = Some(over_24h);
        }
        assert!(validate_method_verification(&too_long).is_err());
        assert!(!too_long.status.is_currently_valid(NOW));
        assert!(verify_method_verification(
            &method,
            &identity.compressed_hex,
            &too_long,
            NOW,
            None
        )
        .is_err());

        // 8. Expiry <= verified_at rejected.
        for bad_exp in [NOW, NOW - 1] {
            assert!(arkade_contract_challenge_for_method(
                &method,
                &identity.compressed_hex,
                &wallet.xonly_hex,
                &operator.xonly_hex,
                BLOCK_DELAY_144,
                NOW,
                bad_exp,
            )
            .is_err());
        }

        // 9. Newline injection in method_descriptor or full_address rejected.
        assert!(arkade_contract_challenge_message(
            &identity.compressed_hex,
            "ark:foo\nexpires_at=9999999999",
            "ark1example",
            &wallet.xonly_hex,
            &operator.xonly_hex,
            BLOCK_DELAY_144,
            NOW,
            EXPIRY,
        )
        .is_err());
        assert!(arkade_contract_challenge_message(
            &identity.compressed_hex,
            "ark:foo",
            "ark1example\ninjected=1",
            &wallet.xonly_hex,
            &operator.xonly_hex,
            BLOCK_DELAY_144,
            NOW,
            EXPIRY,
        )
        .is_err());
    }
}

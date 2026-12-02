//! WASM-exported crypto functions for SatsPath.
//!
//! Replaces `@noble/curves` + `@noble/hashes` in `sdk/satspath-p2p`.
//! Uses the exact same algorithm as `satspath-core::crypto`:
//!   sig = Schnorr(SHA-256("SatsPathProfileV1" || canonical_json(profile)))

use satspath_core::{crypto, PaymentProfile, SignedPaymentProfile};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct IdentityKeypair {
    pubkey_hex: String,
    secret_key_hex: String,
}

#[wasm_bindgen]
impl IdentityKeypair {
    #[wasm_bindgen(getter)]
    pub fn pubkey_hex(&self) -> String {
        self.pubkey_hex.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn secret_key_hex(&self) -> String {
        self.secret_key_hex.clone()
    }
}

/// Generate a fresh secp256k1 keypair for the identity.
#[wasm_bindgen]
pub fn generate_identity_keypair() -> IdentityKeypair {
    let keys = crypto::generate_identity_keypair();
    IdentityKeypair {
        pubkey_hex: hex::encode(keys.public_key.serialize()),
        secret_key_hex: hex::encode(keys.secret_key.secret_bytes()),
    }
}

/// Derive a deterministic secp256k1 identity keypair from wallet seed bytes.
#[wasm_bindgen]
pub fn derive_identity_keypair_from_seed(
    seed: &[u8],
    account_index: u32,
) -> Option<IdentityKeypair> {
    let sk = crypto::derive_identity_key_from_seed(seed, account_index).ok()?;
    let pk = secp256k1::PublicKey::from_secret_key(secp256k1::SECP256K1, &sk);
    Some(IdentityKeypair {
        pubkey_hex: hex::encode(pk.serialize()),
        secret_key_hex: hex::encode(sk.secret_bytes()),
    })
}

/// Sign a canonical JSON profile using Schnorr.
/// Takes the profile JSON and the secret key hex.
/// Returns the signature in hex.
#[wasm_bindgen]
pub fn sign_profile_json(profile_json: &str, secret_key_hex: &str) -> String {
    let Ok(profile) = serde_json::from_str(profile_json) else {
        return String::new();
    };
    let Ok(secret_key) = secret_key_hex.parse() else {
        return String::new();
    };
    crypto::sign_profile(profile, &secret_key)
        .map(|signed| signed.signature)
        .unwrap_or_default()
}

/// Opaque classical and post-quantum signing keys, available when `pqc` is enabled.
#[cfg(feature = "pqc")]
#[wasm_bindgen]
pub struct HybridIdentityKeypair {
    keypair: satspath_pqc::hybrid_sig::HybridSigningKeyPair,
}

#[cfg(feature = "pqc")]
#[wasm_bindgen]
impl HybridIdentityKeypair {
    /// Return the compressed secp256k1 identity public key as hex.
    #[wasm_bindgen(getter)]
    pub fn classical_pubkey_hex(&self) -> String {
        hex::encode(self.keypair.classical_pk.serialize())
    }
    /// Return the encoded ML-DSA verification key as hex.
    #[wasm_bindgen(getter)]
    pub fn pqc_verification_key_hex(&self) -> String {
        hex::encode(self.keypair.pqc_vk.encode())
    }
}

/// Generate a fresh hybrid keypair for the identity.
#[cfg(feature = "pqc")]
#[wasm_bindgen]
pub fn generate_hybrid_identity_keypair() -> HybridIdentityKeypair {
    HybridIdentityKeypair {
        keypair: satspath_pqc::hybrid_sig::generate_hybrid_keypair(),
    }
}

/// Sign a canonical JSON profile using Hybrid Signature (Schnorr + ML-DSA).
/// Borrows an opaque keypair so signing material stays inside WASM.
/// Returns a JSON string of the `HybridSignature` object, or empty string on error.
#[cfg(feature = "pqc")]
#[wasm_bindgen]
pub fn sign_hybrid_profile_json(profile_json: &str, keypair: &HybridIdentityKeypair) -> String {
    let canonical_bytes = canonical_profile_json(profile_json);
    if canonical_bytes.is_empty() {
        return String::new();
    }

    let sig = satspath_pqc::hybrid_sig::hybrid_sign(&canonical_bytes, &keypair.keypair);
    serde_json::to_string(&sig).unwrap_or_default()
}

/// Verify a protocol SignedPaymentProfile using the same rules as native clients.
#[wasm_bindgen]
pub fn verify_signed_profile(signed_json: &str) -> bool {
    serde_json::from_str::<SignedPaymentProfile>(signed_json)
        .is_ok_and(|signed| crypto::verify_signed_profile(&signed).unwrap_or(false))
}

/// Return the protocol canonical UTF-8 bytes, or an empty buffer on invalid input.
#[wasm_bindgen]
pub fn canonical_profile_json(profile_json: &str) -> Vec<u8> {
    serde_json::from_str::<PaymentProfile>(profile_json)
        .ok()
        .and_then(|profile| crypto::canonical_profile_bytes(&profile).ok())
        .unwrap_or_default()
}

/// Return the native protocol fingerprint, or an empty string on invalid hex.
#[wasm_bindgen]
pub fn fingerprint_pubkey(pubkey_hex: &str) -> String {
    crypto::fingerprint_pubkey(pubkey_hex).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "pqc")]
    #[test]
    fn hybrid_signing_uses_opaque_keypair() {
        use satspath_pqc::{
            hybrid_sig::hybrid_verify,
            types::{HybridPublicKey, HybridSignature, PqcSuite},
        };

        let keypair = generate_hybrid_identity_keypair();
        let public_key = HybridPublicKey {
            classical_pubkey: keypair.classical_pubkey_hex(),
            pqc_verification_key: keypair.pqc_verification_key_hex(),
            suite: PqcSuite::MlDsa65Schnorr,
        };

        assert!(sign_hybrid_profile_json("invalid json", &keypair).is_empty());
        for updated_at in [1, 2] {
            let profile = &format!(
                r#"{{"alias":"alice@example.com","identity_pubkey":"{}","methods":[],"updated_at":{updated_at}}}"#,
                keypair.classical_pubkey_hex()
            );
            let signature: HybridSignature =
                serde_json::from_str(&sign_hybrid_profile_json(profile, &keypair)).unwrap();
            assert!(hybrid_verify(
                &canonical_profile_json(profile),
                &signature,
                &public_key,
            ));
            assert!(!hybrid_verify(b"tampered", &signature, &public_key));
        }
    }
}

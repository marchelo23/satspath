//! Integration tests for satspath-wasm crypto functions.
//!
//! These run as native Rust tests (not WASM) to verify the logic quickly.
//! The exact same code paths execute in WASM — the #[wasm_bindgen] attribute
//! is ignored in native builds.

#[cfg(test)]
mod tests {
    use satspath_wasm::{canonical_profile_json, topic_for_alias, verify_signed_profile};

    // ── Fixtures ──────────────────────────────────────────────────────────────

    const VECTORS: &str = include_str!("../../satspath-conformance/vectors/v1.json");

    fn signature_vectors() -> Vec<serde_json::Value> {
        let vectors: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|vector| vector["kind"] == "profile_signature")
            .cloned()
            .collect()
    }

    fn make_signed_profile_json() -> String {
        signature_vectors()[0]["input"].to_string()
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn core_conformance_vectors_match() {
        use satspath_core::{crypto, PaymentProfile, SignedPaymentProfile};
        use satspath_wasm::{
            derive_identity_keypair_from_seed, fingerprint_pubkey, sign_profile_json,
        };

        for vector in signature_vectors() {
            let signed: SignedPaymentProfile =
                serde_json::from_value(vector["input"].clone()).unwrap();
            let profile_json = vector["input"]["profile"].to_string();
            let expected = vector["expected"]["valid"].as_bool().unwrap();
            assert_eq!(crypto::verify_signed_profile(&signed).unwrap(), expected);
            assert_eq!(
                verify_signed_profile(&vector["input"].to_string()),
                expected
            );
            assert_eq!(
                canonical_profile_json(&profile_json),
                crypto::canonical_profile_bytes(&signed.profile).unwrap()
            );
            assert_eq!(
                fingerprint_pubkey(&signed.profile.identity_pubkey),
                crypto::fingerprint_pubkey(&signed.profile.identity_pubkey).unwrap()
            );
        }

        let seed = [42; 32];
        let native_key = crypto::derive_identity_key_from_seed(&seed, 7).unwrap();
        let wasm_key = derive_identity_keypair_from_seed(&seed, 7).unwrap();
        assert_eq!(
            wasm_key.secret_key_hex(),
            hex::encode(native_key.secret_bytes())
        );
        assert!(derive_identity_keypair_from_seed(&[42; 15], 7).is_none());

        let mut profile: PaymentProfile =
            serde_json::from_value(signature_vectors()[0]["input"]["profile"].clone()).unwrap();
        profile.identity_pubkey = wasm_key.pubkey_hex();
        let signature = sign_profile_json(
            &serde_json::to_string(&profile).unwrap(),
            &wasm_key.secret_key_hex(),
        );
        let signed = SignedPaymentProfile {
            profile,
            signature,
            hybrid_signature: None,
        };
        assert!(crypto::verify_signed_profile(&signed).unwrap());
    }

    // ── verify_signed_profile ─────────────────────────────────────────────────

    #[test]
    fn valid_signature_returns_true() {
        let signed_json = make_signed_profile_json();
        assert!(
            verify_signed_profile(&signed_json),
            "valid profile must verify"
        );
    }

    #[test]
    fn tampered_signature_returns_false() {
        let mut signed: serde_json::Value =
            serde_json::from_str(&make_signed_profile_json()).unwrap();
        signed["signature"] = serde_json::Value::String("00".repeat(64));
        assert!(!verify_signed_profile(&signed.to_string()));
    }

    #[test]
    fn tampered_profile_returns_false() {
        let signed_json = make_signed_profile_json();
        let tampered = signed_json.replace("alice@satspath.dev", "evil@hacker.com");
        assert!(!verify_signed_profile(&tampered));
    }

    #[test]
    fn malformed_json_returns_false() {
        assert!(!verify_signed_profile("not json at all"));
        assert!(!verify_signed_profile("{}"));
        assert!(!verify_signed_profile(""));
    }

    // ── canonical_profile_json ────────────────────────────────────────────────

    #[test]
    fn canonical_bytes_are_nonempty_for_valid_profile() {
        let profile_json = r#"{"alias":"test@example.com","identity_pubkey":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","methods":[],"updated_at":1700000000}"#;
        let bytes = canonical_profile_json(profile_json);
        assert!(!bytes.is_empty());
        // Must be valid UTF-8 JSON
        let s = String::from_utf8(bytes).unwrap();
        let _: serde_json::Value = serde_json::from_str(&s).unwrap();
    }

    #[test]
    fn canonical_bytes_sorts_keys() {
        let bytes = canonical_profile_json(&signature_vectors()[0]["input"]["profile"].to_string());
        let json = String::from_utf8(bytes).unwrap();
        assert!(json.find("alias").unwrap() < json.find("identity_pubkey").unwrap());
    }

    #[test]
    fn canonical_bytes_empty_on_bad_input() {
        assert!(canonical_profile_json("not json").is_empty());
    }

    // ── topic_for_alias ───────────────────────────────────────────────────────

    #[test]
    fn topic_is_32_bytes() {
        let t = topic_for_alias("rodrigo@satspath.dev");
        assert_eq!(t.len(), 32);
    }

    #[test]
    fn topic_is_case_insensitive() {
        assert_eq!(
            topic_for_alias("ALICE@EXAMPLE.COM"),
            topic_for_alias("alice@example.com")
        );
    }

    #[test]
    fn topic_strips_whitespace() {
        assert_eq!(
            topic_for_alias("  alice@example.com  "),
            topic_for_alias("alice@example.com")
        );
    }

    #[test]
    fn different_aliases_differ() {
        assert_ne!(
            topic_for_alias("alice@example.com"),
            topic_for_alias("bob@example.com")
        );
    }

    #[test]
    fn topic_matches_js_reference_vector() {
        // Cross-check: SHA-256("satspath:p2p:v1:alice@example.com")
        // Reference computed with: echo -n "satspath:p2p:v1:alice@example.com" | sha256sum
        use sha2::{Digest, Sha256};
        let expected = Sha256::digest(b"satspath:p2p:v1:alice@example.com").to_vec();
        assert_eq!(topic_for_alias("alice@example.com"), expected);
    }
}

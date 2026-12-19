use bitcoin::{
    hashes::{sha256, Hash},
    secp256k1::{PublicKey, Secp256k1, SecretKey},
};
use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
use satspath_core::wallet_inspection::inspect_wallet_receivers;
use serde_json::{json, Value};
use std::time::Duration;

const ONCHAIN_ADDR: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const ARK_ADDR: &str = "ark1qzpq904am6clw3pgqwyh4p02708fy4xs0hcpwt7rwfdttuxsjameetl3ujgrw8089sl27rtp79aqcl0xspkahwnm4teg5lmhe47pxulw9m6rn8";
const NOW: u64 = 1_496_314_658;
const G_XONLY: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const G_COMPRESSED: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const DEFAULT_LN_META: &str = r#"[["text/plain","Public test receiver"]]"#;
const BLINK_LN_META: &str =
    r#"[["text/plain","Public test receiver"],["text/identifier","alice@blink.sv"]]"#;

fn ln_fixture_key() -> SecretKey {
    SecretKey::from_slice(&[1; 32]).expect("valid fixture key")
}

fn ln_fixture_pubkey() -> String {
    let secp = Secp256k1::new();
    let pubkey = PublicKey::from_secret_key(&secp, &ln_fixture_key()).to_string();
    assert_ne!(pubkey, G_COMPRESSED);
    pubkey
}

fn ln_fixture_invoice(meta_str: &str) -> String {
    let secp = Secp256k1::new();
    let fixture_key = ln_fixture_key();
    InvoiceBuilder::new(Currency::Bitcoin)
        .description_hash(sha256::Hash::hash(meta_str.as_bytes()))
        .payment_hash(sha256::Hash::hash(b"wallet inspection fixture"))
        .payment_secret(PaymentSecret([42; 32]))
        .duration_since_epoch(Duration::from_secs(NOW))
        .expiry_time(Duration::from_secs(60))
        .min_final_cltv_expiry_delta(18)
        .amount_milli_satoshis(250_000_000)
        .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &fixture_key))
        .expect("valid fixture invoice")
        .to_string()
}

fn ark_operator_xonly() -> String {
    let (is_mainnet, operator, _) = satspath_handoff::ark_address(ARK_ADDR).expect("valid ark");
    assert!(is_mainnet);
    operator.to_string()
}

fn ark_discovery(network: &str, signer_pubkey: &str, dust: &str) -> Value {
    json!({
        "signerPubkey": signer_pubkey,
        "network": network,
        "sessionDuration": "10",
        "unilateralExitDelay": "512",
        "dust": dust,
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
}

fn ln_metadata_raw(callback: &str, min_msats: u64, max_msats: u64, metadata: &str) -> Value {
    json!({
        "tag": "payRequest",
        "callback": callback,
        "minSendable": min_msats,
        "maxSendable": max_msats,
        "metadata": metadata
    })
}

fn ln_metadata(callback: &str, min_msats: u64, max_msats: u64) -> Value {
    ln_metadata_raw(callback, min_msats, max_msats, DEFAULT_LN_META)
}

fn inspect(req: Value, now: u64) -> Result<Value, &'static str> {
    let raw = inspect_wallet_receivers(&req.to_string(), now)?;
    Ok(serde_json::from_str(&raw).expect("valid json output"))
}

#[test]
fn happy_three_rails_redacted_and_no_authority() {
    let op = ark_operator_xonly();
    let signer = format!("02{op}");
    let invoice = ln_fixture_invoice(BLINK_LN_META);
    let req = json!({
        "network": "mainnet",
        "amountSats": 250_000,
        "onchain": ONCHAIN_ADDR,
        "ark": {
            "address": ARK_ADDR,
            "info": ark_discovery("bitcoin", &signer, "330"),
            "operatorPin": op
        },
        "lightning": {
            "address": "alice@blink.sv",
            "metadata": ln_metadata_raw(
                "https://lnurl.blink.sv/lnurlp/blink.sv/alice/invoice",
                1_000,
                500_000_000,
                BLINK_LN_META
            ),
            "invoice": invoice
        }
    });
    let raw = inspect_wallet_receivers(&req.to_string(), NOW).expect("happy 3-rail");
    for secret in [ONCHAIN_ADDR, ARK_ADDR, &invoice, &op, "alice@blink.sv"] {
        assert!(!raw.contains(secret));
    }
    let out: Value = serde_json::from_str(&raw).expect("valid json");
    assert_eq!(out["network"], "mainnet");
    assert_eq!(out["amountSats"], 250_000);
    assert_eq!(out["canPay"], false);
    assert_eq!(out["ownershipVerified"], false);
    assert_eq!(out["checks"]["onchain"]["addressValid"], true);
    assert_eq!(out["checks"]["ark"]["operatorMatches"], true);
    assert_eq!(out["checks"]["ark"]["operatorPinned"], true);
    assert_eq!(out["checks"]["ark"]["amountAllowed"], true);
    assert_eq!(out["checks"]["lightning"]["amountAllowed"], true);
    assert_eq!(out["checks"]["lightning"]["invoiceChecked"], true);
    assert_eq!(out["checks"]["lightning"]["receiverPinned"], false);
}

#[test]
fn rail_subsets_and_same_origin_lnurl() {
    let onchain = inspect(
        json!({"network": "mainnet", "amountSats": 1_000, "onchain": ONCHAIN_ADDR}),
        NOW,
    )
    .unwrap();
    assert!(onchain["checks"]["onchain"].is_object());
    assert!(onchain["checks"].get("ark").is_none());
    assert!(onchain["checks"].get("lightning").is_none());

    let ln = inspect(
        json!({
            "network": "mainnet",
            "amountSats": 1_000,
            "lightning": {
                "address": "alice@example.com",
                "metadata": ln_metadata("https://example.com/lnurlp/alice", 1_000_000, 10_000_000)
            }
        }),
        NOW,
    )
    .unwrap();
    assert_eq!(ln["checks"]["lightning"]["invoiceChecked"], false);
    assert_eq!(ln["checks"]["lightning"]["receiverPinned"], false);

    assert_eq!(
        inspect(json!({"network": "mainnet", "amountSats": 1_000}), NOW).unwrap_err(),
        "at least one receiver rail is required"
    );
}

#[test]
fn network_amount_expiry_and_stale_ln_pin() {
    assert_eq!(
        inspect(
            json!({"network": "testnet", "amountSats": 1_000, "onchain": ONCHAIN_ADDR}),
            NOW
        )
        .unwrap_err(),
        "unsupported network"
    );
    assert_eq!(
        inspect(
            json!({"network": "mainnet", "amountSats": 0, "onchain": ONCHAIN_ADDR}),
            NOW
        )
        .unwrap_err(),
        "invalid payment amount"
    );
    let invoice = ln_fixture_invoice(DEFAULT_LN_META);
    let fixture_pubkey = ln_fixture_pubkey();
    let base_ln = |amount: u64, inv: &str, pin: Option<&str>| {
        json!({
            "network": "mainnet",
            "amountSats": amount,
            "lightning": {
                "address": "alice@example.com",
                "metadata": ln_metadata("https://example.com/lnurlp/alice", 1_000, 500_000_000),
                "invoice": inv,
                "receiverPin": pin
            }
        })
    };
    let pinned = inspect(base_ln(250_000, &invoice, Some(&fixture_pubkey)), NOW).unwrap();
    assert_eq!(pinned["checks"]["lightning"]["invoiceChecked"], true);
    assert_eq!(pinned["checks"]["lightning"]["receiverPinned"], true);

    assert_eq!(
        inspect(base_ln(250_001, &invoice, None), NOW).unwrap_err(),
        "invalid lightning invoice"
    );
    assert_eq!(
        inspect(base_ln(250_000, &invoice, None), NOW + 60).unwrap_err(),
        "invalid lightning invoice"
    );
    assert_eq!(
        inspect(base_ln(250_000, &invoice, Some(G_COMPRESSED)), NOW).unwrap_err(),
        "invalid lightning invoice"
    );
    let trailing_ws_invoice = ln_fixture_invoice(&format!("{DEFAULT_LN_META} "));
    assert_eq!(
        inspect(base_ln(250_000, &trailing_ws_invoice, None), NOW).unwrap_err(),
        "invalid lightning invoice"
    );
}

#[test]
fn blink_and_cross_origin_callbacks_and_malformed_ln_metadata() {
    let check_ln = |addr: &str, meta: Value| {
        inspect(
            json!({"network": "mainnet", "amountSats": 1_000, "lightning": {"address": addr, "metadata": meta}}),
            NOW,
        )
    };
    assert_eq!(
        check_ln(
            "alice@blink.sv",
            ln_metadata(
                "https://lnurl.blink.sv/lnurlp/blink.sv/bob/invoice",
                1_000,
                5_000_000
            )
        )
        .unwrap_err(),
        "invalid blink lightning callback"
    );
    assert_eq!(
        check_ln(
            "alice@example.com",
            ln_metadata("https://evil.example.net/cb", 1_000, 5_000_000)
        )
        .unwrap_err(),
        "lightning callback origin mismatch"
    );
    assert_eq!(
        check_ln(
            "alice@example.com",
            json!({"tag": "withdrawRequest", "callback": "https://example.com/cb"})
        )
        .unwrap_err(),
        "invalid lightning payRequest tag"
    );
    assert_eq!(
        check_ln("alice@example.com", json!({"tag": "payRequest", "callback": "https://example.com/cb", "minSendable": 1_000, "maxSendable": 5_000_000, "metadata": "not-json"})).unwrap_err(),
        "invalid lightning metadata array"
    );
    assert!(check_ln(
        "alice@blink.sv",
        ln_metadata(
            "https://lnurl.blink.sv/lnurlp/blink.sv/alice/invoice",
            1_000,
            5_000_000
        )
    )
    .is_err());
    assert!(check_ln(
        "alice@blink.sv",
        ln_metadata_raw(
            "https://lnurl.blink.sv/lnurlp/blink.sv/alice/invoice",
            1_000,
            5_000_000,
            r#"[["text/plain","Public test receiver"],["text/identifier","bob@blink.sv"]]"#
        )
    )
    .is_err());
    let dup_id_meta = r#"[["text/plain","Public test receiver"],["text/identifier","alice@blink.sv"],["text/identifier","alice@blink.sv"]]"#;
    assert!(check_ln(
        "alice@blink.sv",
        ln_metadata_raw(
            "https://lnurl.blink.sv/lnurlp/blink.sv/alice/invoice",
            1_000,
            5_000_000,
            dup_id_meta
        )
    )
    .is_err());
    let dup_id_example_meta = r#"[["text/plain","Public test receiver"],["text/identifier","alice@example.com"],["text/identifier","alice@example.com"]]"#;
    assert!(check_ln(
        "alice@example.com",
        ln_metadata_raw(
            "https://example.com/lnurlp/alice",
            1_000,
            5_000_000,
            dup_id_example_meta
        )
    )
    .is_err());
    assert!(check_ln(
        "alice@example.com",
        json!({
            "status": "ERROR",
            "reason": "provider error",
            "tag": "payRequest",
            "callback": "https://example.com/lnurlp/alice",
            "minSendable": 1_000,
            "maxSendable": 5_000_000,
            "metadata": DEFAULT_LN_META
        })
    )
    .is_err());
}

#[test]
fn ark_operator_pin_bounds_network_and_input_hardening() {
    let op = ark_operator_xonly();
    let signer = format!("02{op}");
    let check_ark = |amount: u64, info: Value, pin: Option<&str>| {
        inspect(
            json!({"network": "mainnet", "amountSats": amount, "ark": {"address": ARK_ADDR, "info": info, "operatorPin": pin}}),
            NOW,
        )
    };
    assert_eq!(
        check_ark(1_000, ark_discovery("bitcoin", G_COMPRESSED, "330"), None).unwrap_err(),
        "ark operator key mismatch"
    );
    assert_eq!(
        check_ark(
            1_000,
            ark_discovery("bitcoin", &signer, "330"),
            Some(G_XONLY)
        )
        .unwrap_err(),
        "ark operator pin mismatch"
    );
    assert_eq!(
        check_ark(100, ark_discovery("bitcoin", &signer, "330"), None).unwrap_err(),
        "ark amount outside allowed bounds"
    );
    assert_eq!(
        check_ark(1_000, ark_discovery("signet", &signer, "330"), None).unwrap_err(),
        "invalid ark discovery network"
    );

    let oversize = " ".repeat(128 * 1024 + 1);
    assert_eq!(
        inspect_wallet_receivers(&oversize, NOW).unwrap_err(),
        "inspection input exceeds size limit"
    );
    assert_eq!(
        inspect(json!({"network": "mainnet", "amountSats": 1_000, "onchain": ONCHAIN_ADDR, "unknown": true}), NOW).unwrap_err(),
        "invalid inspection input"
    );
    let sentinel = "SECRET_SENTINEL_TOKEN_999";
    let err = inspect(
        json!({"network": "mainnet", "amountSats": 1_000, "onchain": sentinel}),
        NOW,
    )
    .unwrap_err();
    assert!(!err.contains(sentinel));
}

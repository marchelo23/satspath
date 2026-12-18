use super::*;
use bech32::ToBase32;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{All, Secp256k1, SecretKey};
use bitcoin::{Address, CompressedPublicKey};
use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
use satspath_core::bip353::{DnsTxtRecord, MockDnsTxtResolver};
use satspath_core::{
    crypto::sign_profile,
    ownership::{build_signature_attestation, ProofType},
    PaymentProfile,
};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

struct Fixture {
    secp: Secp256k1<All>,
    operator_pub: PublicKey,
    other_operator_pub: PublicKey,
    ln_payee: SecretKey,
    ln_pub: PublicKey,
    pin: String,
    onchain_addr: String,
    ark_addr: String,
    asp_origin: &'static str,
    dns_expiry: u64,
    signed: SignedPaymentProfile,
}

impl Fixture {
    fn new() -> Self {
        let secp = Secp256k1::new();
        let identity = SecretKey::from_slice(&[31; 32]).unwrap();
        let onchain_owner = SecretKey::from_slice(&[32; 32]).unwrap();
        let operator_secret = SecretKey::from_slice(&[33; 32]).unwrap();
        let other_operator_secret = SecretKey::from_slice(&[34; 32]).unwrap();
        let ark_receiver = SecretKey::from_slice(&[35; 32]).unwrap();
        let ln_payee = SecretKey::from_slice(&[36; 32]).unwrap();

        let pin = PublicKey::from_secret_key(&secp, &identity).to_string();
        let operator_pub = PublicKey::from_secret_key(&secp, &operator_secret);
        let other_operator_pub = PublicKey::from_secret_key(&secp, &other_operator_secret);
        let ark_receiver_pub = PublicKey::from_secret_key(&secp, &ark_receiver);
        let ln_pub = PublicKey::from_secret_key(&secp, &ln_payee);
        let onchain_addr = Address::p2wpkh(
            &CompressedPublicKey(PublicKey::from_secret_key(&secp, &onchain_owner)),
            Network::Bitcoin,
        )
        .to_string();
        let ark_bytes = [
            vec![0u8],
            operator_pub.x_only_public_key().0.serialize().to_vec(),
            ark_receiver_pub.x_only_public_key().0.serialize().to_vec(),
        ]
        .concat();
        let ark_addr =
            bech32::encode("ark", ark_bytes.to_base32(), bech32::Variant::Bech32m).unwrap();
        let asp_origin = "https://ark.example.com";
        let issued_at = now() as i64 - 5;
        let dns_expiry = now() + 300;
        let proof_expiry = now() + 3_600;
        let mut profile: PaymentProfile = serde_json::from_value(serde_json::json!({
            "alias": "alice@example.com",
            "identity_pubkey": pin,
            "updated_at": issued_at,
            "methods": [
                {
                    "type": "Onchain",
                    "label": "Mainnet Onchain",
                    "network": "Mainnet",
                    "address": onchain_addr,
                },
                {
                    "type": "Ark",
                    "label": "Mainnet Ark",
                    "server": asp_origin,
                    "pubkey": ark_receiver_pub.to_string(),
                    "opaque_uri": ark_addr,
                },
            ],
        }))
        .unwrap();
        for (idx, proof_type, key) in [
            (0, ProofType::OnchainAddressSignature, &onchain_owner),
            (1, ProofType::ArkPubkeySignature, &ark_receiver),
        ] {
            profile.method_verifications.push(
                build_signature_attestation(
                    &profile.methods[idx],
                    &pin,
                    proof_type,
                    key,
                    issued_at,
                    Some(proof_expiry as i64),
                )
                .unwrap(),
            );
        }
        let signed = sign_profile(profile, &identity).unwrap();

        Self {
            secp,
            operator_pub,
            other_operator_pub,
            ln_payee,
            ln_pub,
            pin,
            onchain_addr,
            ark_addr,
            asp_origin,
            dns_expiry,
            signed,
        }
    }

    fn onchain_qr(&self) -> String {
        format!("bitcoin:{}?amount=0.00010000", self.onchain_addr)
    }

    fn ark_qr(&self) -> String {
        format!("bitcoin:?ark={}&amount=0.00010000", self.ark_addr)
    }
}

fn resolver_with_dns(
    profile_url: &str,
    dnssec_validated: bool,
) -> (tempfile::TempDir, Bip353Resolver) {
    let mut dns = MockDnsTxtResolver::new();
    dns.insert(
        "alice.user._bitcoin-payment.example.com",
        DnsTxtRecord {
            strings: vec![format!("bitcoin:?sp-profile={profile_url}")],
            dnssec_validated,
            ttl_seconds: Some(300),
        },
    );
    let dir = tempfile::tempdir().unwrap();
    let resolver = Bip353Resolver::with_dns_resolver(Arc::new(dns), dir.path())
        .with_allow_private_profile_url(true);
    (dir, resolver)
}

fn info_body(signer: PublicKey, min_vtxo: u64) -> String {
    serde_json::json!({
        "signerPubkey": signer.to_string(),
        "network": "bitcoin",
        "unilateralExitDelay": "512",
        "dust": "330",
        "vtxoMinAmount": min_vtxo.to_string(),
        "vtxoMaxAmount": "50000",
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

#[tokio::test]
async fn mainnet_preflight_public_resolver_dnssec_and_ark_policy() {
    let fx = Fixture::new();
    let mut profile_server = mockito::Server::new_async().await;
    let profile_mock = profile_server
        .mock("GET", "/profile.json")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(serde_json::to_string(&fx.signed).unwrap())
        .expect(2)
        .create_async()
        .await;
    let profile_url = format!("{}/profile.json", profile_server.url());
    let (_dir, resolver) = resolver_with_dns(&profile_url, true);

    let onchain_sender = SenderCapabilities {
        has_onchain: true,
        ..Default::default()
    };
    let onchain_req = AliasHandoffRequest {
        recipient: "alice@example.com",
        network: "mainnet",
        amount_sats: 10_000,
        sender: &onchain_sender,
        sender_ark_operator: None,
    };
    let preflight = resolve_mainnet_preflight(&resolver, &onchain_req)
        .await
        .unwrap();
    assert_eq!(preflight.network, "mainnet");
    assert_eq!(preflight.candidates.len(), 1);
    assert!(preflight.rejected.is_empty());
    assert!(preflight.candidates[0].expires_at.is_some());
    assert!(matches!(
        &preflight.candidates[0].handoff,
        QuoteResponse::Ok {
            recipient,
            qr,
            execution: None,
            ..
        } if recipient.identifier_verification == "dnssec-signed-profile"
            && recipient.profile_signature_verified
            && qr == &fx.onchain_qr()
    ));

    let ark_sender = SenderCapabilities {
        ark_server: Some(fx.asp_origin.into()),
        ..Default::default()
    };
    let mainnet_ark_req = AliasHandoffRequest {
        recipient: "alice@example.com",
        network: "mainnet",
        amount_sats: 10_000,
        sender: &ark_sender,
        sender_ark_operator: Some(fx.operator_pub.x_only_public_key().0),
    };
    let non_preflight = resolve_signed_dns_handoffs(&resolver, &mainnet_ark_req, None)
        .await
        .unwrap();
    assert!(non_preflight.candidates.is_empty());
    assert!(non_preflight
        .rejected
        .iter()
        .any(|reason| reason.contains("direct Ark handoffs require a test network")));
    profile_mock.assert_async().await;

    let (_unsigned_dir, unsigned_resolver) = resolver_with_dns(&profile_url, false);
    assert!(resolve_mainnet_preflight(&unsigned_resolver, &onchain_req)
        .await
        .is_err());
}

#[tokio::test]
async fn mainnet_preflight_onchain_ark_preview_and_rejections() {
    let fx = Fixture::new();
    let sender = SenderCapabilities {
        has_onchain: true,
        has_lightning: false,
        ark_server: Some(fx.asp_origin.into()),
    };
    let req = AliasHandoffRequest {
        recipient: "alice@example.com",
        network: "mainnet",
        amount_sats: 10_000,
        sender: &sender,
        sender_ark_operator: Some(fx.operator_pub.x_only_public_key().0),
    };

    let mut asp_server = mockito::Server::new_async().await;
    let post_mock = asp_server
        .mock("POST", mockito::Matcher::Any)
        .expect(0)
        .create_async()
        .await;
    let asp_url = asp_server.url();
    let preview_opts = || {
        DiscoveryOptions::with_ark_endpoint(ArkDiscoveryPolicy::MainnetReadOnlyPreview, &asp_url)
    };

    let ok_mock = asp_server
        .mock("GET", "/v1/info")
        .with_status(200)
        .with_body(info_body(fx.operator_pub, 1_000))
        .expect(1)
        .create_async()
        .await;
    let bundle = prepare_profile_handoffs_with_policy(
        &req,
        &fx.signed,
        &fx.pin,
        Some(fx.dns_expiry),
        None,
        preview_opts(),
    )
    .await
    .unwrap();
    assert_eq!(bundle.amount_sats, 10_000);
    assert_eq!(bundle.candidates.len(), 2);
    assert!(bundle.rejected.is_empty(), "{:?}", bundle.rejected);
    for expected in [fx.onchain_qr(), fx.ark_qr()] {
        assert!(bundle.candidates.iter().any(|c| matches!(
            &c.handoff,
            QuoteResponse::Ok { qr, execution: None, .. } if qr == &expected
        )));
    }
    ok_mock.assert_async().await;
    ok_mock.remove_async().await;

    let no_get = asp_server
        .mock("GET", "/v1/info")
        .expect(0)
        .create_async()
        .await;
    let wrong_origin_sender = SenderCapabilities {
        has_onchain: true,
        ark_server: Some("https://other-ark.example.com".into()),
        ..Default::default()
    };
    let wrong_origin_req = AliasHandoffRequest {
        sender: &wrong_origin_sender,
        ..req
    };
    let wrong_origin = prepare_profile_handoffs_with_policy(
        &wrong_origin_req,
        &fx.signed,
        &fx.pin,
        Some(fx.dns_expiry),
        None,
        preview_opts(),
    )
    .await
    .unwrap();
    assert_eq!(wrong_origin.candidates.len(), 1);
    assert!(wrong_origin.rejected.iter().any(|r| r.starts_with("ark:")));
    no_get.assert_async().await;
    no_get.remove_async().await;

    for (signer, min_vtxo) in [(fx.other_operator_pub, 1_000), (fx.operator_pub, 20_000)] {
        let m = asp_server
            .mock("GET", "/v1/info")
            .with_status(200)
            .with_body(info_body(signer, min_vtxo))
            .expect(1)
            .create_async()
            .await;
        let res = prepare_profile_handoffs_with_policy(
            &req,
            &fx.signed,
            &fx.pin,
            Some(fx.dns_expiry),
            None,
            preview_opts(),
        )
        .await
        .unwrap();
        assert_eq!(res.candidates.len(), 1);
        assert!(res.rejected.iter().any(|r| r.starts_with("ark:")));
        m.assert_async().await;
        m.remove_async().await;
    }
    post_mock.assert_async().await;
}

#[tokio::test]
async fn mainnet_preflight_lightning_invoice_revalidation_and_dns_expiry() {
    let fx = Fixture::new();
    let sender = SenderCapabilities {
        has_onchain: true,
        has_lightning: true,
        ark_server: None,
    };
    let req = AliasHandoffRequest {
        recipient: "alice@example.com",
        network: "mainnet",
        amount_sats: 10_000,
        sender: &sender,
        sender_ark_operator: None,
    };
    let mut bundle = prepare_profile_handoffs_with_policy(
        &req,
        &fx.signed,
        &fx.pin,
        Some(fx.dns_expiry),
        None,
        DiscoveryOptions::MAINNET_PREVIEW,
    )
    .await
    .unwrap();
    assert_eq!(bundle.candidates.len(), 1);

    let invoice_now = now();
    let bolt11 = InvoiceBuilder::new(Currency::Bitcoin)
        .description("mainnet preflight".into())
        .payment_hash(sha256::Hash::hash(&[7; 32]))
        .payment_secret(PaymentSecret([8; 32]))
        .min_final_cltv_expiry_delta(18)
        .amount_milli_satoshis(10_000 * 1_000)
        .timestamp(SystemTime::UNIX_EPOCH + Duration::from_secs(invoice_now))
        .expiry_time(Duration::from_secs(120))
        .build_signed(|msg| fx.secp.sign_ecdsa_recoverable(msg, &fx.ln_payee))
        .unwrap()
        .to_string();
    let ln_method = PaymentMethod::Lightning {
        label: "Lightning".into(),
        lightning_address: Some("alice@example.com".into()),
        lnurl: None,
        bolt12: None,
        receiver_pubkey: Some(fx.ln_pub.to_string()),
    };
    let recipient = match &bundle.candidates[0].handoff {
        QuoteResponse::Ok { recipient, .. } => recipient.clone(),
        _ => panic!("expected ok handoff"),
    };
    bundle.candidates.push(
        candidate(
            &req,
            &recipient,
            ln_method,
            bolt11.clone(),
            Some(fx.dns_expiry),
        )
        .unwrap(),
    );

    assert_eq!(bundle.candidates.len(), 2);
    assert_eq!(bundle.amount_sats, 10_000);
    for expected in [fx.onchain_qr(), bolt11] {
        assert!(bundle.candidates.iter().any(|c| matches!(
            &c.handoff,
            QuoteResponse::Ok { qr, execution: None, .. } if qr == &expected
        )));
    }

    let mut at_60 = bundle.clone();
    retain_fresh_candidates_at(&req, &mut at_60, invoice_now + 60);
    assert_eq!(at_60.candidates.len(), 2);

    let mut at_61 = bundle.clone();
    retain_fresh_candidates_at(&req, &mut at_61, invoice_now + 61);
    assert_eq!(at_61.candidates.len(), 1);
    assert!(!at_61.candidates.iter().any(|c| matches!(
        &c.handoff,
        QuoteResponse::Ok {
            selected_method: PaymentMethod::Lightning { .. },
            ..
        }
    )));

    let mut at_dns = bundle;
    retain_fresh_candidates_at(&req, &mut at_dns, fx.dns_expiry);
    assert!(at_dns.candidates.is_empty());
}

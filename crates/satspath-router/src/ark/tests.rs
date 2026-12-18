//! Unit tests with HTTP mocks for the Ark ASP connector, VTXO covenant tree DAG
//! verification, and settlement handoff structures (Issue #155).

use super::*;
use bitcoin::Network;

const ASP_PUBKEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const RECEIVER_PUBKEY: &str = "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

fn sample_asp_info() -> ArkAspInfo {
    ArkAspInfo {
        pubkey: ASP_PUBKEY.to_string(),
        network: "signet".to_string(),
        round_interval_secs: Some(10),
        vtxo_tree_expiry: Some(604_800),
        unilateral_exit_delay: 512,
        dust_limit_sats: 330,
        boarding_descriptor_template: Some(
            "tr(ASP_KEY,{and_v(v:pk(ASP_KEY),pk(USER_KEY)),older(512)})".to_string(),
        ),
        fees: Some(ArkFeeSchedule {
            base_fee_sats: 15,
            ppm_rate: 500, // 0.05%
            onboard_fee_sats: 250,
            offboard_fee_sats: 350,
        }),
    }
}

fn arkd_info() -> serde_json::Value {
    serde_json::json!({
        "signerPubkey": ASP_PUBKEY,
        "network": "signet",
        "sessionDuration": "10",
        "unilateralExitDelay": "512",
        "dust": "330",
        "fees": {
            "intentFee": {
                "offchainInput": "0",
                "offchainOutput": "amount * 0.001",
                "onchainInput": "250",
                "onchainOutput": "350",
            },
            "txFeeRate": "1.5",
        },
    })
}

#[tokio::test]
async fn arkd_discovery_maps_known_fields_and_rejects_oor_without_expiry() {
    for (as_strings, include_duration) in [(true, true), (false, true), (true, false)] {
        let mut wire = arkd_info();
        if !as_strings {
            wire["unilateralExitDelay"] = serde_json::json!(512);
            wire["dust"] = serde_json::json!(330);
            wire["sessionDuration"] = serde_json::json!(604_800);
        }
        if !include_duration {
            wire.as_object_mut().unwrap().remove("sessionDuration");
        }
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/v1/info")
            .with_status(200)
            .with_body(wire.to_string())
            .expect(2)
            .create_async()
            .await;
        let client = LiveArkAspClient::new_for_test(server.url(), ArkNetwork::Signet);
        let info = client.get_asp_info().await.unwrap();
        assert_eq!(info.pubkey, ASP_PUBKEY);
        assert_eq!(info.network, "signet");
        assert_eq!(info.unilateral_exit_delay, 512);
        assert_eq!(info.dust_limit_sats, 330);
        assert_eq!(info.round_interval_secs, None);
        assert_eq!(info.vtxo_tree_expiry, None);
        assert_eq!(info.boarding_descriptor_template, None);
        assert_eq!(info.fees, None);
        assert!(info.estimate_transfer_fee(100_000).is_err());
        let error = client
            .build_oor_handoff(&format!("{}:0", "aa".repeat(32)), RECEIVER_PUBKEY, 100_000)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("expiry unavailable"), "{error}");
        mock.assert_async().await;
    }
}

#[tokio::test]
async fn arkd_discovery_rejects_invalid_wire_data() {
    let mut cases = vec![serde_json::to_value(sample_asp_info()).unwrap()];
    for (field, value) in [
        ("signerPubkey", serde_json::json!("invalid")),
        ("unilateralExitDelay", serde_json::json!(0)),
        ("unilateralExitDelay", serde_json::json!("-1")),
        (
            "unilateralExitDelay",
            serde_json::json!("9223372036854775808"),
        ),
        ("dust", serde_json::json!(-1)),
        ("dust", serde_json::json!(1.5)),
        ("dust", serde_json::json!("invalid")),
        ("vtxoMinAmount", serde_json::json!(-1)),
        ("vtxoMaxAmount", serde_json::json!("-2")),
        (
            "fees",
            serde_json::json!({"base_fee_sats": 0, "ppm_rate": 0}),
        ),
    ] {
        let mut wire = arkd_info();
        wire[field] = value;
        cases.push(wire);
    }
    for field in ["signerPubkey", "unilateralExitDelay", "dust", "fees"] {
        let mut wire = arkd_info();
        wire.as_object_mut().unwrap().remove(field);
        cases.push(wire);
    }
    for wire in cases {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/v1/info")
            .with_status(200)
            .with_body(wire.to_string())
            .create_async()
            .await;
        let client = LiveArkAspClient::new_for_test(server.url(), ArkNetwork::Signet);
        assert!(client.get_asp_info().await.is_err(), "{wire}");
        mock.assert_async().await;
    }
}

#[tokio::test]
async fn ark_dns_handoffs_enforce_the_vtxo_range_from_live_discovery() {
    use bech32::ToBase32;
    use bitcoin::secp256k1::PublicKey;
    use satspath_core::bip353::{parse_bip353_name, Bip353Resolution};

    let mut wire = arkd_info();
    wire["vtxoMinAmount"] = serde_json::json!("1000");
    wire["vtxoMaxAmount"] = serde_json::json!(2000);
    let mut server = mockito::Server::new_async().await;
    let mock = server
        .mock("GET", "/v1/info")
        .with_status(200)
        .with_body(wire.to_string())
        .create_async()
        .await;
    let discovery = LiveArkAspClient::new_for_test(server.url(), ArkNetwork::Signet)
        .get_asp_discovery()
        .await
        .unwrap();
    mock.assert_async().await;

    let operator: PublicKey = ASP_PUBKEY.parse().unwrap();
    let receiver: PublicKey = RECEIVER_PUBKEY.parse().unwrap();
    let mut bytes = vec![0];
    bytes.extend(operator.x_only_public_key().0.serialize());
    bytes.extend(receiver.x_only_public_key().0.serialize());
    let address = bech32::encode("tark", bytes.to_base32(), bech32::Variant::Bech32m).unwrap();
    let resolution = Bip353Resolution {
        name: parse_bip353_name("rail-test@example.com").unwrap(),
        bitcoin_uri: format!("bitcoin:?ark={address}"),
        dnssec_validated: true,
        ttl_seconds: Some(300),
        resolved_at: chrono::Utc::now().timestamp(),
        warnings: vec![],
    };
    let accepts = |sats| {
        crate::ark_receive::ark_handoff_from_bip353(
            &resolution,
            sats,
            ArkNetwork::Signet,
            operator,
            &discovery,
        )
        .is_ok()
    };
    assert_eq!(
        [accepts(999), accepts(1_000), accepts(2_000), accepts(2_001)],
        [false, true, true, false]
    );
}

#[test]
fn asp_info_validates_optional_timing_and_explicit_fee_schedule() {
    let mut info = sample_asp_info();
    assert_eq!(info.estimate_transfer_fee(100_000).unwrap(), 65);
    info.round_interval_secs = None;
    info.vtxo_tree_expiry = None;
    info.validate().unwrap();
    info.round_interval_secs = Some(0);
    assert!(info.validate().is_err());
    info.round_interval_secs = Some(10);
    info.vtxo_tree_expiry = Some(0);
    assert!(info.validate().is_err());
}

#[tokio::test]
async fn test_live_ark_asp_connector_oor_and_forfeit_round_submission() {
    let mut server = mockito::Server::new_async().await;
    let info = sample_asp_info();

    let oor_response = ArkSubmitTxResponse {
        ark_txid: "11".repeat(32),
        final_ark_tx: "wallet-cosigned-ark-tx".to_string(),
        signed_checkpoint_txs: vec!["wallet-cosigned-checkpoint".to_string()],
    };
    let tx_request = ArkSettlementSubmission::Transaction(ArkSubmitTxRequest {
        signed_ark_tx: "wallet-signed-ark-tx".to_string(),
        checkpoint_txs: vec!["wallet-checkpoint".to_string()],
    });
    let oor_mock = server
        .mock("POST", "/v1/tx/submit")
        .match_body(mockito::Matcher::Json(serde_json::json!({
            "signedArkTx": "wallet-signed-ark-tx",
            "checkpointTxs": ["wallet-checkpoint"],
        })))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(serde_json::to_string(&oor_response).unwrap())
        .create_async()
        .await;

    let round_response = ArkRegisterIntentResponse {
        intent_id: "intent_42".to_string(),
    };
    let intent_request = ArkSettlementSubmission::Intent(ArkRegisterIntentRequest {
        intent: ArkIntent {
            proof: "wallet-bip322-proof".to_string(),
            message: "wallet-intent-message".to_string(),
        },
    });
    let round_mock = server
        .mock("POST", "/v1/batch/registerIntent")
        .match_body(mockito::Matcher::Json(serde_json::json!({
            "intent": {"proof": "wallet-bip322-proof", "message": "wallet-intent-message"},
        })))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(serde_json::to_string(&round_response).unwrap())
        .expect(2)
        .create_async()
        .await;

    let client = LiveArkAspClient::new_for_test(server.url(), ArkNetwork::Signet);

    // Submit a wallet-provided OOR handoff with independently known parameters.
    let sender_vtxo = format!("{}:0", "aa".repeat(32));
    let oor_handoff = sample_oor(client.server_url());
    let submitted_oor = client
        .submit_settlement_handoff(&info, &oor_handoff, &tx_request)
        .await
        .unwrap();
    assert_eq!(
        submitted_oor.receipt().unwrap().vtxo_txid,
        Some("11".repeat(32))
    );
    assert_eq!(
        submitted_oor,
        ArkSettlementSubmissionResponse::Transaction(oor_response)
    );

    // 3. Build and submit an In-Round Forfeit settlement handoff (Arkade Money compatible)
    let forfeit_handoff = ArkSettlementHandoff::InRoundForfeit(ArkForfeitHandoff {
        server_url: client.server_url().to_string(),
        round_id: "round_42".to_string(),
        input_vtxo_outpoint: sender_vtxo,
        connector_outpoint: format!("{}:1", "bb".repeat(32)),
        forfeit_psbt_base64: "cHNidP8BAHECAAAAAQ==".to_string(),
        new_vtxo_tree_root: "22".repeat(32),
        asp_pubkey: ASP_PUBKEY.to_string(),
        receiver_pubkey: RECEIVER_PUBKEY.to_string(),
        amount_sats: 50_000,
    });
    let submitted_round = client
        .submit_settlement_handoff(&info, &forfeit_handoff, &intent_request)
        .await
        .unwrap();
    assert_eq!(submitted_round.receipt().unwrap().status, "registered");
    assert_eq!(
        submitted_round,
        ArkSettlementSubmissionResponse::Intent(round_response)
    );

    // Boarding also registers a wallet-provided intent; the handoff itself is not posted.
    let mut boarding = sample_boarding();
    boarding.server_url = server.url();
    let submitted_boarding = client
        .submit_settlement_handoff(
            &info,
            &ArkSettlementHandoff::Boarding(boarding),
            &intent_request,
        )
        .await
        .unwrap();
    assert_eq!(
        submitted_boarding.receipt().unwrap().submission_id,
        "intent_42"
    );

    oor_mock.assert_async().await;
    round_mock.assert_async().await;
}

fn sample_boarding() -> ArkBoardingHandoff {
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let key = bitcoin::secp256k1::XOnlyPublicKey::from_str(&RECEIVER_PUBKEY[2..]).unwrap();
    let address = Address::p2tr(&secp, key, None, Network::Signet).to_string();
    ArkBoardingHandoff {
        server_url: "https://ark.satspath.dev".to_string(),
        boarding_address: address.clone(),
        asp_pubkey: ASP_PUBKEY.to_string(),
        user_pubkey: RECEIVER_PUBKEY.to_string(),
        exit_delay: 512,
        amount_sats: 10_000,
        bip21_uri: format!("bitcoin:{address}?amount=0.0001"),
    }
}

#[test]
fn boarding_checks_address_amount_network_delay_keys_and_dust() {
    let info = sample_asp_info();
    let valid = sample_boarding();
    assert!(ArkSettlementHandoff::Boarding(valid.clone())
        .validate(&info)
        .is_ok());

    let mut cases = Vec::new();
    let mut b = valid.clone();
    b.amount_sats = 100;
    cases.push((b, "below ASP dust limit"));
    let mut b = valid.clone();
    b.asp_pubkey = RECEIVER_PUBKEY.to_string();
    cases.push((b, "ASP pubkey mismatch"));
    let mut b = valid.clone();
    b.user_pubkey = "invalid".to_string();
    cases.push((b, "invalid boarding user_pubkey"));
    let mut b = valid.clone();
    b.boarding_address = "not-an-address".to_string();
    cases.push((b, "invalid boarding address"));
    let mut b = valid.clone();
    // Use a valid mainnet address to test the network boundary, not a checksum error.
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let key = bitcoin::secp256k1::XOnlyPublicKey::from_str(&RECEIVER_PUBKEY[2..]).unwrap();
    b.boarding_address = Address::p2tr(&secp, key, None, Network::Bitcoin).to_string();
    b.bip21_uri = format!("bitcoin:{}?amount=0.0001", b.boarding_address);
    cases.push((b, "boarding address network mismatch"));
    let mut b = valid.clone();
    let other_key = bitcoin::secp256k1::XOnlyPublicKey::from_str(&ASP_PUBKEY[2..]).unwrap();
    let other_address = Address::p2tr(&secp, other_key, None, Network::Signet);
    b.bip21_uri = format!("bitcoin:{other_address}?amount=0.0001");
    cases.push((b, "BIP-21 address mismatch"));
    let mut b = valid.clone();
    b.exit_delay += 1;
    cases.push((b, "exit delay mismatch"));
    for query in [
        "amount=0.0002",
        "amount=-1",
        "amount=0.000000001",
        "amount=NaN",
        "",
        "amount=0.0002&amount=0.0001",
        "amount=0.0001&req-unknown=x",
    ] {
        let mut b = valid.clone();
        b.bip21_uri = format!("bitcoin:{}?{query}", b.boarding_address);
        assert!(
            ArkSettlementHandoff::Boarding(b).validate(&info).is_err(),
            "{query}"
        );
    }
    for (b, expected) in cases {
        let error = ArkSettlementHandoff::Boarding(b)
            .validate(&info)
            .unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
    }
    let mut regtest_info = info.clone();
    regtest_info.network = "regtest".to_string();
    assert!(ArkSettlementHandoff::Boarding(valid)
        .validate(&regtest_info)
        .is_err());
}

#[test]
fn test_ark_vtxo_covenant_tree_dag_verification() {
    let root_txid = "01".repeat(32);
    let branch_left = "02".repeat(32);
    let branch_right = "03".repeat(32);
    let leaf_alice = "04".repeat(32);
    let leaf_bob = "05".repeat(32);

    let dag = vec![
        ArkVtxoTreeNode {
            txid: root_txid.clone(),
            parent_txid: None,
            vout: 0,
            amount_sats: 100_000,
            asp_cosign_pubkey: ASP_PUBKEY.to_string(),
            receiver_pubkey: None,
            expiry_sequence: 1008,
            children: vec![branch_left.clone(), branch_right.clone()],
        },
        ArkVtxoTreeNode {
            txid: branch_left.clone(),
            parent_txid: Some(root_txid.clone()),
            vout: 0,
            amount_sats: 60_000,
            asp_cosign_pubkey: ASP_PUBKEY.to_string(),
            receiver_pubkey: None,
            expiry_sequence: 1008,
            children: vec![leaf_alice.clone(), leaf_bob.clone()],
        },
        ArkVtxoTreeNode {
            txid: branch_right.clone(),
            parent_txid: Some(root_txid.clone()),
            vout: 1,
            amount_sats: 40_000,
            asp_cosign_pubkey: ASP_PUBKEY.to_string(),
            receiver_pubkey: Some(RECEIVER_PUBKEY.to_string()),
            expiry_sequence: 1008,
            children: Vec::new(),
        },
        ArkVtxoTreeNode {
            txid: leaf_alice.clone(),
            parent_txid: Some(branch_left.clone()),
            vout: 0,
            amount_sats: 35_000,
            asp_cosign_pubkey: ASP_PUBKEY.to_string(),
            receiver_pubkey: Some(RECEIVER_PUBKEY.to_string()),
            expiry_sequence: 1008,
            children: Vec::new(),
        },
        ArkVtxoTreeNode {
            txid: leaf_bob.clone(),
            parent_txid: Some(branch_left.clone()),
            vout: 1,
            amount_sats: 25_000,
            asp_cosign_pubkey: ASP_PUBKEY.to_string(),
            receiver_pubkey: Some(RECEIVER_PUBKEY.to_string()),
            expiry_sequence: 1008,
            children: Vec::new(),
        },
    ];

    // 1. Valid path from root -> branch_left -> leaf_alice passes
    verify_ark_vtxo_dag(
        &dag,
        &root_txid,
        ASP_PUBKEY,
        RECEIVER_PUBKEY,
        &leaf_alice,
        35_000,
    )
    .expect("valid VTXO covenant tree DAG must verify");

    for receiver in [
        None,
        Some(ASP_PUBKEY.to_string()),
        Some("invalid".to_string()),
    ] {
        let mut wrong = dag.clone();
        wrong[3].receiver_pubkey = receiver;
        assert!(verify_ark_vtxo_dag(
            &wrong,
            &root_txid,
            ASP_PUBKEY,
            RECEIVER_PUBKEY,
            &leaf_alice,
            35_000
        )
        .unwrap_err()
        .to_string()
        .contains("receiver pubkey mismatch"));
    }
    assert!(
        verify_ark_vtxo_dag(&dag, &root_txid, ASP_PUBKEY, "invalid", &leaf_alice, 35_000).is_err()
    );
    let mut internal = dag.clone();
    internal[1].receiver_pubkey = Some(RECEIVER_PUBKEY.to_string());
    assert!(verify_ark_vtxo_dag(
        &internal,
        &root_txid,
        ASP_PUBKEY,
        RECEIVER_PUBKEY,
        &branch_left,
        35_000
    )
    .unwrap_err()
    .to_string()
    .contains("must be a leaf"));

    // 2. Under-funded target leaf fails closed
    assert!(verify_ark_vtxo_dag(
        &dag,
        &root_txid,
        ASP_PUBKEY,
        RECEIVER_PUBKEY,
        &leaf_alice,
        36_000
    )
    .is_err());

    // 3. Value inflation (children sum > parent amount) fails closed
    let mut inflated = dag.clone();
    inflated[4].amount_sats = 30_000; // 35_000 + 30_000 = 65_000 > 60_000
    assert!(verify_ark_vtxo_dag(
        &inflated,
        &root_txid,
        ASP_PUBKEY,
        RECEIVER_PUBKEY,
        &leaf_alice,
        35_000
    )
    .is_err());
}

#[test]
fn unavailable_fee_schedule_is_distinct_from_explicit_zero_fees() {
    let info = serde_json::to_value(sample_asp_info()).unwrap();
    assert!(serde_json::from_value::<ArkAspInfo>(info.clone()).is_ok());
    let mut missing = info.clone();
    missing.as_object_mut().unwrap().remove("fees");
    let unknown = serde_json::from_value::<ArkAspInfo>(missing).unwrap();
    assert_eq!(unknown.fees, None);
    assert!(unknown.estimate_transfer_fee(100_000).is_err());
    for field in [
        "base_fee_sats",
        "ppm_rate",
        "onboard_fee_sats",
        "offboard_fee_sats",
    ] {
        let mut missing = info.clone();
        let fees = missing["fees"].as_object_mut().unwrap();
        let value = fees.remove(field).unwrap();
        assert!(
            serde_json::from_value::<ArkAspInfo>(missing.clone()).is_err(),
            "{field}"
        );
        missing["fees"]
            .as_object_mut()
            .unwrap()
            .insert(format!("renamed_{field}"), value);
        assert!(
            serde_json::from_value::<ArkAspInfo>(missing).is_err(),
            "{field}"
        );
    }
    let mut zero = info;
    for value in zero["fees"].as_object_mut().unwrap().values_mut() {
        *value = serde_json::json!(0);
    }
    assert_eq!(
        serde_json::from_value::<ArkAspInfo>(zero)
            .unwrap()
            .estimate_transfer_fee(100_000)
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn asp_info_rejects_wrong_network_and_requires_mainnet_opt_in() {
    for (advertised, expected, opt_in, valid) in [
        ("signet", ArkNetwork::Signet, false, true),
        ("regtest", ArkNetwork::Signet, false, false),
        ("testnet", ArkNetwork::Signet, false, false),
        ("mutinynet", ArkNetwork::Signet, false, false),
        ("mutinynet", ArkNetwork::Mutinynet, false, true),
        ("bitcoin", ArkNetwork::Bitcoin, false, false),
        ("mainnet", ArkNetwork::Bitcoin, false, false),
        ("bitcoin", ArkNetwork::Bitcoin, true, true),
        ("mainnet", ArkNetwork::Bitcoin, true, true),
        ("bitcoin", ArkNetwork::Signet, true, false),
    ] {
        let mut server = mockito::Server::new_async().await;
        let mut info = arkd_info();
        info["network"] = serde_json::json!(advertised);
        let mock = server
            .mock("GET", "/v1/info")
            .with_status(200)
            .with_body(serde_json::to_string(&info).unwrap())
            .create_async()
            .await;
        let client =
            LiveArkAspClient::new_for_test(server.url(), expected).with_mainnet_execution(opt_in);
        assert_eq!(
            client.get_asp_info().await.is_ok(),
            valid,
            "{advertised}, {expected:?}, {opt_in}"
        );
        mock.assert_async().await;
    }
}

fn sample_oor(server_url: &str) -> ArkSettlementHandoff {
    ArkSettlementHandoff::OutOfRound(ArkOorPaymentRequest {
        server_url: server_url.to_string(),
        asp_pubkey: ASP_PUBKEY.to_string(),
        sender_vtxo_outpoint: format!("{}:0", "aa".repeat(32)),
        receiver_pubkey: RECEIVER_PUBKEY.to_string(),
        amount_sats: 100_000,
        fee_sats: 65,
        vtxo_tree_expiry: 604_800,
        ark_uri: "ark:wallet-handoff".to_string(),
    })
}

fn sample_forfeit(server_url: &str) -> ArkSettlementHandoff {
    ArkSettlementHandoff::InRoundForfeit(ArkForfeitHandoff {
        server_url: server_url.to_string(),
        round_id: "round_42".to_string(),
        input_vtxo_outpoint: format!("{}:0", "aa".repeat(32)),
        connector_outpoint: format!("{}:1", "bb".repeat(32)),
        forfeit_psbt_base64: "wallet-forfeit-psbt".to_string(),
        new_vtxo_tree_root: "22".repeat(32),
        asp_pubkey: ASP_PUBKEY.to_string(),
        receiver_pubkey: RECEIVER_PUBKEY.to_string(),
        amount_sats: 50_000,
    })
}

fn wallet_transaction() -> ArkSettlementSubmission {
    ArkSettlementSubmission::Transaction(ArkSubmitTxRequest {
        signed_ark_tx: "wallet-signed-ark-tx".to_string(),
        checkpoint_txs: vec!["wallet-checkpoint".to_string()],
    })
}

fn wallet_intent() -> ArkSettlementSubmission {
    ArkSettlementSubmission::Intent(ArkRegisterIntentRequest {
        intent: ArkIntent {
            proof: "wallet-bip322-proof".to_string(),
            message: "wallet-intent-message".to_string(),
        },
    })
}

#[tokio::test]
async fn submissions_reject_foreign_asp_and_network_before_posting() {
    let mut server = mockito::Server::new_async().await;
    let post = server
        .mock("POST", mockito::Matcher::Any)
        .expect(0)
        .create_async()
        .await;
    let client = LiveArkAspClient::new_for_test(server.url(), ArkNetwork::Signet);
    let mut boarding = sample_boarding();
    boarding.server_url = "https://other-asp.example".to_string();
    for (handoff, payload) in [
        (
            sample_oor("https://other-asp.example"),
            wallet_transaction(),
        ),
        (sample_forfeit("https://other-asp.example"), wallet_intent()),
        (ArkSettlementHandoff::Boarding(boarding), wallet_intent()),
    ] {
        let error = client
            .submit_settlement_handoff(&sample_asp_info(), &handoff, &payload)
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not match configured client ASP"),
            "{error}"
        );
    }
    for network in ["regtest", "bitcoin", "mainnet"] {
        let mut info = sample_asp_info();
        info.network = network.to_string();
        for (handoff, payload) in [
            (sample_oor(&server.url()), wallet_transaction()),
            (sample_forfeit(&server.url()), wallet_intent()),
        ] {
            assert!(client
                .submit_settlement_handoff(&info, &handoff, &payload)
                .await
                .unwrap_err()
                .to_string()
                .contains("network"));
        }
    }
    let mainnet = LiveArkAspClient::new_for_test(server.url(), ArkNetwork::Bitcoin);
    let mut info = sample_asp_info();
    info.network = "mainnet".to_string();
    for (handoff, payload) in [
        (sample_oor(&server.url()), wallet_transaction()),
        (sample_forfeit(&server.url()), wallet_intent()),
    ] {
        assert!(mainnet
            .submit_settlement_handoff(&info, &handoff, &payload)
            .await
            .unwrap_err()
            .to_string()
            .contains("explicit opt-in"));
    }
    for (handoff, payload) in [
        (sample_oor(&server.url()), wallet_intent()),
        (sample_forfeit(&server.url()), wallet_transaction()),
        (
            sample_oor(&server.url()),
            ArkSettlementSubmission::Transaction(ArkSubmitTxRequest {
                signed_ark_tx: String::new(),
                checkpoint_txs: vec!["wallet-checkpoint".to_string()],
            }),
        ),
        (
            sample_forfeit(&server.url()),
            ArkSettlementSubmission::Intent(ArkRegisterIntentRequest {
                intent: ArkIntent {
                    proof: String::new(),
                    message: "wallet-message".to_string(),
                },
            }),
        ),
    ] {
        assert!(client
            .submit_settlement_handoff(&sample_asp_info(), &handoff, &payload)
            .await
            .is_err());
    }
    post.assert_async().await;
}

#[tokio::test]
async fn submission_rejects_malformed_endpoint_responses() {
    for body in [
        serde_json::json!({"arkTxid":"zz".repeat(32), "finalArkTx":"wallet-tx", "signedCheckpointTxs":["wallet-checkpoint"]}),
        serde_json::json!({"arkTxid":"11".repeat(31), "finalArkTx":"wallet-tx", "signedCheckpointTxs":["wallet-checkpoint"]}),
        serde_json::json!({"arkTxid":"11".repeat(32), "finalArkTx":"", "signedCheckpointTxs":["wallet-checkpoint"]}),
        serde_json::json!({"submission_id":"old-api", "status":"cosigned", "vtxo_txid":"11".repeat(32)}),
    ] {
        let mut server = mockito::Server::new_async().await;
        let post = server
            .mock("POST", "/v1/tx/submit")
            .with_status(200)
            .with_body(body.to_string())
            .create_async()
            .await;
        let client = LiveArkAspClient::new_for_test(server.url(), ArkNetwork::Signet);
        assert!(client
            .submit_settlement_handoff(
                &sample_asp_info(),
                &sample_oor(&server.url()),
                &wallet_transaction()
            )
            .await
            .is_err());
        post.assert_async().await;
    }
    let mut server = mockito::Server::new_async().await;
    let post = server
        .mock("POST", "/v1/batch/registerIntent")
        .with_status(200)
        .with_body(r#"{"intentId":" "}"#)
        .create_async()
        .await;
    let client = LiveArkAspClient::new_for_test(server.url(), ArkNetwork::Signet);
    assert!(client
        .submit_settlement_handoff(
            &sample_asp_info(),
            &sample_forfeit(&server.url()),
            &wallet_intent()
        )
        .await
        .is_err());
    post.assert_async().await;
}

#[test]
fn receipt_validation_and_asp_url_normalization() {
    let mut receipt = ArkRoundSubmissionReceipt {
        submission_id: "intent_42".to_string(),
        status: "registered".to_string(),
        vtxo_txid: None,
    };
    assert!(receipt.validate().is_ok());
    receipt.status = "unknown".to_string();
    assert!(receipt.validate().is_err());
    receipt.status = "registered".to_string();
    receipt.submission_id = " ".to_string();
    assert!(receipt.validate().is_err());
    assert_eq!(
        normalized_server_url("https://ASP.example:443/path/").unwrap(),
        normalized_server_url("https://asp.example/path").unwrap()
    );
    assert_ne!(
        normalized_server_url("https://asp.example/path").unwrap(),
        normalized_server_url("https://asp.example/other").unwrap()
    );
    for url in [
        "https://asp.example/?query=1",
        "https://asp.example/#fragment",
        "https://user@asp.example",
        "file:///tmp/asp",
    ] {
        assert!(normalized_server_url(url).is_err());
    }
    let client = LiveArkAspClient::new("http://127.0.0.1", ArkNetwork::Regtest);
    assert!(client
        .validate_endpoint("http://127.0.0.1/v1/info")
        .is_err());
    assert!(client
        .validate_endpoint("https://127.0.0.1/v1/info")
        .is_err());
}

#[tokio::test]
async fn readiness_ark_discovery_failure_or_rotation_cannot_prepare_a_handoff() {
    use bech32::ToBase32;
    use bitcoin::secp256k1::PublicKey;
    use satspath_core::{
        bip353::{parse_bip353_name, Bip353Resolution},
        sdk_handoff::{HandoffRail, HandoffRequest},
    };

    let mut server = mockito::Server::new_async().await;
    let client = LiveArkAspClient::new_for_test(server.url(), ArkNetwork::Mutinynet);
    let outage = server
        .mock("GET", "/v1/info")
        .with_status(503)
        .create_async()
        .await;
    assert!(client
        .get_asp_discovery()
        .await
        .unwrap_err()
        .to_string()
        .contains("503"));
    outage.assert_async().await;
    outage.remove_async().await;

    let operator: PublicKey = ASP_PUBKEY.parse().unwrap();
    let receiver: PublicKey = RECEIVER_PUBKEY.parse().unwrap();
    let bytes = [
        vec![0],
        operator.x_only_public_key().0.serialize().to_vec(),
        receiver.x_only_public_key().0.serialize().to_vec(),
    ]
    .concat();
    let address = bech32::encode("tark", bytes.to_base32(), bech32::Variant::Bech32m).unwrap();
    let now = chrono::Utc::now().timestamp();
    let request = HandoffRequest {
        alias: "rail-test@example.com".into(),
        amount_sats: 1_000,
        network: ArkNetwork::Mutinynet,
        rail: HandoffRail::Ark,
    };
    let resolution = Bip353Resolution {
        name: parse_bip353_name(&request.alias).unwrap(),
        bitcoin_uri: format!("bitcoin:?ark={address}"),
        dnssec_validated: true,
        ttl_seconds: Some(60),
        resolved_at: now,
        warnings: vec![],
    };
    let prepare = |request: &HandoffRequest<ArkNetwork>, discovery: &ArkAspDiscovery| {
        crate::sdk_ark::prepare_ark_dns_handoff_at(request, &resolution, discovery, operator, now)
    };

    let mut wire = arkd_info();
    wire["network"] = serde_json::json!("mutinynet");
    let initial = server
        .mock("GET", "/v1/info")
        .with_body(wire.to_string())
        .create_async()
        .await;
    let first = client.get_asp_discovery().await.unwrap();
    assert!(prepare(&request, &first).is_ok());
    assert!(prepare(
        &HandoffRequest {
            network: ArkNetwork::Bitcoin,
            ..request.clone()
        },
        &first
    )
    .is_err());
    initial.assert_async().await;
    initial.remove_async().await;

    wire["fees"]["intentFee"]["offchainOutput"] = serde_json::json!("amount * 0.002");
    wire["vtxoMinAmount"] = serde_json::json!(1001);
    let updated = server
        .mock("GET", "/v1/info")
        .with_body(wire.to_string())
        .create_async()
        .await;
    let changed = client.get_asp_discovery().await.unwrap();
    assert!(changed
        .info()
        .estimate_transfer_fee(request.amount_sats)
        .is_err());
    assert!(
        prepare(&request, &changed).is_err(),
        "new minimum must be enforced"
    );
    updated.assert_async().await;
    updated.remove_async().await;

    wire["vtxoMinAmount"] = serde_json::json!(1);
    wire["signerPubkey"] = serde_json::json!(RECEIVER_PUBKEY);
    let rotated = server
        .mock("GET", "/v1/info")
        .with_body(wire.to_string())
        .create_async()
        .await;
    let changed = client.get_asp_discovery().await.unwrap();
    assert!(
        prepare(&request, &changed).is_err(),
        "rotated key must fail the original pin"
    );
    rotated.assert_async().await;
}

#[tokio::test]
async fn readiness_ark_discovery_times_out_waiting_for_response() {
    use std::time::Duration;
    use tokio::{io::AsyncReadExt, net::TcpListener, time::timeout};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let responder = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.read_exact(&mut [0; 1]).await.unwrap();
        std::future::pending::<()>().await;
    });
    let client = LiveArkAspClient::new_for_test(format!("http://{endpoint}"), ArkNetwork::Signet);
    let failure = timeout(Duration::from_secs(13), client.get_asp_discovery())
        .await
        .expect("the ASP client must enforce its own deadline")
        .unwrap_err();
    assert!(failure.chain().any(|cause| cause
        .downcast_ref::<reqwest::Error>()
        .is_some_and(reqwest::Error::is_timeout)));
    responder.abort();
}

#[tokio::test]
async fn mainnet_preview_discovery_reads_bitcoin_info_without_enabling_execution() {
    for advertised in ["bitcoin", "mainnet"] {
        let mut server = mockito::Server::new_async().await;
        let mut wire = arkd_info();
        wire["network"] = serde_json::json!(advertised);
        wire["vtxoMinAmount"] = serde_json::json!("1000");
        wire["vtxoMaxAmount"] = serde_json::json!("50000");
        let get_mock = server
            .mock("GET", "/v1/info")
            .with_status(200)
            .with_body(wire.to_string())
            .expect(3)
            .create_async()
            .await;
        let post_mock = server
            .mock("POST", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;

        let client = LiveArkAspClient::new_for_test(server.url(), ArkNetwork::Bitcoin);
        let discovery = client.get_mainnet_preview_discovery().await.unwrap();
        assert_eq!(discovery.info().pubkey, ASP_PUBKEY);
        assert_eq!(discovery.info().network, advertised);
        assert!(discovery.validate_vtxo_amount(1_000).is_ok());
        assert!(discovery.validate_vtxo_amount(999).is_err());
        assert!(discovery.validate_vtxo_amount(50_001).is_err());

        // Normal discovery and submission network validation still refuse mainnet on the same client.
        assert!(client
            .get_asp_discovery()
            .await
            .unwrap_err()
            .to_string()
            .contains("explicit opt-in"));
        assert!(client
            .get_asp_info()
            .await
            .unwrap_err()
            .to_string()
            .contains("explicit opt-in"));
        assert!(client
            .validate_network(discovery.info())
            .unwrap_err()
            .to_string()
            .contains("explicit opt-in"));
        assert!(client
            .submit_settlement_handoff(
                discovery.info(),
                &sample_oor(&server.url()),
                &wallet_transaction(),
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("explicit opt-in"));

        get_mock.assert_async().await;
        post_mock.assert_async().await;
    }

    // Mismatched advertised network is rejected.
    for advertised in ["signet", "testnet", "regtest", "mutinynet"] {
        let mut server = mockito::Server::new_async().await;
        let mut wire = arkd_info();
        wire["network"] = serde_json::json!(advertised);
        let mock = server
            .mock("GET", "/v1/info")
            .with_status(200)
            .with_body(wire.to_string())
            .expect(1)
            .create_async()
            .await;
        let client = LiveArkAspClient::new_for_test(server.url(), ArkNetwork::Bitcoin);
        assert!(client
            .get_mainnet_preview_discovery()
            .await
            .unwrap_err()
            .to_string()
            .contains("network"));
        mock.assert_async().await;
    }

    // Non-Bitcoin client and non-test loopback constructor fail closed before making requests.
    let mut server = mockito::Server::new_async().await;
    let no_http = server
        .mock("GET", "/v1/info")
        .expect(0)
        .create_async()
        .await;
    let signet_client = LiveArkAspClient::new_for_test(server.url(), ArkNetwork::Signet);
    assert!(signet_client.get_mainnet_preview_discovery().await.is_err());
    let production_client = LiveArkAspClient::new(server.url(), ArkNetwork::Bitcoin);
    assert!(production_client
        .get_mainnet_preview_discovery()
        .await
        .is_err());
    no_http.assert_async().await;
}

#[tokio::test]
#[ignore = "requires HTTPS access to the public Arkade mainnet ASP"]
async fn public_mainnet_preview_discovery() -> Result<()> {
    let client = LiveArkAspClient::new("https://arkade.computer", ArkNetwork::Bitcoin);
    let discovery = client.get_mainnet_preview_discovery().await?;

    assert_eq!(
        ArkNetwork::from_asp_name(&discovery.info().network)?,
        ArkNetwork::Bitcoin
    );

    let err = client
        .validate_network(discovery.info())
        .expect_err("mainnet execution must require explicit opt-in");
    assert!(err.to_string().contains("opt-in"));

    discovery.validate_vtxo_amount(1000)?;
    Ok(())
}

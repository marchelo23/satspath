use std::{io::Read, path::Path};

use anyhow::{bail, ensure, Context, Result};
use satspath_router::{
    alias_handoffs::{
        resolve_dns_handoffs, resolve_profile_handoffs, AliasHandoffRequest, ResolvedHandoffs,
    },
    direct_fees::{select_lowest_direct_fee, DirectFeeRequest},
    fee_book::{bind_fee_estimates, FeeBook, FeeEstimate, FeeSender},
    PaymentRail, PaymentUrgency, QuoteResponse,
};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PreflightSender {
    #[serde(default)]
    onchain: bool,
    #[serde(default)]
    lightning: bool,
    ark_server: Option<String>,
    ark_operator: Option<String>,
}

fn report_preflight_rails(requested: &[PaymentRail], prepared: &[PaymentRail]) -> Result<()> {
    ensure!(
        !requested.is_empty(),
        "sender must request at least one payment rail"
    );
    let mut missing = Vec::new();
    for &rail in requested {
        let label = rail.as_str();
        if prepared.contains(&rail) {
            eprintln!("mainnet-preflight: {label}: ok");
        } else {
            eprintln!("mainnet-preflight: {label}: missing");
            missing.push(label);
        }
    }
    if !missing.is_empty() {
        bail!(
            "mainnet preflight missing requested rail(s): {}",
            missing.join(", ")
        );
    }
    Ok(())
}

/// Run a mainnet preflight resolution against requested rails and report per-rail status.
pub async fn cmd_mainnet_preflight(
    sender_file: &Path,
    recipient: &str,
    amount_sats: u64,
) -> Result<()> {
    let raw: PreflightSender = read_book(sender_file)?;
    let fee_sender = FeeSender {
        onchain: raw.onchain,
        lightning: raw.lightning,
        ark_server: raw.ark_server,
        ark_operator: raw.ark_operator,
    };
    let (sender, operator) = fee_sender.capabilities()?;
    let mut requested = Vec::new();
    if sender.has_onchain {
        requested.push(PaymentRail::Onchain);
    }
    if sender.has_lightning {
        requested.push(PaymentRail::Lightning);
    }
    if sender.ark_server.is_some() {
        requested.push(PaymentRail::Ark);
    }
    ensure!(
        !requested.is_empty(),
        "sender must request at least one payment rail"
    );

    let request = AliasHandoffRequest {
        recipient,
        amount_sats,
        network: "mainnet",
        sender: &sender,
        sender_ark_operator: operator,
    };
    let resolver = satspath_core::Bip353Resolver::new(super::satspath_dir());
    let resolved: ResolvedHandoffs =
        satspath_router::alias_handoffs::resolve_mainnet_preflight(&resolver, &request).await?;
    println!("{}", serde_json::to_string(&resolved)?);

    let prepared: Vec<PaymentRail> = resolved
        .candidates
        .iter()
        .filter_map(|candidate| match &candidate.handoff {
            QuoteResponse::Ok {
                selected_method, ..
            } => match selected_method {
                satspath_core::PaymentMethod::Onchain {
                    silent_payment_pubkey: None,
                    ..
                } => Some(PaymentRail::Onchain),
                satspath_core::PaymentMethod::Lightning { .. } => Some(PaymentRail::Lightning),
                satspath_core::PaymentMethod::Ark { .. } => Some(PaymentRail::Ark),
                _ => None,
            },
            _ => None,
        })
        .collect();
    report_preflight_rails(&requested, &prepared)
}

#[cfg(test)]
#[test]
fn report_preflight_rails_validates_requested_coverage() {
    use PaymentRail::{Ark, Lightning, Onchain};

    assert!(report_preflight_rails(&[Onchain, Lightning, Ark], &[Onchain, Lightning, Ark]).is_ok());
    assert!(report_preflight_rails(&[Onchain, Ark], &[Onchain, Lightning, Ark]).is_ok());

    let missing = report_preflight_rails(&[Onchain, Lightning], &[Onchain]).unwrap_err();
    assert!(missing.to_string().contains("lightning"));

    let masked = report_preflight_rails(&[Onchain, Lightning], &[Onchain, Onchain]).unwrap_err();
    assert!(masked.to_string().contains("lightning"));

    assert!(report_preflight_rails(&[], &[Onchain]).is_err());
}

fn read_book<T: DeserializeOwned>(input: &Path) -> Result<T> {
    const MAX_BOOK_BYTES: u64 = 512 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(input)?
        .take(MAX_BOOK_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_BOOK_BYTES,
        "fee input exceeds 512 KiB"
    );
    serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid JSON input {}", input.display()))
}

/// Resolve payable candidates so the payer can estimate fees for their exact payloads.
pub async fn cmd_resolve_direct_handoffs(
    sender_file: &Path,
    recipient: &str,
    amount_sats: u64,
    network: &str,
    identity_pin: Option<&str>,
) -> Result<()> {
    let sender: FeeSender = read_book(sender_file)?;
    let (sender, operator) = sender.capabilities()?;
    let request = AliasHandoffRequest {
        recipient,
        amount_sats,
        network,
        sender: &sender,
        sender_ark_operator: operator,
    };
    let resolved = match identity_pin {
        Some(pin) => {
            let resolver = super::get_resolver(recipient)?;
            resolve_profile_handoffs(&resolver, &request, pin).await?
        }
        None => resolve_dns_handoffs(&request).await?,
    };
    println!("{}", serde_json::to_string(&resolved)?);
    Ok(())
}

pub fn parse_fee_urgency(value: &str) -> Result<PaymentUrgency, String> {
    match value {
        "urgent" => Ok(PaymentUrgency::Urgent),
        "commercial" => Ok(PaymentUrgency::Commercial),
        "normal" => Ok(PaymentUrgency::Normal),
        "economy" => Ok(PaymentUrgency::Economy),
        _ => Err("expected urgent, commercial, normal or economy".into()),
    }
}

/// Compare handoffs supplied by a trusted resolver and estimates from the payer.
pub fn cmd_compare_direct_fees(
    input: &Path,
    recipient: &str,
    amount_sats: u64,
    network: &str,
    urgency: PaymentUrgency,
    max_fee_msats: u64,
    resolved_input: Option<&Path>,
) -> Result<()> {
    satspath_core::privacy::validate_ascii_identifier(recipient)?;
    ensure!(!recipient.trim().is_empty(), "recipient must not be empty");
    ensure!(
        matches!(
            network,
            "bitcoin" | "mainnet" | "testnet" | "signet" | "regtest" | "mutinynet"
        ),
        "unsupported comparison network"
    );
    let book: FeeBook = read_book(input)?;
    let resolved: Option<ResolvedHandoffs> = resolved_input.map(read_book).transpose()?;
    let (sender, sender_ark_operator) = book.sender.capabilities()?;
    let request = DirectFeeRequest {
        recipient,
        amount_sats,
        network,
        urgency,
        max_fee_msats,
        sender: &sender,
        sender_ark_operator,
        now: chrono::Utc::now().timestamp().max(0) as u64,
    };
    println!(
        "{}",
        serde_json::to_string(&compare_with_alias(
            &request,
            &book.candidates,
            resolved.as_ref()
        )?)?
    );
    Ok(())
}

fn compare_with_alias(
    request: &DirectFeeRequest<'_>,
    candidates: &[FeeEstimate],
    resolved: Option<&ResolvedHandoffs>,
) -> Result<Value> {
    let quotes = bind_fee_estimates(request, candidates, resolved)?;
    let Some(selection) = select_lowest_direct_fee(request, &quotes)? else {
        return Ok(
            json!({"status":"no_route", "reason":"no available, comparable direct handoff within the fee cap"}),
        );
    };
    let QuoteResponse::Ok { qr, .. } = selection.quote.handoff else {
        bail!("selected handoff cannot be reviewed");
    };
    let rail = match selection.rail {
        PaymentRail::Onchain => "onchain",
        PaymentRail::Lightning => "lightning",
        PaymentRail::Ark => "ark",
    };
    Ok(json!({
        "status": "fee_selection",
        "rail": rail,
        "recipient": request.recipient,
        "amount_sats": request.amount_sats,
        "network": request.network,
        "total_fee_msats": selection.total_fee_msats,
        "fee_source": selection.quote.fee_source,
        "fee_expires_at": selection.quote.expires_at,
        "payment_payload": qr,
        "requires_host_wallet_approval": true,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use satspath_router::SenderCapabilities;

    #[test]
    fn fee_output_excludes_unknown_expired_or_unavailable_estimates() {
        let address = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
        let mut template = json!({
            "handoff": {
                "status": "ok",
                "recipient": {
                    "alias": "alice@example.com", "verified": true,
                    "profile_signature_verified": true, "identifier_verified": true,
                    "identifier_verification": "fixture"
                },
                "selected_method": {
                    "type": "Onchain", "label": "Bitcoin", "network": "Mainnet",
                    "address": address, "address_list": []
                },
                "reason": "fixture",
                "qr": format!("bitcoin:{address}?amount=0.00001000")
            },
            "network": "bitcoin", "amount_sats": 1000, "urgency": "Normal",
            "available": true, "total_fee_msats": 8, "fee_source": "ready",
            "quoted_at": 90, "expires_at": 110
        });
        let mut estimates = vec![serde_json::from_value(template.clone()).unwrap()];
        for (field, value) in [
            ("available", json!(false)),
            ("expires_at", json!(100)),
            ("total_fee_msats", Value::Null),
        ] {
            let mut cheaper = template.clone();
            cheaper["total_fee_msats"] = json!(0);
            cheaper[field] = value;
            estimates.push(serde_json::from_value(cheaper).unwrap());
        }
        let sender = SenderCapabilities {
            has_onchain: true,
            ..Default::default()
        };
        let mut request = DirectFeeRequest {
            recipient: "alice@example.com",
            network: "bitcoin",
            amount_sats: 1000,
            urgency: PaymentUrgency::Normal,
            now: 100,
            max_fee_msats: 8,
            sender: &sender,
            sender_ark_operator: None,
        };
        let selection = compare_with_alias(&request, &estimates, None).unwrap();
        assert_eq!(selection["status"], "fee_selection");
        assert_eq!(selection["total_fee_msats"], 8);
        assert_eq!(selection["fee_source"], "ready");
        assert_eq!(selection["requires_host_wallet_approval"], true);
        let mut bundle = ResolvedHandoffs {
            recipient: request.recipient.into(),
            amount_sats: request.amount_sats,
            network: request.network.into(),
            candidates: vec![satspath_router::alias_handoffs::ResolvedHandoff {
                handoff: estimates[0].handoff.clone(),
                expires_at: Some(105),
            }],
            rejected: Vec::new(),
        };
        let resolved = compare_with_alias(&request, &estimates, Some(&bundle)).unwrap();
        assert_eq!(resolved["fee_expires_at"], 105);
        bundle.candidates[0].expires_at = Some(request.now);
        assert_eq!(
            compare_with_alias(&request, &estimates, Some(&bundle)).unwrap()["status"],
            "no_route"
        );
        bundle.candidates.clear();
        assert_eq!(
            compare_with_alias(&request, &estimates, Some(&bundle)).unwrap()["status"],
            "no_route"
        );
        request.max_fee_msats = 7;
        assert_eq!(
            compare_with_alias(&request, &estimates, None).unwrap()["status"],
            "no_route"
        );

        template["total_fee_msats"] = json!(0);
        let zero = [serde_json::from_value(template).unwrap()];
        assert_eq!(
            compare_with_alias(&request, &zero, None).unwrap()["total_fee_msats"],
            0
        );
    }
}

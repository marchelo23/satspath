use bitcoin::Network;
use secp256k1::{PublicKey, XOnlyPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::{Host, Url};

use crate::sdk_ark::{ArkAspDiscovery, ArkNetwork};

const MAX_INPUT_BYTES: usize = 128 * 1024;
const MAX_ARK_INFO_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct InspectionInput {
    network: String,
    amount_sats: u64,
    onchain: Option<String>,
    ark: Option<ArkInput>,
    lightning: Option<LightningInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ArkInput {
    address: String,
    info: Value,
    operator_pin: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct LightningInput {
    address: String,
    metadata: Value,
    invoice: Option<String>,
    receiver_pin: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InspectionOutput {
    network: &'static str,
    amount_sats: u64,
    can_pay: bool,
    ownership_verified: bool,
    checks: RailChecks,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RailChecks {
    #[serde(skip_serializing_if = "Option::is_none")]
    onchain: Option<OnchainCheck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ark: Option<ArkCheck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lightning: Option<LightningCheck>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OnchainCheck {
    address_valid: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ArkCheck {
    operator_matches: bool,
    operator_pinned: bool,
    amount_allowed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LightningCheck {
    amount_allowed: bool,
    invoice_checked: bool,
    receiver_pinned: bool,
}

/// Check the supplied public mainnet receiver data locally at a Unix timestamp in seconds.
/// A successful result is diagnostic only. It grants no ownership or payment authority.
pub fn inspect_wallet_receivers(input: &str, now: u64) -> Result<String, &'static str> {
    if input.len() > MAX_INPUT_BYTES {
        return Err("inspection input exceeds size limit");
    }
    let req: InspectionInput =
        serde_json::from_str(input).map_err(|_| "invalid inspection input")?;
    if req.network != "mainnet" {
        return Err("unsupported network");
    }
    satspath_handoff::amount(req.amount_sats).map_err(|_| "invalid payment amount")?;
    let amount_msats = req
        .amount_sats
        .checked_mul(1_000)
        .ok_or("invalid payment amount")?;
    if req.onchain.is_none() && req.ark.is_none() && req.lightning.is_none() {
        return Err("at least one receiver rail is required");
    }

    let onchain = match req.onchain.as_deref() {
        Some(addr) => {
            satspath_handoff::onchain_handoff_address(addr, Network::Bitcoin)
                .map_err(|_| "invalid onchain receiver")?;
            Some(OnchainCheck {
                address_valid: true,
            })
        }
        None => None,
    };
    let ark = match req.ark.as_ref() {
        Some(rail) => Some(validate_ark(rail, req.amount_sats)?),
        None => None,
    };
    let lightning = match req.lightning.as_ref() {
        Some(rail) => Some(validate_lightning(
            rail,
            req.amount_sats,
            amount_msats,
            now,
        )?),
        None => None,
    };

    let out = InspectionOutput {
        network: "mainnet",
        amount_sats: req.amount_sats,
        can_pay: false,
        ownership_verified: false,
        checks: RailChecks {
            onchain,
            ark,
            lightning,
        },
    };
    serde_json::to_string(&out).map_err(|_| "failed to encode inspection output")
}

fn validate_ark(rail: &ArkInput, amount_sats: u64) -> Result<ArkCheck, &'static str> {
    let (is_mainnet, operator, _output) =
        satspath_handoff::ark_address(&rail.address).map_err(|_| "invalid ark receiver")?;
    if !is_mainnet {
        return Err("invalid ark network");
    }
    let info_bytes = serde_json::to_vec(&rail.info).map_err(|_| "invalid ark discovery info")?;
    if info_bytes.len() > MAX_ARK_INFO_BYTES {
        return Err("ark discovery info exceeds size limit");
    }
    let discovery =
        ArkAspDiscovery::from_arkd_json(&info_bytes).map_err(|_| "invalid ark discovery info")?;
    if ArkNetwork::from_asp_name(&discovery.info().network).ok() != Some(ArkNetwork::Bitcoin) {
        return Err("invalid ark discovery network");
    }
    discovery
        .validate_vtxo_amount(amount_sats)
        .map_err(|_| "ark amount outside allowed bounds")?;
    let (discovered_xonly, _) = discovery
        .info()
        .pubkey
        .parse::<PublicKey>()
        .map_err(|_| "invalid ark discovery key")?
        .x_only_public_key();
    if discovered_xonly != operator {
        return Err("ark operator key mismatch");
    }
    let operator_pinned = match rail.operator_pin.as_deref() {
        Some(pin) => {
            if parse_xonly_hex(pin)? != operator {
                return Err("ark operator pin mismatch");
            }
            true
        }
        None => false,
    };
    Ok(ArkCheck {
        operator_matches: true,
        operator_pinned,
        amount_allowed: true,
    })
}

fn validate_lightning(
    rail: &LightningInput,
    amount_sats: u64,
    amount_msats: u64,
    now: u64,
) -> Result<LightningCheck, &'static str> {
    let (_, meta_str) = validate_lnurl_metadata(&rail.address, &rail.metadata, amount_msats)?;

    if rail.receiver_pin.is_some() && rail.invoice.is_none() {
        return Err("lightning receiver pin requires invoice");
    }
    let payee = rail
        .receiver_pin
        .as_deref()
        .map(parse_compressed_pubkey_hex)
        .transpose()?;
    let invoice_checked = if let Some(inv) = rail.invoice.as_deref() {
        satspath_handoff::bolt11_lnurl(inv, amount_sats, Network::Bitcoin, now, payee, meta_str)
            .map_err(|_| "invalid lightning invoice")?;
        true
    } else {
        false
    };
    Ok(LightningCheck {
        amount_allowed: true,
        invoice_checked,
        receiver_pinned: payee.is_some(),
    })
}

/// Validate the mainnet LNURL-pay endpoint and return its callback and exact metadata bytes.
pub fn validate_lnurl_metadata<'a>(
    address: &str,
    metadata: &'a Value,
    amount_msats: u64,
) -> Result<(&'a str, &'a str), &'static str> {
    satspath_handoff::lightning_address(address).map_err(|_| "invalid lightning address")?;
    let (user, domain) = address
        .split_once('@')
        .filter(|(u, d)| !u.is_empty() && !d.is_empty() && !d.contains('@'))
        .ok_or("invalid lightning address")?;
    let obj = metadata.as_object().ok_or("invalid lightning metadata")?;
    if obj
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("ERROR"))
    {
        return Err("lightning metadata returned error status");
    }
    if obj.get("tag").and_then(Value::as_str) != Some("payRequest") {
        return Err("invalid lightning payRequest tag");
    }
    let callback = obj
        .get("callback")
        .and_then(Value::as_str)
        .ok_or("missing lightning callback")?;
    validate_ln_callback_url(callback, user, domain)?;

    let min_msats = obj
        .get("minSendable")
        .and_then(Value::as_u64)
        .ok_or("invalid lightning minSendable")?;
    let max_msats = obj
        .get("maxSendable")
        .and_then(Value::as_u64)
        .ok_or("invalid lightning maxSendable")?;
    if min_msats == 0
        || min_msats > max_msats
        || amount_msats < min_msats
        || amount_msats > max_msats
    {
        return Err("lightning amount outside allowed bounds");
    }
    let meta_str = obj
        .get("metadata")
        .and_then(Value::as_str)
        .ok_or("missing lightning metadata array")?;
    let entries: Vec<[String; 2]> =
        serde_json::from_str(meta_str).map_err(|_| "invalid lightning metadata array")?;
    if !entries
        .iter()
        .any(|e| e[0] == "text/plain" && !e[1].is_empty())
    {
        return Err("lightning metadata missing text/plain");
    }
    let mut identifier_count = 0usize;
    for entry in &entries {
        if entry[0] == "text/identifier" {
            identifier_count += 1;
            if identifier_count > 1 || entry[1] != address {
                return Err("lightning metadata identifier mismatch");
            }
        }
    }
    if domain.eq_ignore_ascii_case("blink.sv") && identifier_count == 0 {
        return Err("blink lightning metadata missing identifier");
    }
    Ok((callback, meta_str))
}

fn validate_ln_callback_url(callback: &str, user: &str, domain: &str) -> Result<(), &'static str> {
    let url = Url::parse(callback).map_err(|_| "invalid lightning callback url")?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || matches!(url.port(), Some(p) if p != 443)
    {
        return Err("invalid lightning callback url");
    }
    let host = match url.host() {
        Some(Host::Domain(h))
            if !h.eq_ignore_ascii_case("localhost") && !h.ends_with(".localhost") =>
        {
            h
        }
        _ => return Err("invalid lightning callback host"),
    };
    if domain.eq_ignore_ascii_case("blink.sv") {
        let valid_user = (1..=64).contains(&user.len())
            && user
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if !valid_user
            || callback != format!("https://lnurl.blink.sv/lnurlp/blink.sv/{user}/invoice")
        {
            return Err("invalid blink lightning callback");
        }
        return Ok(());
    }
    if !host.eq_ignore_ascii_case(domain) {
        return Err("lightning callback origin mismatch");
    }
    if url
        .query_pairs()
        .any(|(k, _)| k.eq_ignore_ascii_case("amount") || k.eq_ignore_ascii_case("comment"))
    {
        return Err("forbidden lightning callback query parameter");
    }
    Ok(())
}

fn parse_xonly_hex(value: &str) -> Result<XOnlyPublicKey, &'static str> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid ark operator pin");
    }
    let bytes = hex::decode(value).map_err(|_| "invalid ark operator pin")?;
    XOnlyPublicKey::from_slice(&bytes).map_err(|_| "invalid ark operator pin")
}

fn parse_compressed_pubkey_hex(value: &str) -> Result<PublicKey, &'static str> {
    if value.len() != 66 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid lightning receiver pin");
    }
    let bytes = hex::decode(value).map_err(|_| "invalid lightning receiver pin")?;
    PublicKey::from_slice(&bytes).map_err(|_| "invalid lightning receiver pin")
}

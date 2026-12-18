//! Browser transport for the same pinned Lightning handoff verified in Rust.

use satspath_core::sdk_lightning::lightning_handoff_terms_at;
use serde::{de::DeserializeOwned, Deserialize};
use wasm_bindgen::prelude::*;

use crate::{
    bip353::{bip353_error, decode_handoff_request},
    handoff::current_time,
    resolver::{fetch_public_response, ChainResolver},
};

#[wasm_bindgen(typescript_custom_section)]
const LIGHTNING_TYPES: &str = r#"
export interface LightningHandoffRequest {
    alias: string;
    amount_sats: number;
    network: "bitcoin" | "testnet" | "signet" | "regtest";
    rail: "lightning";
}
export interface LightningHandoff extends LightningHandoffRequest {
    payment_uri: string;
    proof: { source: "signed_profile"; identity_pubkey: string; expires_at: number };
}
"#;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(typescript_type = "LightningHandoffRequest")]
    pub type JsLightningRequest;
    #[wasm_bindgen(typescript_type = "LightningHandoff")]
    pub type JsLightningHandoff;
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metadata {
    callback: String,
    tag: String,
    min_sendable: u64,
    max_sendable: u64,
}

#[derive(Deserialize)]
struct Invoice {
    pr: Option<String>,
    status: Option<String>,
}

pub(crate) async fn prepare(
    resolver: &ChainResolver,
    request: JsLightningRequest,
    identity_pin: &str,
    receiver_pin: &str,
) -> Result<JsLightningHandoff, JsValue> {
    let request = decode_handoff_request(request.as_ref())?;
    let resolution = |error: &str| bip353_error("LightningResolutionFailed", Some(error));
    let signed = resolver
        .resolve_profile(&request.alias)
        .await
        .map_err(|error| resolution(&error))?;
    let rejected = |error: satspath_core::sdk_handoff::HandoffError| {
        bip353_error("HandoffRejected", Some(&error.to_string()))
    };
    let terms = lightning_handoff_terms_at(
        &request,
        &signed,
        identity_pin,
        receiver_pin,
        current_time(),
    )
    .map_err(rejected)?;
    let url =
        url::Url::parse(terms.ownership_url()).map_err(|error| resolution(&error.to_string()))?;
    let bytes = fetch_bytes(&url, "Lightning ownership")
        .await
        .map_err(|error| resolution(&error))?;
    let body = std::str::from_utf8(&bytes).map_err(|error| resolution(&error.to_string()))?;
    let verified = terms
        .verify_ownership_at(body, current_time())
        .map_err(rejected)?;
    let metadata_url = url::Url::parse(
        &verified
            .metadata_url()
            .map_err(|error| resolution(&error.to_string()))?,
    )
    .map_err(|error| resolution(&error.to_string()))?;
    let amount_msats = request.amount_sats * 1_000;
    let metadata_value: serde_json::Value = fetch_json(&metadata_url, "LNURL metadata")
        .await
        .map_err(|error| resolution(&error))?;
    let (mut callback, mainnet_meta_str) = if request.network == bitcoin::Network::Bitcoin {
        let (callback, meta_str) =
            mainnet_callback_and_meta(verified.method(), &metadata_value, amount_msats)
                .map_err(resolution)?;
        (callback, Some(meta_str))
    } else {
        let callback = legacy_callback_url(&metadata_value, &metadata_url, amount_msats)
            .map_err(resolution)?;
        (callback, None)
    };
    callback
        .query_pairs_mut()
        .append_pair("amount", &amount_msats.to_string());
    let invoice: Invoice = fetch_json(&callback, "LNURL invoice")
        .await
        .map_err(|error| resolution(&error))?;
    if invoice.status.as_deref() == Some("ERROR") {
        return Err(resolution("LNURL callback returned an error"));
    }
    let payload = invoice
        .pr
        .ok_or_else(|| resolution("LNURL callback returned no invoice"))?;
    if let Some(meta_str) = mainnet_meta_str {
        satspath_handoff::bolt11_lnurl(
            &payload,
            request.amount_sats,
            bitcoin::Network::Bitcoin,
            current_time().max(0) as u64,
            None,
            meta_str,
        )
        .map_err(|_| resolution("LNURL invoice failed mainnet validation"))?;
    }
    let handoff = verified
        .finish_at(payload, current_time())
        .map_err(rejected)?;
    let output = serde_json::to_string(&handoff).map_err(|error| error.to_string())?;
    Ok(js_sys::JSON::parse(&output)?.unchecked_into())
}

fn mainnet_callback_and_meta<'a>(
    method: &satspath_core::PaymentMethod,
    metadata_value: &'a serde_json::Value,
    amount_msats: u64,
) -> Result<(url::Url, &'a str), &'static str> {
    let address = match method {
        satspath_core::PaymentMethod::Lightning {
            lightning_address: Some(address),
            ..
        } => address,
        _ => return Err("verified Lightning method missing address"),
    };
    let (callback_str, meta_str) = satspath_core::wallet_inspection::validate_lnurl_metadata(
        address.trim(),
        metadata_value,
        amount_msats,
    )?;
    let callback = url::Url::parse(callback_str).map_err(|_| "invalid Lightning callback URL")?;
    Ok((callback, meta_str))
}

fn legacy_callback_url(
    metadata_value: &serde_json::Value,
    metadata_url: &url::Url,
    amount_msats: u64,
) -> Result<url::Url, &'static str> {
    let metadata: Metadata =
        serde_json::from_value(metadata_value.clone()).map_err(|_| "invalid LNURL metadata")?;
    if metadata.tag != "payRequest"
        || !(metadata.min_sendable..=metadata.max_sendable).contains(&amount_msats)
    {
        return Err("LNURL metadata does not offer the requested amount");
    }
    let callback = url::Url::parse(&metadata.callback).map_err(|_| "invalid LNURL callback URL")?;
    if callback.origin() != metadata_url.origin()
        || callback.fragment().is_some()
        || !callback.username().is_empty()
        || callback.password().is_some()
        || callback.query_pairs().any(|(key, _)| {
            key.eq_ignore_ascii_case("amount") || key.eq_ignore_ascii_case("comment")
        })
    {
        return Err(
            "browser LNURL callback must use the same HTTPS origin and unambiguous parameters",
        );
    }
    Ok(callback)
}

async fn fetch_json<T: DeserializeOwned>(url: &url::Url, label: &str) -> Result<T, String> {
    serde_json::from_slice(&fetch_bytes(url, label).await?).map_err(|error| error.to_string())
}

async fn fetch_bytes(url: &url::Url, label: &str) -> Result<Vec<u8>, String> {
    let response = fetch_public_response(url, label).await?;
    if !response.ok() {
        return Err(format!("{label} returned HTTP {}", response.status()));
    }
    crate::browser_fetch::read_limited(&response, 50_000).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_callback_trims_lightning_address_before_metadata_validation() {
        let method = satspath_core::PaymentMethod::Lightning {
            label: "Lightning".into(),
            lightning_address: Some("  alice@blink.sv \n".into()),
            lnurl: None,
            bolt12: None,
            receiver_pubkey: None,
        };
        let meta_str = r#"[["text/plain","Pay Alice"],["text/identifier","alice@blink.sv"]]"#;
        let metadata = serde_json::json!({
            "tag": "payRequest",
            "callback": "https://lnurl.blink.sv/lnurlp/blink.sv/alice/invoice",
            "minSendable": 1_000,
            "maxSendable": 100_000_000,
            "metadata": meta_str,
        });

        let (callback, parsed_meta) =
            mainnet_callback_and_meta(&method, &metadata, 10_000).unwrap();
        assert_eq!(
            callback.as_str(),
            "https://lnurl.blink.sv/lnurlp/blink.sv/alice/invoice"
        );
        assert_eq!(parsed_meta, meta_str);
    }

    #[test]
    fn mainnet_callback_rejects_mismatched_identifier_after_trimming() {
        let method = satspath_core::PaymentMethod::Lightning {
            label: "Lightning".into(),
            lightning_address: Some(" alice@blink.sv ".into()),
            lnurl: None,
            bolt12: None,
            receiver_pubkey: None,
        };
        let metadata = serde_json::json!({
            "tag": "payRequest",
            "callback": "https://lnurl.blink.sv/lnurlp/blink.sv/alice/invoice",
            "minSendable": 1_000,
            "maxSendable": 100_000_000,
            "metadata": r#"[["text/plain","Pay Alice"],["text/identifier","bob@blink.sv"]]"#,
        });

        assert!(mainnet_callback_and_meta(&method, &metadata, 10_000).is_err());
    }
}

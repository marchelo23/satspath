//! Transport to an operator-configured BOLT12 HTTP gateway.
//!
/// Example proxy base URL. Deployments may use a different origin.
pub const DEFAULT_BOLT12_PROXY: &str = "https://satspath-bolt12-proxy.workers.dev";

use satspath_core::bolt12::{
    parse_bolt12_invoice, parse_bolt12_offer, validate_bolt12_invoice_against_offer_at, Bolt12Offer,
};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Request, RequestInit, RequestMode, RequestRedirect, Response};

pub fn build_bolt12_proxy_url(
    offer: &str,
    amount_sats: u64,
    proxy_url: &str,
) -> Result<String, String> {
    const MAX_SATS: u64 = 2_100_000_000_000_000;
    if !(1..=MAX_SATS).contains(&amount_sats) {
        return Err("invalid BOLT12 amount".into());
    }
    let offer = normalize_offer(offer).ok_or("invalid BOLT12 offer encoding")?;
    crate::ssrf::validate_url(proxy_url)?;
    let mut url = url::Url::parse(proxy_url).map_err(|err| err.to_string())?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("BOLT12 proxy must be an HTTPS base URL without credentials".into());
    }
    url.path_segments_mut()
        .map_err(|_| "invalid proxy base")?
        .pop_if_empty()
        .push("invoice");
    url.query_pairs_mut()
        .append_pair("offer", &offer)
        .append_pair("amount_msats", &(amount_sats * 1000).to_string());
    Ok(url.into())
}

fn normalize_offer(input: &str) -> Option<String> {
    if input.len() > 4096 {
        return None;
    }
    let offer = input.trim();
    let lower = offer.to_ascii_lowercase();
    if offer != lower && offer != offer.to_ascii_uppercase() {
        return None;
    }
    let mut segments = lower.split('+');
    let first = segments.next()?;
    if !is_bolt12_string(first, &["lno1", "lnot1", "lnob1", "lnos1"]) {
        return None;
    }
    let mut normalized = first.to_owned();
    for segment in segments {
        let data = segment.trim_start_matches(|character: char| character.is_ascii_whitespace());
        if !is_bolt12_data(data) {
            return None;
        }
        normalized.push_str(data);
    }
    Some(normalized)
}

fn is_bolt12_string(value: &str, prefixes: &[&str]) -> bool {
    prefixes
        .iter()
        .any(|prefix| value.strip_prefix(prefix).is_some_and(is_bolt12_data))
}

fn is_bolt12_data(data: &str) -> bool {
    !data.is_empty()
        && data
            .bytes()
            .all(|byte| b"023456789acdefghjklmnpqrstuvwxyz".contains(&byte))
}

/// Fetch and verify a signed BOLT12 invoice for an offer and amount through the configured proxy.
pub async fn fetch_bolt12_invoice(
    offer: &str,
    amount_sats: u64,
    proxy_url: &str,
) -> Result<String, String> {
    let url = build_bolt12_proxy_url(offer, amount_sats, proxy_url)?;
    let offer = parse_bolt12_offer(offer).map_err(|error| error.to_string())?;
    let amount_msats = amount_sats * 1000;
    if offer.is_expired(browser_time()) || !offer.is_amount_valid(amount_msats) {
        return Err("BOLT12 offer expired or does not accept this amount".into());
    }

    let opts = RequestInit::new();
    opts.set_method("GET");
    opts.set_mode(RequestMode::Cors);
    opts.set_redirect(RequestRedirect::Error);

    let request = Request::new_with_str_and_init(&url, &opts)
        .map_err(|e| format!("BOLT12 proxy request failed: {:?}", e))?;

    let win = web_sys::window().ok_or("no window")?;
    let resp_value = JsFuture::from(win.fetch_with_request(&request))
        .await
        .map_err(|e| format!("BOLT12 proxy fetch failed: {:?}", e))?;
    let response: Response = resp_value.dyn_into().map_err(|_| "Invalid response")?;

    if !response.ok() {
        return Err(format!("BOLT12 proxy returned HTTP {}", response.status()));
    }

    let json_value = JsFuture::from(
        response
            .json()
            .map_err(|e| format!("JSON failed: {:?}", e))?,
    )
    .await
    .map_err(|e| format!("JSON parse failed: {:?}", e))?;

    let inv_data: serde_json::Value = serde_wasm_bindgen::from_value(json_value)
        .map_err(|e| format!("Deserialize failed: {:?}", e))?;

    let invoice = inv_data["invoice"]
        .as_str()
        .ok_or("proxy did not return an encoded BOLT12 invoice")?;
    validate_proxy_invoice(invoice, &offer, amount_msats, browser_time())
}

fn browser_time() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

fn validate_proxy_invoice(
    invoice: &str,
    offer: &Bolt12Offer,
    amount_msats: u64,
    now: u64,
) -> Result<String, String> {
    if invoice.len() > 50 * 1024 {
        return Err("BOLT12 invoice exceeds 50 KiB".into());
    }
    let parsed = parse_bolt12_invoice(invoice).map_err(|error| error.to_string())?;
    validate_bolt12_invoice_against_offer_at(&parsed, offer, amount_msats, now)
        .map_err(|error| error.to_string())?;
    Ok(parsed.invoice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_bolt12_proxy_url() {
        let offer = "lno1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
        let proxy = "https://proxy.example.com";
        let amount = 500; // sats

        let url = build_bolt12_proxy_url(offer, amount, proxy).unwrap();
        assert_eq!(url, "https://proxy.example.com/invoice?offer=lno1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq&amount_msats=500000");
    }
    #[test]
    fn normalizes_uppercase_and_continued_offers() {
        assert_eq!(normalize_offer(" LNO1QQ+\n QQ "), Some("lno1qqqq".into()));
        for invalid in [
            "lno1QQqq",
            "lno1qq+ ",
            "lno+1qqqq",
            "lno1+qqqq",
            "lno1qq++qq",
        ] {
            assert_eq!(normalize_offer(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn invalid_proxy_input_is_rejected_before_fetching() {
        let offer = "lno1qqqq";
        let proxy = "https://proxy.example.com";
        assert!(build_bolt12_proxy_url(offer, u64::MAX, proxy).is_err());
        assert!(build_bolt12_proxy_url(offer, 1, "http://proxy.example.com").is_err());
        assert!(build_bolt12_proxy_url("lno1qqqq&amount_msats=5", 1, proxy).is_err());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn proxy_result_requires_a_valid_signed_invoice() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../satspath-core/tests/fixtures/bolt12-cln-regtest.json"
        ))
        .unwrap();
        let offer = parse_bolt12_offer(fixture["offer"].as_str().unwrap()).unwrap();
        let invoice = fixture["invoice"].as_str().unwrap();
        let amount = fixture["amount_msats"].as_u64().unwrap();
        let timestamp = parse_bolt12_invoice(invoice).unwrap().created_at;

        assert_eq!(
            validate_proxy_invoice(invoice, &offer, amount, timestamp).unwrap(),
            invoice
        );
        assert!(validate_proxy_invoice(invoice, &offer, amount + 1, timestamp).is_err());
        assert!(validate_proxy_invoice("lnbc1dummy_invoice", &offer, amount, timestamp).is_err());
    }
}

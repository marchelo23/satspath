//! Browser BIP-353 discovery using locally verified RFC 9102 proofs.

use dnssec_prover::{
    query::{ProofBuilder, ProofBuildingError, QueryBuf},
    rr::{Name, RR, TXT_TYPE},
    ser::parse_rr_stream,
    validation::verify_rr_stream,
};
use js_sys::{Reflect, Uint8Array};
use satspath_core::{
    bip353::validated_bitcoin_record, parse_bip353_name, Bip353Resolution, DnsTxtRecord,
};
use serde::Serialize;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    AbortSignal, Headers, ReadableStreamDefaultReader, Request, RequestCredentials, RequestInit,
    RequestMode, RequestRedirect, Response,
};

const PROVIDERS: [&str; 2] = [
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/dns-query",
];
const DNS_WIRE_TYPE: &str = "application/dns-message";
const MAX_PACKET_BYTES: usize = u16::MAX as usize;
const MAX_PROOF_BYTES: usize = 256 * 1024;
const LOOKUP_TIMEOUT_MS: u32 = 12_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Bip353Error {
    InvalidName,
    DnssecUnsigned,
    DnssecBogus,
    DnssecDisagreement,
    DnsUnavailable,
    NoPaymentInstruction,
}

impl From<ProofBuildingError> for Bip353Error {
    fn from(error: ProofBuildingError) -> Self {
        match error {
            ProofBuildingError::Unauthenticated => Self::DnssecUnsigned,
            ProofBuildingError::NoSuchName => Self::NoPaymentInstruction,
            _ => Self::DnssecBogus,
        }
    }
}

#[derive(Default)]
#[wasm_bindgen]
pub struct Bip353Resolver;

#[wasm_bindgen]
impl Bip353Resolver {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self
    }

    /// Return a JSON Bip353Resolution, or reject with an object containing an error code.
    pub async fn resolve_alias_async(&self, alias: &str) -> Result<String, JsValue> {
        let resolution = resolve(alias).await.map_err(|code| {
            let error = js_sys::Object::new();
            let _ = Reflect::set(&error, &"code".into(), &format!("{code:?}").into());
            error
        })?;
        serde_json::to_string(&resolution).map_err(|error| error.to_string().into())
    }
}

async fn resolve(alias: &str) -> Result<Bip353Resolution, Bip353Error> {
    let mut parsed = parse_bip353_name(alias).map_err(|_| Bip353Error::InvalidName)?;
    parsed.dns_name.make_ascii_lowercase();
    let name: Name = format!("{}.", parsed.dns_name)
        .try_into()
        .map_err(|_| Bip353Error::InvalidName)?;
    let first = query_provider(PROVIDERS[0], &name).await;
    let second = query_provider(PROVIDERS[1], &name).await;
    let now = crate::handoff::current_time();
    let (bitcoin_uri, ttl) = consensus(
        first.and_then(|(proof, ttl)| checked_instruction(&proof, &name, ttl, now)),
        second.and_then(|(proof, ttl)| checked_instruction(&proof, &name, ttl, now)),
    )?;
    Ok(Bip353Resolution {
        name: parsed,
        bitcoin_uri,
        dnssec_validated: true,
        ttl_seconds: Some(ttl),
        resolved_at: now,
        warnings: Vec::new(),
    })
}

fn consensus(
    first: Result<(String, u32), Bip353Error>,
    second: Result<(String, u32), Bip353Error>,
) -> Result<(String, u32), Bip353Error> {
    match (first, second) {
        (Ok((uri, a)), Ok((other, b))) if uri == other => Ok((uri, a.min(b))),
        (Ok(_), Ok(_)) => Err(Bip353Error::DnssecDisagreement),
        (Ok(_), Err(Bip353Error::NoPaymentInstruction))
        | (Err(Bip353Error::NoPaymentInstruction), Ok(_)) => Err(Bip353Error::DnssecDisagreement),
        (Err(a), Err(b)) if a == b => Err(a),
        (Err(Bip353Error::DnssecBogus), _) | (_, Err(Bip353Error::DnssecBogus)) => {
            Err(Bip353Error::DnssecBogus)
        }
        (Err(Bip353Error::DnssecUnsigned), _) | (_, Err(Bip353Error::DnssecUnsigned)) => {
            Err(Bip353Error::DnssecUnsigned)
        }
        _ => Err(Bip353Error::DnsUnavailable),
    }
}

fn checked_instruction(
    proof: &[u8],
    name: &Name,
    ttl: u32,
    now: i64,
) -> Result<(String, u32), Bip353Error> {
    if proof.len() > MAX_PROOF_BYTES {
        return Err(Bip353Error::DnssecBogus);
    }
    let records = parse_rr_stream(proof).map_err(|_| Bip353Error::DnssecBogus)?;
    if !records.iter().any(|record| matches!(record, RR::RRSig(_))) {
        return Err(Bip353Error::DnssecUnsigned);
    }
    let verified = verify_rr_stream(&records).map_err(|_| Bip353Error::DnssecBogus)?;
    let now = u64::try_from(now).map_err(|_| Bip353Error::DnssecBogus)?;
    if now < verified.valid_from || now >= verified.expires {
        return Err(Bip353Error::DnssecBogus);
    }
    let ttl = ttl
        .min(verified.max_cache_ttl)
        .min(u32::try_from(verified.expires - now).unwrap_or(u32::MAX));
    let txt: Vec<DnsTxtRecord> = verified
        .resolve_name(name)
        .into_iter()
        .filter_map(|record| match record {
            RR::Txt(record) => Some(&record.data),
            _ => None,
        })
        .filter_map(|txt| String::from_utf8(txt.as_vec()).ok())
        .map(|txt| DnsTxtRecord {
            strings: vec![txt],
            dnssec_validated: true,
            ttl_seconds: Some(ttl),
        })
        .collect();
    if !txt
        .iter()
        .any(|record| record.strings[0].starts_with("bitcoin:"))
    {
        return Err(Bip353Error::NoPaymentInstruction);
    }
    let (_, uri) = validated_bitcoin_record(&txt).map_err(|_| Bip353Error::DnssecBogus)?;
    Ok((uri, ttl))
}

async fn query_provider(endpoint: &str, name: &Name) -> Result<(Vec<u8>, u32), Bip353Error> {
    let window = web_sys::window().ok_or(Bip353Error::DnsUnavailable)?;
    let signal = AbortSignal::timeout_with_u32(LOOKUP_TIMEOUT_MS);
    let (mut builder, query) = ProofBuilder::new(name, TXT_TYPE);
    let mut pending = vec![query];
    let mut response_bytes = 0;
    while let Some(query) = pending.pop() {
        let body = fetch_packet(&window, endpoint, &signal, &query).await?;
        response_bytes += body.len();
        if response_bytes > MAX_PROOF_BYTES {
            return Err(Bip353Error::DnssecBogus);
        }
        let mut packet = QueryBuf::new_zeroed(0);
        packet.extend_from_slice(&body);
        pending.extend(builder.process_response(&packet)?);
    }
    builder.finish_proof().map_err(|_| Bip353Error::DnssecBogus)
}

async fn fetch_packet(
    window: &web_sys::Window,
    endpoint: &str,
    signal: &AbortSignal,
    query: &[u8],
) -> Result<Vec<u8>, Bip353Error> {
    let headers = Headers::new().map_err(|_| Bip353Error::DnsUnavailable)?;
    for header in ["accept", "content-type"] {
        headers
            .set(header, DNS_WIRE_TYPE)
            .map_err(|_| Bip353Error::DnsUnavailable)?;
    }
    let options = RequestInit::new();
    options.set_method("POST");
    options.set_mode(RequestMode::Cors);
    options.set_redirect(RequestRedirect::Error);
    options.set_credentials(RequestCredentials::Omit);
    options.set_signal(Some(signal));
    options.set_headers_headers(&headers);
    let query = Uint8Array::from(query);
    options.set_body_opt_u8_array(Some(&query));
    let request = Request::new_with_str_and_init(endpoint, &options)
        .map_err(|_| Bip353Error::DnsUnavailable)?;
    let response: Response = JsFuture::from(window.fetch_with_request(&request))
        .await
        .map_err(|_| Bip353Error::DnsUnavailable)?
        .dyn_into()
        .map_err(|_| Bip353Error::DnsUnavailable)?;
    if !response.ok() {
        return Err(Bip353Error::DnsUnavailable);
    }
    if response
        .headers()
        .get("content-type")
        .map_err(|_| Bip353Error::DnsUnavailable)?
        .as_deref()
        != Some(DNS_WIRE_TYPE)
    {
        return Err(Bip353Error::DnssecBogus);
    }
    let stream = response.body().ok_or(Bip353Error::DnsUnavailable)?;
    let reader: ReadableStreamDefaultReader = stream.get_reader().unchecked_into();
    let mut bytes = Vec::new();
    loop {
        let chunk = JsFuture::from(reader.read())
            .await
            .map_err(|_| Bip353Error::DnsUnavailable)?;
        let done = Reflect::get(&chunk, &"done".into()).map_err(|_| Bip353Error::DnsUnavailable)?;
        if done.as_bool() == Some(true) {
            return Ok(bytes);
        }
        let value =
            Reflect::get(&chunk, &"value".into()).map_err(|_| Bip353Error::DnsUnavailable)?;
        let value: Uint8Array = value.dyn_into().map_err(|_| Bip353Error::DnssecBogus)?;
        if bytes.len() + value.length() as usize > MAX_PACKET_BYTES {
            let _ = reader.cancel();
            return Err(Bip353Error::DnssecBogus);
        }
        bytes.extend(value.to_vec());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dnssec_prover::{
        rr::{Txt, TxtBytes},
        ser::write_rr,
    };

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn valid_proof_and_signature_failures_match_shared_vectors() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../satspath-conformance/vectors/bip353-dnssec.json"
        ))
        .unwrap();
        let name: Name = fixture["name"].as_str().unwrap().try_into().unwrap();
        let valid_from = fixture["valid_from"].as_i64().unwrap();
        let expires = fixture["expires"].as_i64().unwrap();
        let mut proof = hex::decode(fixture["proof_hex"].as_str().unwrap()).unwrap();
        assert_eq!(
            checked_instruction(&proof, &name, 3600, valid_from),
            Ok((fixture["uri"].as_str().unwrap().into(), 3600))
        );
        assert_eq!(
            checked_instruction(&proof, &name, 3600, expires),
            Err(Bip353Error::DnssecBogus)
        );
        *proof.last_mut().unwrap() ^= 1;
        assert_eq!(
            checked_instruction(&proof, &name, 3600, valid_from),
            Err(Bip353Error::DnssecBogus)
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn unsigned_txt_fails_closed() {
        let name: Name = "alice.user._bitcoin-payment.example.com."
            .try_into()
            .unwrap();
        let mut proof = Vec::new();
        write_rr(
            &RR::Txt(Txt {
                name: name.clone(),
                data: TxtBytes::new(b"bitcoin:address").unwrap(),
            }),
            300,
            &mut proof,
        );
        assert_eq!(
            checked_instruction(&proof, &name, 300, 1),
            Err(Bip353Error::DnssecUnsigned)
        );

        proof.pop();
        assert_eq!(
            checked_instruction(&proof, &name, 300, 1),
            Err(Bip353Error::DnssecBogus)
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn both_providers_must_agree() {
        let first = || Ok(("bitcoin:first".into(), 300));
        assert_eq!(
            consensus(first(), Ok(("bitcoin:first".into(), 200))),
            Ok(("bitcoin:first".into(), 200))
        );
        assert_eq!(
            consensus(first(), Ok(("bitcoin:second".into(), 300))),
            Err(Bip353Error::DnssecDisagreement)
        );
        assert_eq!(
            consensus(first(), Err(Bip353Error::DnssecUnsigned)),
            Err(Bip353Error::DnssecUnsigned)
        );
    }
}

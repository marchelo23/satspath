//! Browser resolution of signed profiles from an in-memory registry or HTTPS.

use crate::types::SignedPaymentProfile;
use satspath_core::{canonical_identifier, crypto, validation, verify_key_rotation};
use std::{cell::RefCell, collections::BTreeMap, rc::Rc};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    window, AbortSignal, Request, RequestCredentials, RequestInit, RequestMode, RequestRedirect,
    Response,
};

const MAX_PROFILE_BYTES: usize = 50 * 1024;

#[derive(Default)]
#[wasm_bindgen]
pub struct ChainResolver {
    local_registry: LocalRegistry,
}

#[wasm_bindgen]
impl ChainResolver {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolve an alias and return a signed-profile JSON string.
    pub async fn resolve_alias(&self, alias: &str) -> Result<String, String> {
        let profile = self.resolve_profile(alias).await?;
        public_signed_json(&profile)
    }

    #[wasm_bindgen(getter)]
    pub fn local_registry(&self) -> LocalRegistry {
        self.local_registry.clone()
    }

    /// Preview a payment using this resolver's local registry and HTTPS fallback.
    pub async fn quote(
        &self,
        alias: &str,
        amount_sats: f64,
    ) -> Result<crate::router::JsQuoteResponse, JsValue> {
        crate::router::quote_js_with_resolver(self, alias, amount_sats).await
    }
}

impl ChainResolver {
    pub(crate) async fn resolve_profile(
        &self,
        alias: &str,
    ) -> Result<SignedPaymentProfile, String> {
        if alias.trim_start().starts_with('₿') {
            return Err("BIP-353 discovers payment instructions through Bip353Resolver".into());
        }
        if let Some(profile) = self.local_registry.profile(alias) {
            return Ok(profile);
        }
        HttpsWellKnownResolver.fetch_profile(alias).await
    }
}

/// An in-memory registry. Handles returned by one chain share its entries.
#[derive(Clone, Default)]
#[wasm_bindgen]
pub struct LocalRegistry {
    profiles: Rc<RefCell<BTreeMap<String, SignedPaymentProfile>>>,
}

#[wasm_bindgen]
impl LocalRegistry {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn resolve_alias(&self, alias: &str) -> Result<String, String> {
        let profile = self
            .profile(alias)
            .ok_or_else(|| format!("not_found: {alias}"))?;
        public_signed_json(&profile)
    }

    pub fn add_profile(&self, profile_json: &str) -> Result<(), String> {
        let signed = decode_profile(profile_json.as_bytes())?;
        if !crypto::verify_signed_profile(&signed).unwrap_or(false) {
            return Err("invalid profile signature".into());
        }
        let alias = canonical_identifier(&signed.profile.alias);
        validation::validate_lightning_address(&alias).map_err(|err| err.to_string())?;
        let mut profiles = self.profiles.borrow_mut();
        if let Some(previous) = profiles.get(&alias) {
            if crypto::signed_profile_hash(previous).map_err(|err| err.to_string())?
                == crypto::signed_profile_hash(&signed).map_err(|err| err.to_string())?
            {
                return Ok(());
            }
            let next = &signed.profile;
            let current = &previous.profile;
            if current.revoked {
                return Err("a revoked local profile cannot be replaced".into());
            }
            let newer = match (current.sequence, next.sequence) {
                (Some(a), Some(b)) => b > a,
                (Some(_), None) => false,
                (None, Some(_)) => true,
                (None, None) => next.updated_at > current.updated_at,
            };
            if !newer {
                return Err("local profile update must advance its sequence or timestamp".into());
            }
            if next.identity_pubkey != current.identity_pubkey
                && !verify_key_rotation(previous, &signed).unwrap_or(false)
            {
                return Err("local profile update must preserve or rotate its identity".into());
            }
        }
        profiles.insert(alias, signed);
        Ok(())
    }

    pub fn list_profiles(&self) -> Vec<String> {
        self.profiles
            .borrow()
            .values()
            .filter_map(|profile| serde_json::to_string(profile).ok())
            .collect()
    }
}

impl LocalRegistry {
    fn profile(&self, alias: &str) -> Option<SignedPaymentProfile> {
        self.profiles
            .borrow()
            .get(&canonical_identifier(alias))
            .cloned()
    }
}

#[derive(Default)]
#[wasm_bindgen]
pub struct HttpsWellKnownResolver;

#[wasm_bindgen]
impl HttpsWellKnownResolver {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self
    }

    pub async fn resolve_alias_async(&self, alias: &str) -> Result<String, String> {
        let profile = self.fetch_profile(alias).await?;
        public_signed_json(&profile)
    }
}

impl HttpsWellKnownResolver {
    async fn fetch_profile(&self, alias: &str) -> Result<SignedPaymentProfile, String> {
        let alias = canonical_identifier(alias);
        validation::validate_lightning_address(&alias).map_err(|err| err.to_string())?;
        let (name, domain) = alias.split_once('@').ok_or("invalid alias")?;
        let mut url = url::Url::parse(&format!("https://{domain}/.well-known/satspath/"))
            .map_err(|err| err.to_string())?;
        url.path_segments_mut()
            .map_err(|_| "invalid profile endpoint")?
            .pop_if_empty()
            .push(name);
        let mut response = fetch_profile_response(&url).await?;
        if response.status() == 404 {
            // Older browser publishers used a .json suffix. Only a definitive
            // missing response may fall back to the previous path.
            url.path_segments_mut()
                .map_err(|_| "invalid profile endpoint")?
                .pop()
                .push(&format!("{name}.json"));
            response = fetch_profile_response(&url).await?;
        }
        if !response.ok() {
            return Err(format!(
                "profile endpoint returned HTTP {}",
                response.status()
            ));
        }
        let bytes = crate::browser_fetch::read_limited(&response, MAX_PROFILE_BYTES).await?;
        let profile = decode_profile(&bytes)?;
        if canonical_identifier(&profile.profile.alias) != alias {
            return Err("profile alias mismatch".into());
        }
        Ok(profile)
    }
}

async fn fetch_profile_response(url: &url::Url) -> Result<Response, String> {
    crate::ssrf::validate_url(url.as_str())?;

    let options = RequestInit::new();
    options.set_mode(RequestMode::Cors);
    options.set_redirect(RequestRedirect::Error);
    options.set_credentials(RequestCredentials::Omit);
    options.set_signal(Some(&AbortSignal::timeout_with_u32(10_000)));
    let request = Request::new_with_str_and_init(url.as_str(), &options)
        .map_err(|_| "invalid profile request")?;
    let window = window().ok_or("browser window required")?;
    JsFuture::from(window.fetch_with_request(&request))
        .await
        .map_err(|_| "profile request failed")?
        .dyn_into()
        .map_err(|_| "invalid profile response".into())
}

fn public_signed_json(profile: &SignedPaymentProfile) -> Result<String, String> {
    if !crypto::verify_signed_profile(profile).unwrap_or(false) {
        return Err("invalid profile signature".into());
    }
    if profile.profile.revoked
        || crypto::is_profile_expired_at(&profile.profile, crate::handoff::current_time())
    {
        return Err("profile expired or revoked".into());
    }
    serde_json::to_string(profile).map_err(|err| err.to_string())
}

fn decode_profile(bytes: &[u8]) -> Result<SignedPaymentProfile, String> {
    if bytes.len() > MAX_PROFILE_BYTES {
        return Err("signed profile exceeds size limit".into());
    }
    serde_json::from_slice(bytes).map_err(|err| err.to_string())
}

/// NIP-05 relay discovery is currently available through native core.
#[derive(Default)]
#[wasm_bindgen]
pub struct NostrNip05Resolver;

#[wasm_bindgen]
impl NostrNip05Resolver {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self
    }

    pub async fn resolve_alias_async(&self, _alias: &str) -> Result<String, String> {
        Err("Nostr relay resolution is not supported in browser WASM".into())
    }
}

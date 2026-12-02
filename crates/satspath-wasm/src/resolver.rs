//! WASM signed-profile resolver chain — local → HTTPS well-known → Nostr NIP-05.

use crate::types::SignedPaymentProfile;
use serde::Deserialize;
use std::future::Future;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{window, Request, RequestInit, RequestMode, Response};

// ===== Types =====

#[derive(Deserialize)]
struct Nip05Response {
    names: std::collections::HashMap<String, String>,
    relays: Option<std::collections::HashMap<String, Vec<String>>>,
}

#[derive(Deserialize)]
struct NostrEvent {
    pubkey: String,
    content: String,
}

#[derive(Deserialize)]
struct ProfileEventContent {
    profile: SignedPaymentProfile,
}

// ===== Trait for profile resolvers =====

pub trait ProfileResolver {
    fn resolve_alias(
        &self,
        alias: &str,
    ) -> impl Future<Output = Result<SignedPaymentProfile, String>> + Send;
}

/// Chain resolver that tries resolvers in order
#[wasm_bindgen]
pub struct ChainResolver {
    local_registry: LocalRegistry,
    https_resolver: HttpsWellKnownResolver,
    nostr_resolver: NostrNip05Resolver,
}

#[wasm_bindgen]
impl ChainResolver {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            local_registry: LocalRegistry::new(),
            https_resolver: HttpsWellKnownResolver,
            nostr_resolver: NostrNip05Resolver::new(),
        }
    }

    /// Resolve an alias to a signed payment profile (returns JSON string)
    pub async fn resolve_alias(&self, alias: &str) -> Result<String, String> {
        if alias.trim_start().starts_with('₿') {
            return Err("BIP-353 discovers payment instructions through Bip353Resolver".into());
        }

        // 1. Local registry
        if let Ok(profile) = self.local_registry.resolve_alias(alias).await {
            return serde_json::to_string(&profile).map_err(|e| e.to_string());
        }

        // 2. HTTPS Well-known
        if let Ok(profile) = self.https_resolver.resolve_alias_async(alias).await {
            return serde_json::to_string(&profile).map_err(|e| e.to_string());
        }

        // 3. Nostr NIP-05
        if let Ok(profile) = self.nostr_resolver.resolve_alias_async(alias).await {
            return serde_json::to_string(&profile).map_err(|e| e.to_string());
        }

        Err(format!("No resolver found profile for {}", alias))
    }

    #[wasm_bindgen(getter)]
    pub fn local_registry(&self) -> LocalRegistry {
        self.local_registry.clone()
    }
}

/// Local in-memory registry
#[wasm_bindgen]
#[derive(Clone)]
pub struct LocalRegistry {
    profiles: Vec<SignedPaymentProfile>,
}

#[wasm_bindgen]
impl LocalRegistry {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            profiles: Vec::new(),
        }
    }

    pub async fn resolve_alias(&self, alias: &str) -> Result<String, String> {
        let profiles = self.profiles.clone();
        let profile = profiles
            .iter()
            .find(|p| p.profile.alias.to_lowercase() == alias.to_lowercase())
            .cloned()
            .ok_or_else(|| format!("not_found: {}", alias))?;
        serde_json::to_string(&profile).map_err(|e| e.to_string())
    }

    pub fn add_profile(&mut self, profile_json: String) -> Result<(), String> {
        let profile: SignedPaymentProfile =
            serde_json::from_str(&profile_json).map_err(|e| e.to_string())?;
        Err("Use JavaScript to manage profiles".to_string())
    }

    pub fn list_profiles(&self) -> Vec<String> {
        self.profiles
            .iter()
            .filter_map(|p| serde_json::to_string(p).ok())
            .collect()
    }
}

/// HTTPS Well-known resolver (/.well-known/satspath/{alias}.json)
#[wasm_bindgen]
pub struct HttpsWellKnownResolver;

#[wasm_bindgen]
impl HttpsWellKnownResolver {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self
    }

    pub async fn resolve_alias_async(&self, alias: &str) -> Result<String, String> {
        let (name, domain) = split_alias(alias)?;
        let url = format!("https://{}/.well-known/satspath/{}.json", domain, name);

        // SSRF protection
        crate::ssrf::validate_url(&url)?;

        let mut opts = RequestInit::new();
        opts.set_method("GET");
        opts.set_mode(RequestMode::Cors);

        let request =
            Request::new_with_str_and_init(&url, &opts).map_err(|e| format!("{:?}", e))?;
        let window = window().ok_or("no window")?;
        let resp_value = JsFuture::from(window.fetch_with_request(&request))
            .await
            .map_err(|e| format!("Fetch failed: {:?}", e))?;
        let response: Response = resp_value.dyn_into().map_err(|_| "Invalid response")?;

        if !response.ok() {
            return Err("not_found".to_string());
        }

        let json = JsFuture::from(response.json().map_err(|e| format!("{:?}", e))?)
            .await
            .map_err(|e| format!("JSON parse failed: {:?}", e))?;

        let data: SignedPaymentProfile = serde_wasm_bindgen::from_value(json)
            .map_err(|e| format!("Deserialization failed: {:?}", e))?;

        if data.profile.alias.to_lowercase() != alias.to_lowercase() {
            return Err("Profile alias mismatch".to_string());
        }

        serde_json::to_string(&data).map_err(|e| e.to_string())
    }
}

/// Nostr NIP-05 resolver
#[wasm_bindgen]
pub struct NostrNip05Resolver {
    relay_urls: Vec<String>,
}

#[wasm_bindgen]
impl NostrNip05Resolver {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            relay_urls: vec![
                "wss://relay.nostr.band".to_string(),
                "wss://nostr-pub.wellorder.net".to_string(),
            ],
        }
    }

    pub async fn resolve_alias_async(&self, alias: &str) -> Result<String, String> {
        let (name, domain) = split_alias(alias)?;

        // 1. Fetch NIP-05
        let nip05 = self.fetch_nip05(&name, &domain).await?;
        let pubkey = nip05
            .names
            .get(&name.to_lowercase())
            .ok_or_else(|| format!("NIP-05 not found: {}@{}", name, domain))?;

        // 2. Query relays for kind 30078
        let d_tag = format!("satspath-profile:{}", alias.to_lowercase());
        let event = self.query_relays(pubkey, &d_tag).await?;

        // 3. Verify event author matches NIP-05 pubkey
        if event.pubkey.to_lowercase() != pubkey.to_lowercase() {
            return Err("Event author mismatch".to_string());
        }

        // 4. Parse profile from event content
        let profile_data: ProfileEventContent = serde_json::from_str(&event.content)
            .map_err(|e| format!("Invalid profile JSON: {}", e))?;

        serde_json::to_string(&profile_data.profile).map_err(|e| e.to_string())
    }

    async fn fetch_nip05(&self, name: &str, domain: &str) -> Result<Nip05Response, String> {
        let url = format!("https://{}/.well-known/nostr.json?name={}", domain, name);

        // SSRF protection
        crate::ssrf::validate_url(&url)?;

        let mut opts = RequestInit::new();
        opts.set_method("GET");
        opts.set_mode(RequestMode::Cors);

        let request =
            Request::new_with_str_and_init(&url, &opts).map_err(|e| format!("{:?}", e))?;
        let window = window().ok_or("no window")?;
        let resp_value = JsFuture::from(window.fetch_with_request(&request))
            .await
            .map_err(|e| format!("NIP-05 fetch failed: {:?}", e))?;
        let response: Response = resp_value.dyn_into().map_err(|_| "Invalid response")?;

        if !response.ok() {
            return Err("NIP-05 not found".to_string());
        }

        let json = JsFuture::from(response.json().map_err(|e| format!("{:?}", e))?)
            .await
            .map_err(|e| format!("JSON parse failed: {:?}", e))?;

        serde_wasm_bindgen::from_value(json)
            .map_err(|e| format!("NIP-05 deserialization failed: {:?}", e))
    }

    async fn query_relays(&self, _pubkey: &str, _d_tag: &str) -> Result<NostrEvent, String> {
        // Simplified - in production use WebSocket via web-sys
        // For now return not found
        Err("Nostr relay query not yet implemented".to_string())
    }
}

/// Default resolver chain
pub fn create_default_chain() -> ChainResolver {
    ChainResolver::new()
}

// ===== Helpers =====

fn split_alias(alias: &str) -> Result<(String, String), String> {
    let parts: Vec<&str> = alias.split('@').collect();
    if parts.len() != 2 {
        return Err("Invalid alias format".to_string());
    }
    Ok((parts[0].to_string(), parts[1].to_string()))
}

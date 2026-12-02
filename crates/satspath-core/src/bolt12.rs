//! BOLT12 — Standards-Compliant Offers, TLV Merkle Signing, Blinded Paths, and Onion Messaging.
//!
//! Implements the BOLT #12 Offer protocol and BOLT #4 Blinded Path wire format:
//! - Checksumless Bech32 string encoding/decoding (`NoChecksum`) with `+` whitespace continuation.
//! - All-TLV Merkle tree root hashing (`LnLeaf`, `LnNonce` + `all-tlvs`, `LnBranch`) and
//!   BIP-340 Schnorr signature generation/verification (`lightning` || `messagename` || `signature`).
//! - BOLT #4 wire-format `BlindedPath` encoding/decoding supporting 33-byte `pubkey` and
//!   9-byte `sciddir` introduction nodes, `u8` hop counts, and `u16` encrypted payload lengths.
//! - Interactive `invoice_request` payload construction, blinded path resolution, and
//!   `OnionMessageTransport` adapters for Core Lightning (CLN) and LDK interoperability.

use std::io::{Cursor, Read};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use bech32::FromBase32;
use bitcoin::bech32::primitives::decode::CheckedHrpstring;
use bitcoin::bech32::primitives::NoChecksum;
use bitcoin::bech32::Hrp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::BitcoinNetwork;

pub fn offer_hrp(network: BitcoinNetwork) -> &'static str {
    match network {
        BitcoinNetwork::Mainnet => "lno",
        BitcoinNetwork::Testnet => "lnot",
        BitcoinNetwork::Regtest => "lnob",
        BitcoinNetwork::Signet => "lnos",
    }
}

fn network_from_hrp(hrp: &str) -> Result<BitcoinNetwork> {
    match hrp {
        "lno" | "lnr" | "lni" => Ok(BitcoinNetwork::Mainnet),
        "lnot" | "lnrt" | "lnit" => Ok(BitcoinNetwork::Testnet),
        "lnob" | "lnrb" | "lnib" => Ok(BitcoinNetwork::Regtest),
        "lnos" | "lnrs" | "lnis" => Ok(BitcoinNetwork::Signet),
        _ => anyhow::bail!("invalid BOLT12 network HRP: {hrp}"),
    }
}

const SUPPORTED_CHAINS: [(bitcoin::blockdata::constants::ChainHash, BitcoinNetwork); 4] = {
    use bitcoin::blockdata::constants::ChainHash;
    [
        (ChainHash::BITCOIN, BitcoinNetwork::Mainnet),
        (ChainHash::TESTNET3, BitcoinNetwork::Testnet),
        (ChainHash::REGTEST, BitcoinNetwork::Regtest),
        (ChainHash::SIGNET, BitcoinNetwork::Signet),
    ]
};

fn offer_wire_networks(hrp: &str, records: &[TlvRecord]) -> Result<Vec<BitcoinNetwork>> {
    let hrp_network = network_from_hrp(hrp)?;
    let Some(chains) = records.iter().find(|record| record.tag == TLV_OFFER_CHAINS) else {
        return Ok(vec![hrp_network]);
    };
    let (hashes, remainder) = chains.value.as_chunks::<32>();
    if hashes.is_empty() || !remainder.is_empty() {
        anyhow::bail!("invalid offer chains");
    }
    let networks: Vec<_> = SUPPORTED_CHAINS
        .iter()
        .filter(|(hash, network)| {
            (hrp == "lno" || *network == hrp_network)
                && hashes.iter().any(|value| value == hash.as_bytes())
        })
        .map(|(_, network)| *network)
        .collect();
    if networks.is_empty() {
        anyhow::bail!("invalid or mismatched offer chains");
    }
    Ok(networks)
}

fn request_hrp(network: BitcoinNetwork) -> &'static str {
    match network {
        BitcoinNetwork::Mainnet => "lnr",
        BitcoinNetwork::Testnet => "lnrt",
        BitcoinNetwork::Regtest => "lnrb",
        BitcoinNetwork::Signet => "lnrs",
    }
}

fn invoice_hrp(network: BitcoinNetwork) -> &'static str {
    match network {
        BitcoinNetwork::Mainnet => "lni",
        BitcoinNetwork::Testnet => "lnit",
        BitcoinNetwork::Regtest => "lnib",
        BitcoinNetwork::Signet => "lnis",
    }
}

fn validate_msats(amount: u64) -> Result<()> {
    if amount == 0 || amount > crate::validation::MAX_PREVIEW_AMOUNT_SATS * 1000 {
        anyhow::bail!("BOLT12 amount must be positive and within Bitcoin supply");
    }
    Ok(())
}

// ============================================================================
// BOLT12 TLV Tags (BOLT #12 Specification)
// ============================================================================

/// Offer chains TLV tag (`2`).
pub const TLV_OFFER_CHAINS: u64 = 2;
/// Offer metadata TLV tag (`4`).
pub const TLV_OFFER_METADATA: u64 = 4;
/// Offer currency TLV tag (`6`).
pub const TLV_OFFER_CURRENCY: u64 = 6;
/// Offer amount TLV tag (`8`).
pub const TLV_OFFER_AMOUNT: u64 = 8;
/// Offer description TLV tag (`10`).
pub const TLV_OFFER_DESCRIPTION: u64 = 10;
/// Offer features TLV tag (`12`).
pub const TLV_OFFER_FEATURES: u64 = 12;
/// Offer absolute expiry TLV tag (`14`).
pub const TLV_OFFER_ABSOLUTE_EXPIRY: u64 = 14;
/// Offer blinded paths TLV tag (`16`).
pub const TLV_OFFER_PATHS: u64 = 16;
/// Offer issuer string TLV tag (`18`).
pub const TLV_OFFER_ISSUER: u64 = 18;
/// Offer quantity max TLV tag (`20`).
pub const TLV_OFFER_QUANTITY_MAX: u64 = 20;
/// Offer issuer node_id TLV tag (`22`).
pub const TLV_OFFER_NODE_ID: u64 = 22;
/// BOLT12 Schnorr signature TLV tag (`240`).
pub const TLV_SIGNATURE: u64 = 240;

/// Invoice request metadata TLV tag (`0`).
pub const TLV_INVREQ_METADATA: u64 = 0;
/// Invoice request chains TLV tag (`2` in offer, `offer_id` in SatsPath stream).
pub const TLV_INVREQ_OFFER_ID: u64 = 2;
/// Invoice request amount TLV tag (`4`).
pub const TLV_INVREQ_AMOUNT: u64 = 4;
/// Invoice request features TLV tag (`6`).
pub const TLV_INVREQ_FEATURES: u64 = 6;
/// Invoice request quantity TLV tag (`8`).
pub const TLV_INVREQ_QUANTITY: u64 = 8;
/// Invoice request payer_id TLV tag (`10` / `88`).
pub const TLV_INVREQ_PAYER_ID: u64 = 10;
/// Invoice request payer_note TLV tag (`12` / `89`).
pub const TLV_INVREQ_PAYER_NOTE: u64 = 12;
/// Invoice request reply blinded paths TLV tag (`14`).
pub const TLV_INVREQ_PATHS: u64 = 14;

/// Invoice blinded paths TLV tag (`0`).
pub const TLV_INVOICE_PATHS: u64 = 0;
/// Invoice offer_id TLV tag (`2`).
pub const TLV_INVOICE_OFFER_ID: u64 = 2;
/// Invoice payer_id TLV tag (`4`).
pub const TLV_INVOICE_PAYER_ID: u64 = 4;
/// Invoice created_at timestamp TLV tag (`6`).
pub const TLV_INVOICE_CREATED_AT: u64 = 6;
/// Invoice relative_expiry seconds TLV tag (`8`).
pub const TLV_INVOICE_RELATIVE_EXPIRY: u64 = 8;
/// Invoice payment_hash TLV tag (`10`).
pub const TLV_INVOICE_PAYMENT_HASH: u64 = 10;
/// Invoice amount_msats TLV tag (`12`).
pub const TLV_INVOICE_AMOUNT: u64 = 12;
/// Invoice features TLV tag (`14`).
pub const TLV_INVOICE_FEATURES: u64 = 14;
/// Invoice signing node_id TLV tag (`16`).
pub const TLV_INVOICE_NODE_ID: u64 = 16;
/// Invoice fallback on-chain address TLV tag (`20`).
pub const TLV_INVOICE_FALLBACK_ADDRESS: u64 = 20;

// ============================================================================
// Core TLV Serialization Helpers (BigSize, tu64, TLV Streams)
// ============================================================================

/// A single Type-Length-Value record in a BOLT #1 / BOLT #12 stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlvRecord {
    /// TLV numeric type tag.
    pub tag: u64,
    /// Raw value bytes.
    pub value: Vec<u8>,
}

/// Read a Lightning `BigSize` integer from a byte cursor.
///
/// # Errors
/// Returns an error if the stream is truncated.
pub fn read_bigsize(cursor: &mut Cursor<&[u8]>) -> Result<u64> {
    let mut first = [0u8; 1];
    cursor
        .read_exact(&mut first)
        .context("reading bigsize prefix")?;
    match first[0] {
        0x00..=0xfc => Ok(first[0] as u64),
        0xfd => {
            let mut buf = [0u8; 2];
            cursor
                .read_exact(&mut buf)
                .context("reading bigsize 2-byte value")?;
            let value = u16::from_be_bytes(buf) as u64;
            if value < 0xfd {
                anyhow::bail!("non-canonical BigSize");
            }
            Ok(value)
        }
        0xfe => {
            let mut buf = [0u8; 4];
            cursor
                .read_exact(&mut buf)
                .context("reading bigsize 4-byte value")?;
            let value = u32::from_be_bytes(buf) as u64;
            if value <= 0xffff {
                anyhow::bail!("non-canonical BigSize");
            }
            Ok(value)
        }
        0xff => {
            let mut buf = [0u8; 8];
            cursor
                .read_exact(&mut buf)
                .context("reading bigsize 8-byte value")?;
            let value = u64::from_be_bytes(buf);
            if value <= 0xffff_ffff {
                anyhow::bail!("non-canonical BigSize");
            }
            Ok(value)
        }
    }
}

/// Write a Lightning `BigSize` integer into `buf`.
pub fn write_bigsize(val: u64, buf: &mut Vec<u8>) {
    if val <= 0xfc {
        buf.push(val as u8);
    } else if val <= 0xffff {
        buf.push(0xfd);
        buf.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= 0xffff_ffff {
        buf.push(0xfe);
        buf.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        buf.push(0xff);
        buf.extend_from_slice(&val.to_be_bytes());
    }
}

/// Decode a minimal big-endian `tu64` integer from `bytes`.
///
/// # Errors
/// Returns an error if `bytes.len() > 8`.
pub fn read_tu64(bytes: &[u8]) -> Result<u64> {
    if bytes.len() > 8 {
        anyhow::bail!("tu64 overflow: length is {} bytes", bytes.len());
    }
    if bytes.first() == Some(&0) {
        anyhow::bail!("non-canonical tu64 leading zero");
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    let mut buf = [0u8; 8];
    buf[8 - bytes.len()..].copy_from_slice(bytes);
    Ok(u64::from_be_bytes(buf))
}

/// Encode a `u64` into minimal big-endian `tu64` bytes.
pub fn write_tu64(mut val: u64) -> Vec<u8> {
    if val == 0 {
        return vec![];
    }
    let mut bytes = Vec::new();
    while val > 0 {
        bytes.push((val & 0xff) as u8);
        val >>= 8;
    }
    bytes.reverse();
    bytes
}

/// Decode consecutive `BigSize` type-length-value records from a byte stream.
///
/// # Errors
/// Returns an error for truncated `BigSize` fields, lengths that do not fit in `usize`,
/// or values longer than the remaining stream.
pub fn decode_tlv_stream(bytes: &[u8]) -> Result<Vec<TlvRecord>> {
    let mut cursor = Cursor::new(bytes);
    let mut records = Vec::new();
    while (cursor.position() as usize) < bytes.len() {
        let tag = read_bigsize(&mut cursor)?;
        if records.last().is_some_and(|r: &TlvRecord| r.tag >= tag) {
            anyhow::bail!("TLV tags must be unique and strictly increasing");
        }
        let len_raw = read_bigsize(&mut cursor)?;
        let len = usize::try_from(len_raw).context("TLV record length does not fit in usize")?;
        let remaining = bytes.len().saturating_sub(cursor.position() as usize);
        if len > remaining {
            anyhow::bail!(
                "TLV record value length ({len} bytes) exceeds remaining stream bytes ({remaining} bytes)"
            );
        }
        let mut val = vec![0u8; len];
        cursor.read_exact(&mut val).context("reading TLV value")?;
        records.push(TlvRecord { tag, value: val });
    }
    Ok(records)
}

/// Encode a slice of [`TlvRecord`]s into canonical tag-sorted TLV bytes.
pub fn encode_tlv_stream(records: &[TlvRecord]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut sorted = records.to_vec();
    sorted.sort_by_key(|r| r.tag);
    for rec in sorted {
        write_bigsize(rec.tag, &mut out);
        write_bigsize(rec.value.len() as u64, &mut out);
        out.extend_from_slice(&rec.value);
    }
    out
}

/// Encode a single [`TlvRecord`] (`type || length || value`).
pub fn encode_single_tlv(record: &TlvRecord) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + record.value.len());
    write_bigsize(record.tag, &mut out);
    write_bigsize(record.value.len() as u64, &mut out);
    out.extend_from_slice(&record.value);
    out
}

// ============================================================================
// BOLT12 TLV Merkle Tree & BIP-340 Schnorr Signatures
// ============================================================================

/// Compute a BIP-340 / BOLT #12 tagged SHA-256 hash:
/// `SHA256(SHA256(tag) || SHA256(tag) || msg)`.
pub fn bolt12_tagged_hash(tag: &[u8], msg: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag);
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(msg);
    hasher.finalize().into()
}

/// Combine two 32-byte Merkle node hashes in lexicographical order using `"LnBranch"`:
/// `SHA256(SHA256("LnBranch") || SHA256("LnBranch") || min(a, b) || max(a, b))`.
pub fn bolt12_merkle_branch(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut payload = [0u8; 64];
    if a <= b {
        payload[..32].copy_from_slice(a);
        payload[32..].copy_from_slice(b);
    } else {
        payload[..32].copy_from_slice(b);
        payload[32..].copy_from_slice(a);
    }
    bolt12_tagged_hash(b"LnBranch", &payload)
}

/// Compute the BOLT #12 Merkle root over the TLVs outside the signature range.
/// Each TLV is paired with a nonce derived from the first TLV and its own type.
pub fn compute_bolt12_merkle_root(records: &[TlvRecord]) -> Result<[u8; 32]> {
    compute_merkle_root(records, false)
}

fn compute_merkle_root(records: &[TlvRecord], legacy_nonce: bool) -> Result<[u8; 32]> {
    let mut unsigned: Vec<&TlvRecord> = records
        .iter()
        .filter(|r| !(240..=1000).contains(&r.tag))
        .collect();
    if unsigned.is_empty() {
        anyhow::bail!("cannot compute BOLT12 Merkle root of empty TLV stream");
    }
    unsigned.sort_by_key(|r| r.tag);

    let mut nonce_tag = b"LnNonce".to_vec();
    if legacy_nonce {
        for record in &unsigned {
            nonce_tag.extend_from_slice(&encode_single_tlv(record));
        }
    } else {
        nonce_tag.extend_from_slice(&encode_single_tlv(unsigned[0]));
    }

    let mut nodes = Vec::with_capacity(unsigned.len());
    for record in unsigned {
        let tlv = encode_single_tlv(record);
        let leaf = bolt12_tagged_hash(b"LnLeaf", &tlv);
        let nonce = if legacy_nonce {
            bolt12_tagged_hash(&nonce_tag, &tlv)
        } else {
            let mut tlv_type = Vec::with_capacity(9);
            write_bigsize(record.tag, &mut tlv_type);
            bolt12_tagged_hash(&nonce_tag, &tlv_type)
        };
        nodes.push(bolt12_merkle_branch(&leaf, &nonce));
    }

    while nodes.len() > 1 {
        let mut next_level = Vec::with_capacity(nodes.len().div_ceil(2));
        let mut i = 0;
        while i + 1 < nodes.len() {
            next_level.push(bolt12_merkle_branch(&nodes[i], &nodes[i + 1]));
            i += 2;
        }
        if i < nodes.len() {
            next_level.push(nodes[i]);
        }
        nodes = next_level;
    }

    Ok(nodes[0])
}

/// Compute the 32-byte BIP-340 Schnorr signature message digest for a BOLT #12 message:
/// `TaggedHash("lightning" || message_name || "signature", merkle_root)`.
pub fn bolt12_signature_digest(message_name: &str, merkle_root: &[u8; 32]) -> [u8; 32] {
    let tag = format!("lightning{message_name}signature");
    bolt12_tagged_hash(tag.as_bytes(), merkle_root)
}

/// Host wallet/node signing boundary. Implementations live outside SatsPath and
/// retain all private keys and credentials. Only public TLVs cross this boundary.
pub trait Bolt12Signer: Send + Sync {
    fn public_key(&self) -> secp256k1::PublicKey;
    fn sign_bolt12(&self, message_name: &str, records: &[TlvRecord]) -> Result<[u8; 64]>;
}

/// Ask the host to sign public BOLT12 data and verify its response.
pub fn sign_bolt12_tlv_stream(
    message_name: &str,
    records: &[TlvRecord],
    signer: &dyn Bolt12Signer,
) -> Result<[u8; 64]> {
    let signature = signer.sign_bolt12(message_name, records)?;
    if !verify_bolt12_tlv_signature(
        message_name,
        records,
        &hex::encode(signer.public_key().serialize()),
        &hex::encode(signature),
    )? {
        anyhow::bail!("host signer returned an invalid BOLT12 signature");
    }
    Ok(signature)
}

/// Verify a BOLT #12 BIP-340 Schnorr signature over `records` for `message_name` against `pubkey_hex`.
///
/// Accepts either a 33-byte compressed secp256k1 public key or a 32-byte x-only public key.
///
/// # Errors
/// Returns an error if the public key or signature hex is malformed or the TLV stream is empty.
pub fn verify_bolt12_tlv_signature(
    message_name: &str,
    records: &[TlvRecord],
    pubkey_hex: &str,
    signature_hex: &str,
) -> Result<bool> {
    let root = compute_bolt12_merkle_root(records)?;
    verify_bolt12_signature_root(message_name, &root, pubkey_hex, signature_hex)
}

// The local experimental encodings predate the BOLT #12 nonce calculation.
fn verify_legacy_wire_signature(
    message_name: &str,
    records: &[TlvRecord],
    pubkey_hex: &str,
    signature_hex: &str,
) -> Result<bool> {
    if verify_bolt12_tlv_signature(message_name, records, pubkey_hex, signature_hex)? {
        return Ok(true);
    }
    let root = compute_merkle_root(records, true)?;
    verify_bolt12_signature_root(message_name, &root, pubkey_hex, signature_hex)
}

fn verify_bolt12_signature_root(
    message_name: &str,
    merkle_root: &[u8; 32],
    pubkey_hex: &str,
    signature_hex: &str,
) -> Result<bool> {
    let digest = bolt12_signature_digest(message_name, merkle_root);
    let msg = secp256k1::Message::from_digest_slice(&digest).context("creating Schnorr message")?;

    let sig_bytes = hex::decode(signature_hex.trim()).context("invalid signature hex")?;
    let sig = secp256k1::schnorr::Signature::from_slice(&sig_bytes)
        .map_err(|e| anyhow!("invalid 64-byte Schnorr signature: {e}"))?;

    let pk_bytes = hex::decode(pubkey_hex.trim()).context("invalid pubkey hex")?;
    let xonly = if pk_bytes.len() == 33 {
        let pk = secp256k1::PublicKey::from_slice(&pk_bytes)
            .map_err(|e| anyhow!("invalid 33-byte public key: {e}"))?;
        pk.x_only_public_key().0
    } else if pk_bytes.len() == 32 {
        secp256k1::XOnlyPublicKey::from_slice(&pk_bytes)
            .map_err(|e| anyhow!("invalid 32-byte x-only public key: {e}"))?
    } else {
        anyhow::bail!("unexpected public key length: {} bytes", pk_bytes.len());
    };

    let secp = secp256k1::Secp256k1::verification_only();
    Ok(secp.verify_schnorr(&sig, &msg, &xonly).is_ok())
}

// ============================================================================
// Blinded Path Types (BOLT #4 Wire Format & Privacy-Preserving Routing)
// ============================================================================

/// Maximum allowed hops in a single BOLT12 blinded path.
pub const MAX_BLINDED_PATH_HOPS: usize = 100;

/// Validate that a 33-byte slice is a valid compressed `secp256k1` public key.
fn validate_compressed_pubkey_bytes(bytes: &[u8]) -> Result<()> {
    if bytes.len() != 33 || !matches!(bytes.first(), Some(0x02 | 0x03)) {
        anyhow::bail!("expected 33-byte compressed secp256k1 public key");
    }
    secp256k1::PublicKey::from_slice(bytes)
        .map_err(|e| anyhow!("invalid secp256k1 public key: {e}"))?;
    Ok(())
}

/// Blinded hop in a BOLT #4 / BOLT #12 blinded path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlindedHop {
    /// 33-byte compressed blinded node public key (hex).
    pub blinded_node_id: String,
    /// Encrypted recipient data payload (hex).
    pub encrypted_payload: String,
}

/// Blinded path for BOLT12 (privacy-preserving onion routing).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlindedPath {
    /// Hex-encoded 33-byte compressed public key or 9-byte `sciddir` (`0x00`/`0x01` + 8-byte `scid`).
    pub introduction_node_id: String,
    /// Hex-encoded 33-byte ephemeral blinding point public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blinding_point: Option<String>,
    /// Ordered sequence of blinded hops from the introduction node to the recipient.
    pub blinded_hops: Vec<BlindedHop>,
}

/// Parsed introduction node target for a [`BlindedPath`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntroductionNode {
    /// Direct 33-byte compressed node public key (hex).
    NodeId(String),
    /// Directed short channel ID (`direction` 0 or 1 and 64-bit `scid`).
    DirectedShortChannelId {
        /// Direction bit (`0` = lesser node ID, `1` = greater node ID).
        direction: u8,
        /// 64-bit Lightning short channel ID.
        scid: u64,
    },
}

impl BlindedPath {
    /// Number of hops in this blinded path.
    pub fn hop_count(&self) -> usize {
        self.blinded_hops.len()
    }

    /// Parse the introduction node identifier as either a `NodeId` or a `DirectedShortChannelId`.
    ///
    /// # Errors
    /// Returns an error if `introduction_node_id` is neither a valid 9-byte `sciddir` nor a 33-byte pubkey.
    pub fn parsed_introduction_node(&self) -> Result<IntroductionNode> {
        let intro_bytes = hex::decode(&self.introduction_node_id)
            .context("invalid hex for introduction_node_id")?;
        match intro_bytes.as_slice() {
            [dir @ (0 | 1), rest @ ..] if rest.len() == 8 => {
                let mut scid_bytes = [0u8; 8];
                scid_bytes.copy_from_slice(rest);
                Ok(IntroductionNode::DirectedShortChannelId {
                    direction: *dir,
                    scid: u64::from_be_bytes(scid_bytes),
                })
            }
            _ => {
                validate_compressed_pubkey_bytes(&intro_bytes)?;
                Ok(IntroductionNode::NodeId(self.introduction_node_id.clone()))
            }
        }
    }

    /// Encode this blinded path into BOLT #4 wire format:
    /// `first_node_id (33B pubkey or 9B sciddir) || blinding_point (33B) || u8 num_hops || hops...`
    /// where each hop is `blinded_node_id (33B) || u16_be encrypted_data_len || encrypted_recipient_data`.
    ///
    /// # Errors
    /// Returns an error if `blinded_hops` is empty or exceeds `MAX_BLINDED_PATH_HOPS`,
    /// or if any public key or hex payload is invalid.
    pub fn encode_bytes(&self) -> Result<Vec<u8>> {
        let num_hops = self.blinded_hops.len();
        if num_hops == 0 {
            anyhow::bail!("num_hops must be at least 1");
        }
        if num_hops > MAX_BLINDED_PATH_HOPS {
            anyhow::bail!("excessive num_hops: {num_hops} exceeds maximum {MAX_BLINDED_PATH_HOPS}");
        }
        let mut buf = Vec::new();
        let intro_bytes = hex::decode(&self.introduction_node_id)
            .context("invalid hex for introduction_node_id")?;
        match intro_bytes.as_slice() {
            [0 | 1, ..] if intro_bytes.len() == 9 => {}
            _ => validate_compressed_pubkey_bytes(&intro_bytes)?,
        }
        buf.extend_from_slice(&intro_bytes);

        let bp = self
            .blinding_point
            .as_ref()
            .context("missing blinding point")?;
        let bp_bytes = hex::decode(bp).context("invalid hex for blinding_point")?;
        validate_compressed_pubkey_bytes(&bp_bytes)?;
        buf.extend_from_slice(&bp_bytes);

        buf.push(num_hops as u8);
        for hop in &self.blinded_hops {
            let hop_node_bytes =
                hex::decode(&hop.blinded_node_id).context("invalid hex for blinded_node_id")?;
            validate_compressed_pubkey_bytes(&hop_node_bytes)?;
            buf.extend_from_slice(&hop_node_bytes);

            let enc_bytes =
                hex::decode(&hop.encrypted_payload).context("invalid hex for encrypted_payload")?;
            let enc_len =
                u16::try_from(enc_bytes.len()).context("encrypted payload exceeds u16")?;
            buf.extend_from_slice(&enc_len.to_be_bytes());
            buf.extend_from_slice(&enc_bytes);
        }
        Ok(buf)
    }

    /// Decode a single BOLT #4 blinded path from `bytes`, rejecting trailing bytes.
    ///
    /// # Errors
    /// Returns an error for invalid keys, truncated fields, zero or `> 100` hops,
    /// payload lengths exceeding remaining bytes, or trailing bytes.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(bytes);
        let path = Self::decode_from_cursor(&mut cursor)?;
        if cursor.position() as usize != bytes.len() {
            anyhow::bail!("trailing bytes in blinded path");
        }
        Ok(path)
    }

    /// Decode one BOLT #4 blinded path from `cursor` (used when multiple paths are concatenated in `paths` TLV).
    pub fn decode_from_cursor(cursor: &mut Cursor<&[u8]>) -> Result<Self> {
        let mut first = [0u8; 1];
        cursor
            .read_exact(&mut first)
            .context("reading introduction node ID")?;
        let intro_len = match first[0] {
            0 | 1 => 9,
            2 | 3 => 33,
            _ => anyhow::bail!("invalid introduction node ID prefix"),
        };
        let mut intro = vec![0u8; intro_len];
        intro[0] = first[0];
        cursor
            .read_exact(&mut intro[1..])
            .context("reading introduction node ID")?;
        if intro_len == 33 {
            validate_compressed_pubkey_bytes(&intro)?;
        }

        let mut bp = [0u8; 33];
        cursor
            .read_exact(&mut bp)
            .context("reading blinding point")?;
        validate_compressed_pubkey_bytes(&bp)?;

        let mut count = [0u8; 1];
        cursor.read_exact(&mut count).context("reading num_hops")?;
        let num_hops = usize::from(count[0]);
        if num_hops == 0 {
            anyhow::bail!("num_hops must be at least 1");
        }
        if num_hops > MAX_BLINDED_PATH_HOPS {
            anyhow::bail!("excessive num_hops: {num_hops} exceeds maximum {MAX_BLINDED_PATH_HOPS}");
        }
        let remaining = cursor
            .get_ref()
            .len()
            .saturating_sub(cursor.position() as usize);
        if num_hops > remaining / 35 {
            anyhow::bail!(
                "invalid num_hops: {num_hops} requires more bytes than remaining ({remaining})"
            );
        }
        let mut hops = Vec::with_capacity(num_hops);

        for _ in 0..num_hops {
            let mut hop_node = [0u8; 33];
            cursor
                .read_exact(&mut hop_node)
                .context("reading blinded node ID")?;
            validate_compressed_pubkey_bytes(&hop_node)?;
            let mut enc_len_buf = [0u8; 2];
            cursor
                .read_exact(&mut enc_len_buf)
                .context("reading encrypted payload length")?;
            let enc_len = usize::from(u16::from_be_bytes(enc_len_buf));
            let remaining_enc = cursor
                .get_ref()
                .len()
                .saturating_sub(cursor.position() as usize);
            if enc_len > remaining_enc {
                anyhow::bail!(
                    "encrypted payload length ({enc_len} bytes) exceeds remaining bytes ({remaining_enc} bytes)"
                );
            }
            let mut enc_payload = vec![0u8; enc_len];
            cursor
                .read_exact(&mut enc_payload)
                .context("reading encrypted payload")?;

            hops.push(BlindedHop {
                blinded_node_id: hex::encode(hop_node),
                encrypted_payload: hex::encode(enc_payload),
            });
        }

        Ok(BlindedPath {
            introduction_node_id: hex::encode(intro),
            blinding_point: Some(hex::encode(bp)),
            blinded_hops: hops,
        })
    }
}

// ============================================================================
// Checksumless & Concatenated BOLT12 Bech32 Helpers
// ============================================================================

/// Normalize a BOLT #12 string by validating case uniformity and stripping `+` followed by
/// optional whitespace (`+\s*`) per the BOLT #12 encoding specification.
///
/// # Errors
/// Returns an error if the string mixes uppercase and lowercase, ends with `+`,
/// or has `+` before the `'1'` HRP separator.
pub fn normalize_bolt12_bech32_str(input: &str) -> Result<String> {
    let trimmed = input.trim();
    if trimmed.len() > 64 * 1024 {
        anyhow::bail!("BOLT12 string too large");
    }
    if trimmed.is_empty() {
        anyhow::bail!("BOLT12 string cannot be empty");
    }
    let has_lower = trimmed.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = trimmed.chars().any(|c| c.is_ascii_uppercase());
    if has_lower && has_upper {
        anyhow::bail!("BOLT12 string cannot mix uppercase and lowercase characters");
    }

    let mut out = String::with_capacity(trimmed.len());
    let mut seen_sep = false;
    let mut chars = trimmed.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '+' {
            if !seen_sep {
                anyhow::bail!("invalid '+' before Bech32 separator '1'");
            }
            while let Some(&next) = chars.peek() {
                if next.is_ascii_whitespace() {
                    chars.next();
                } else {
                    break;
                }
            }
            if chars.peek().is_none() {
                anyhow::bail!("BOLT12 string cannot end with '+'");
            }
        } else {
            let lower_c = c.to_ascii_lowercase();
            if lower_c == '1' {
                seen_sep = true;
            }
            out.push(lower_c);
        }
    }
    Ok(out)
}

/// Decode a BOLT #12 Bech32 string into `(hrp, raw_tlv_bytes)`.
///
/// Accepts standards-compliant checksumless strings (`NoChecksum`, including `+` continuation)
/// as well as Bech32/Bech32m checksummed strings.
///
/// # Errors
/// Returns an error if the string is not valid Bech32 or has incomplete byte padding.
pub fn decode_bolt12_bech32(input: &str) -> Result<(String, Vec<u8>)> {
    let normalized = normalize_bolt12_bech32_str(input)?;

    // 1. Attempt checksummed Bech32/Bech32m decoding first (backwards-compatible with checksummed vectors)
    if let Ok((hrp, data, _)) = bech32::decode(&normalized) {
        if let Ok(raw) = Vec::<u8>::from_base32(&data) {
            return Ok((hrp, raw));
        }
    }

    // 2. Specification-compliant checksumless BOLT #12 decoding
    let checked = CheckedHrpstring::new::<NoChecksum>(&normalized)
        .context("invalid BOLT12 checksumless bech32 encoding")?;
    let hrp = checked.hrp().as_str().to_string();
    checked
        .validate_segwit_padding()
        .context("invalid BOLT12 padding")?;
    let raw: Vec<u8> = checked.byte_iter().collect();
    Ok((hrp, raw))
}

/// Encode raw TLV bytes into a standards-compliant checksumless BOLT #12 Bech32 string.
///
/// # Errors
/// Returns an error if `hrp` is not a valid Bech32 human-readable part.
pub fn encode_bolt12_bech32_checksumless(hrp_str: &str, raw_tlv: &[u8]) -> Result<String> {
    let hrp = Hrp::parse(hrp_str).context("invalid BOLT12 HRP")?;
    bitcoin::bech32::encode::<NoChecksum>(hrp, raw_tlv)
        .context("encoding checksumless BOLT12 string")
}

// ============================================================================
// BOLT12 Offer
// ============================================================================

/// BOLT12 Offer — a reusable payment request that can be used multiple times.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Bolt12Offer {
    /// The offer string (`lno1...`, `lnot1...`, `lnob1...`, or `lnos1...`)
    pub offer: String,
    /// Human-readable description
    pub description: Option<String>,
    /// Amount in millisatoshis (`None` = amount-less offer)
    pub amount_msats: Option<u64>,
    /// ISO 4712 currency code (defaults to `"btc"`)
    pub currency: Option<String>,
    /// Minimum amount in millisatoshis
    pub min_amount_msats: Option<u64>,
    /// Maximum amount in millisatoshis
    pub max_amount_msats: Option<u64>,
    /// Quantity max (for multiple units)
    pub quantity: Option<u64>,
    /// Absolute expiry time (Unix timestamp)
    pub absolute_expiry: Option<u64>,
    /// Relative expiry in seconds from creation
    pub relative_expiry: Option<u64>,
    /// Unblinded routing paths (legacy)
    pub paths: Option<Vec<Vec<String>>>,
    /// Blinded paths for privacy-preserving onion message routing
    pub blinded_paths: Option<Vec<BlindedPath>>,
    /// Issuer string
    pub issuer: Option<String>,
    /// Node ID of the offer creator (compressed 33-byte pubkey hex)
    pub node_id: Option<String>,
    /// Optional BIP-340 Schnorr signature (64-byte hex)
    pub signature: Option<String>,
}

impl Bolt12Offer {
    /// Whether this offer includes at least one blinded path.
    pub fn has_blinded_paths(&self) -> bool {
        self.blinded_paths
            .as_ref()
            .map(|p| !p.is_empty())
            .unwrap_or(false)
    }

    /// Return the primary (first) blinded path advertised by this offer, if any.
    pub fn primary_blinded_path(&self) -> Option<&BlindedPath> {
        self.blinded_paths.as_ref().and_then(|p| p.first())
    }

    /// Check whether the offer has expired at Unix timestamp `now`.
    pub fn is_expired(&self, now: u64) -> bool {
        if let Some(exp) = self.absolute_expiry {
            if now >= exp {
                return true;
            }
        }
        false
    }

    /// Check whether `amount_msats` satisfies this offer's minimum/maximum bounds.
    pub fn is_amount_valid(&self, amount_msats: u64) -> bool {
        if validate_msats(amount_msats).is_err() {
            return false;
        }
        if let Some(fixed) = self.amount_msats {
            if amount_msats != fixed {
                return false;
            }
        }
        if let Some(min) = self.min_amount_msats {
            if amount_msats < min {
                return false;
            }
        }
        if let Some(max) = self.max_amount_msats {
            if amount_msats > max {
                return false;
            }
        }
        true
    }

    /// Compute the 32-byte BOLT #12 TLV Merkle root (`offer_id`) of this offer.
    ///
    /// # Errors
    /// Returns an error if the offer string cannot be decoded into a valid TLV stream.
    pub fn merkle_root(&self) -> Result<[u8; 32]> {
        let (hrp, raw) = decode_bolt12_bech32(self.offer.trim())?;
        if !matches!(hrp.as_str(), "lno" | "lnot" | "lnob" | "lnos") {
            anyhow::bail!("invalid offer HRP: {hrp}");
        }
        let records = decode_tlv_stream(&raw)?;
        compute_bolt12_merkle_root(&records)
    }

    /// Compute the 32-byte `offer_id` (BOLT #12 TLV Merkle root).
    pub fn offer_id(&self) -> Result<[u8; 32]> {
        self.merkle_root()
    }

    /// Verify the optional BIP-340 Schnorr signature (`tag 240`) on this offer against `node_id`.
    ///
    /// Returns `Ok(true)` if a valid signature and `node_id` are present and match the TLV Merkle root,
    /// or `Ok(false)` if unsigned or invalid.
    pub fn verify_signature(&self) -> Result<bool> {
        let (Some(ref node_id), Some(ref sig)) = (&self.node_id, &self.signature) else {
            return Ok(false);
        };
        let (_, raw) = decode_bolt12_bech32(self.offer.trim())?;
        let records = decode_tlv_stream(&raw)?;
        verify_legacy_wire_signature("offer", &records, node_id, sig)
    }
}

// ============================================================================
// BOLT12 Invoice Request
// ============================================================================

/// BOLT12 Invoice Request — sent by a payer over Onion Messages to request an invoice for an offer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Bolt12InvoiceRequest {
    pub network: BitcoinNetwork,
    /// The offer string or hex `offer_id` this request references
    pub offer: String,
    /// Requested amount in millisatoshis
    pub amount_msats: u64,
    /// Payer's transient 33-byte node/signing public key (hex)
    pub payer_node_id: Option<String>,
    /// Requested item quantity
    pub quantity: Option<u64>,
    /// Optional payer note
    pub payer_note: Option<String>,
    /// Unblinded paths
    pub paths: Option<Vec<Vec<String>>>,
    /// Payer reply blinded paths (`invreq_paths`)
    pub blinded_paths: Option<Vec<BlindedPath>>,
    /// Absolute expiry (Unix timestamp)
    pub absolute_expiry: Option<u64>,
    /// Relative expiry in seconds
    pub relative_expiry: Option<u64>,
    /// Payer's 64-byte BIP-340 Schnorr signature over the `invoice_request` TLV Merkle root (hex)
    pub signature: Option<String>,
}

impl Bolt12InvoiceRequest {
    /// Build the unsigned TLV records for this `invoice_request`.
    pub fn to_unsigned_tlv_records(&self, offer_id: &[u8; 32]) -> Result<Vec<TlvRecord>> {
        let mut records = Vec::new();
        records.push(TlvRecord {
            tag: TLV_INVREQ_METADATA,
            value: vec![0x01, 0x02, 0x03, 0x04],
        });
        records.push(TlvRecord {
            tag: TLV_INVREQ_OFFER_ID,
            value: offer_id.to_vec(),
        });
        records.push(TlvRecord {
            tag: TLV_INVREQ_AMOUNT,
            value: write_tu64(self.amount_msats),
        });
        if let Some(qty) = self.quantity {
            records.push(TlvRecord {
                tag: TLV_INVREQ_QUANTITY,
                value: write_tu64(qty),
            });
        }
        if let Some(ref pid) = self.payer_node_id {
            let bytes = hex::decode(pid).context("invalid payer_node_id hex")?;
            records.push(TlvRecord {
                tag: TLV_INVREQ_PAYER_ID,
                value: bytes,
            });
        }
        if let Some(ref note) = self.payer_note {
            records.push(TlvRecord {
                tag: TLV_INVREQ_PAYER_NOTE,
                value: note.as_bytes().to_vec(),
            });
        }
        if let Some(ref bpaths) = self.blinded_paths {
            if !bpaths.is_empty() {
                let mut concat = Vec::new();
                for bp in bpaths {
                    concat.extend_from_slice(&bp.encode_bytes()?);
                }
                records.push(TlvRecord {
                    tag: TLV_INVREQ_PATHS,
                    value: concat,
                });
            }
        }
        Ok(records)
    }

    /// Compute the 32-byte BOLT #12 `invoice_request` Merkle root (`request_id`).
    pub fn request_id(&self, offer_id: &[u8; 32]) -> [u8; 32] {
        let records = self.to_unsigned_tlv_records(offer_id).unwrap_or_else(|_| {
            vec![TlvRecord {
                tag: TLV_INVREQ_OFFER_ID,
                value: offer_id.to_vec(),
            }]
        });
        compute_bolt12_merkle_root(&records).unwrap_or([0u8; 32])
    }

    /// Verify the BIP-340 Schnorr signature on this `invoice_request` against `payer_node_id`.
    pub fn verify_signature(&self, offer_id: &[u8; 32]) -> Result<bool> {
        let (Some(ref payer_pk), Some(ref sig)) = (&self.payer_node_id, &self.signature) else {
            return Ok(false);
        };
        let records = self.to_unsigned_tlv_records(offer_id)?;
        verify_legacy_wire_signature("invoice_request", &records, payer_pk, sig)
    }

    /// Encode this `invoice_request` into raw TLV bytes (including `TLV_SIGNATURE` if signed).
    pub fn to_tlv_bytes(&self) -> Result<Vec<u8>> {
        let offer_id = if let Ok(decoded_id) = hex::decode(self.offer.trim()) {
            <[u8; 32]>::try_from(decoded_id).map_err(|_| anyhow!("invalid offer_id"))?
        } else {
            parse_bolt12_offer(&self.offer)?.offer_id()?
        };
        validate_msats(self.amount_msats)?;

        let mut records = self.to_unsigned_tlv_records(&offer_id)?;
        if let Some(ref sig) = self.signature {
            let sig_bytes = hex::decode(sig).context("invalid invoice_request signature hex")?;
            records.push(TlvRecord {
                tag: TLV_SIGNATURE,
                value: sig_bytes,
            });
        }
        Ok(encode_tlv_stream(&records))
    }

    /// Encode this `invoice_request` into a checksumless BOLT #12 Bech32 string (`lnr1...` / `lnrt1...`).
    pub fn encode(&self) -> Result<String> {
        let raw = self.to_tlv_bytes()?;
        let hrp = request_hrp(self.network);
        encode_bolt12_bech32_checksumless(hrp, &raw)
    }
}

// ============================================================================
// BOLT12 Invoice
// ============================================================================

/// BOLT12 Invoice — returned by the recipient node in response to a [`Bolt12InvoiceRequest`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Bolt12Invoice {
    /// Encoded invoice string (`lni1...`, `lnit1...`, or `lnib1...`)
    pub invoice: String,
    /// Human-readable description
    pub description: Option<String>,
    /// Amount in millisatoshis
    pub amount_msats: u64,
    /// Currency code
    pub currency: String,
    /// Creation timestamp (Unix seconds)
    pub created_at: u64,
    /// Relative expiry in seconds from `created_at`
    pub relative_expiry: Option<u64>,
    /// Absolute expiry (Unix timestamp)
    pub absolute_expiry: Option<u64>,
    /// 32-byte HTLC payment hash (hex)
    pub payment_hash: Option<String>,
    /// Optional fallback on-chain address
    pub fallback_address: Option<String>,
    /// Routing hints
    pub routes: Option<Vec<Vec<String>>>,
    /// Blinded payment paths
    pub blinded_paths: Option<Vec<BlindedPath>>,
    /// Signing node ID (33-byte compressed pubkey hex)
    pub node_id: Option<String>,
    /// 64-byte BIP-340 Schnorr signature over the invoice TLV Merkle root (hex)
    pub signature: Option<String>,
}

impl Bolt12Invoice {
    /// Check whether the invoice has expired at Unix timestamp `now`.
    pub fn is_expired(&self, now: u64) -> bool {
        if let Some(abs) = self.absolute_expiry {
            if now >= abs {
                return true;
            }
        }
        if let Some(rel) = self.relative_expiry {
            if now >= self.created_at.saturating_add(rel) {
                return true;
            }
        }
        false
    }

    /// Build the unsigned TLV records for this `Bolt12Invoice`.
    pub fn to_unsigned_tlv_records(&self) -> Result<Vec<TlvRecord>> {
        let mut records = Vec::new();
        if let Some(ref bpaths) = self.blinded_paths {
            if !bpaths.is_empty() {
                let mut concat = Vec::new();
                for bp in bpaths {
                    concat.extend_from_slice(&bp.encode_bytes()?);
                }
                records.push(TlvRecord {
                    tag: TLV_INVOICE_PATHS,
                    value: concat,
                });
            }
        }
        records.push(TlvRecord {
            tag: TLV_INVOICE_CREATED_AT,
            value: write_tu64(self.created_at),
        });
        if let Some(rel) = self.relative_expiry {
            records.push(TlvRecord {
                tag: TLV_INVOICE_RELATIVE_EXPIRY,
                value: write_tu64(rel),
            });
        }
        if let Some(ref ph) = self.payment_hash {
            let bytes = hex::decode(ph).context("invalid payment_hash hex")?;
            records.push(TlvRecord {
                tag: TLV_INVOICE_PAYMENT_HASH,
                value: bytes,
            });
        }
        records.push(TlvRecord {
            tag: TLV_INVOICE_AMOUNT,
            value: write_tu64(self.amount_msats),
        });
        if let Some(ref nid) = self.node_id {
            let bytes = hex::decode(nid).context("invalid node_id hex")?;
            records.push(TlvRecord {
                tag: TLV_INVOICE_NODE_ID,
                value: bytes,
            });
        }
        if let Some(ref fb) = self.fallback_address {
            records.push(TlvRecord {
                tag: TLV_INVOICE_FALLBACK_ADDRESS,
                value: fb.as_bytes().to_vec(),
            });
        }
        Ok(records)
    }

    /// Verify the BIP-340 Schnorr signature on this invoice against `node_id`.
    pub fn verify_signature(&self) -> Result<bool> {
        let (Some(ref nid), Some(ref sig)) = (&self.node_id, &self.signature) else {
            return Ok(false);
        };
        if let Ok((hrp, raw)) = decode_bolt12_bech32(&self.invoice) {
            let records = decode_tlv_stream(&raw)?;
            if standard_invoice(&records) {
                return Ok(parse_standard_invoice(self.invoice.clone(), &hrp, &records)
                    .is_ok_and(|parsed| parsed == *self));
            }
        }
        let records = self.to_unsigned_tlv_records()?;
        verify_legacy_wire_signature("invoice", &records, nid, sig)
    }

    /// Encode this invoice into a checksumless BOLT #12 Bech32 string (`lni1...` / `lnit1...`).
    pub fn encode(&self) -> Result<String> {
        if let Ok((_, raw)) = decode_bolt12_bech32(&self.invoice) {
            if standard_invoice(&decode_tlv_stream(&raw)?) {
                let parsed = parse_bolt12_invoice(&self.invoice)?;
                if parsed != *self {
                    anyhow::bail!("invoice fields differ from signed wire data");
                }
                return Ok(parsed.invoice);
            }
        }
        let mut records = self.to_unsigned_tlv_records()?;
        if let Some(ref sig) = self.signature {
            let bytes = hex::decode(sig).context("invalid invoice signature hex")?;
            records.push(TlvRecord {
                tag: TLV_SIGNATURE,
                value: bytes,
            });
        }

        let raw = encode_tlv_stream(&records);
        let (hrp, _) = self
            .invoice
            .split_once('1')
            .context("missing invoice HRP")?;
        if !matches!(hrp, "lni" | "lnit" | "lnib" | "lnis") {
            anyhow::bail!("invalid invoice HRP");
        }
        encode_bolt12_bech32_checksumless(hrp, &raw)
    }
}

// ============================================================================
// Parsing Functions
// ============================================================================

/// Parse a BOLT12 offer string (supports checksumless BOLT #12 encoding, `+` continuation, and Bech32/Bech32m).
///
/// # Errors
/// Returns an error if the offer prefix, Bech32 encoding, TLV stream, blinded paths,
/// unknown even TLV tags, or destination fields are invalid.
pub fn parse_bolt12_offer(offer: &str) -> Result<Bolt12Offer> {
    let normalized = normalize_bolt12_bech32_str(offer)?;
    if !normalized.starts_with("lno1")
        && !normalized.starts_with("lnot1")
        && !normalized.starts_with("lnob1")
        && !normalized.starts_with("lnos1")
    {
        return Err(anyhow!(
            "Invalid BOLT12 offer: must start with 'lno1', 'lnot1', 'lnob1', or 'lnos1'"
        ));
    }

    let (hrp, raw) = decode_bolt12_bech32(&normalized)?;
    if !matches!(hrp.as_str(), "lno" | "lnot" | "lnob" | "lnos") {
        anyhow::bail!("invalid BOLT12 offer HRP: {hrp}");
    }
    let records = decode_tlv_stream(&raw).context("invalid BOLT12 offer TLV stream")?;
    let networks = offer_wire_networks(&hrp, &records)?;

    let mut description = None;
    let mut amount_msats = None;
    let mut currency = Some("btc".to_string());
    let mut absolute_expiry = None;
    let mut issuer = None;
    let mut quantity = None;
    let mut node_id = None;
    let mut signature = None;
    let mut blinded_paths = Vec::new();

    for r in records {
        match r.tag {
            TLV_OFFER_CURRENCY => {
                currency = Some(String::from_utf8(r.value)?);
            }
            TLV_OFFER_AMOUNT => {
                amount_msats = Some(read_tu64(&r.value)?);
            }
            TLV_OFFER_DESCRIPTION => {
                description = Some(String::from_utf8(r.value)?);
            }
            TLV_OFFER_ABSOLUTE_EXPIRY => {
                absolute_expiry = Some(read_tu64(&r.value)?);
            }
            TLV_OFFER_PATHS => {
                if r.value.is_empty() {
                    anyhow::bail!("BOLT12 offer paths must not be empty");
                }
                let mut cursor = Cursor::new(r.value.as_slice());
                while (cursor.position() as usize) < r.value.len() {
                    blinded_paths.push(
                        BlindedPath::decode_from_cursor(&mut cursor)
                            .context("invalid BOLT12 offer blinded path")?,
                    );
                }
            }
            TLV_OFFER_ISSUER => {
                issuer = Some(String::from_utf8(r.value)?);
            }
            TLV_OFFER_QUANTITY_MAX => {
                quantity = Some(read_tu64(&r.value)?);
            }
            TLV_OFFER_NODE_ID => {
                validate_compressed_pubkey_bytes(&r.value)
                    .context("invalid BOLT12 offer node_id")?;
                node_id = Some(hex::encode(r.value));
            }
            TLV_SIGNATURE => {
                signature = Some(hex::encode(r.value));
            }
            TLV_OFFER_CHAINS | TLV_OFFER_METADATA => {}
            TLV_OFFER_FEATURES => {
                if r.value.iter().any(|byte| byte & 0x55 != 0) {
                    anyhow::bail!("unsupported required offer feature");
                }
            }
            _ if r.tag.is_multiple_of(2) => {
                anyhow::bail!("unknown even BOLT12 TLV type: {}", r.tag);
            }
            _ => {}
        }
    }

    if let Some(amount) = amount_msats {
        validate_msats(amount)?;
    }
    if let Some(ref currency) = currency {
        if currency != "btc" {
            anyhow::bail!("unsupported offer currency");
        }
    }
    if let Some(ref sig) = signature {
        let key = node_id
            .as_ref()
            .context("signed offer missing issuer key")?;
        if !verify_legacy_wire_signature("offer", &decode_tlv_stream(&raw)?, key, sig)? {
            anyhow::bail!("invalid offer signature");
        }
    }

    if node_id.is_none() && blinded_paths.is_empty() {
        anyhow::bail!(
            "BOLT12 offer missing invoice-request destination: offer_issuer_id or offer_paths required"
        );
    }

    let b_paths = if blinded_paths.is_empty() {
        None
    } else {
        Some(blinded_paths)
    };

    let currency = if !networks.contains(&BitcoinNetwork::Mainnet) {
        Some("tbtc".to_string())
    } else {
        currency
    };

    Ok(Bolt12Offer {
        offer: normalized,
        description,
        amount_msats,
        currency,
        min_amount_msats: amount_msats,
        max_amount_msats: None,
        quantity,
        absolute_expiry,
        relative_expiry: None,
        paths: None,
        blinded_paths: b_paths,
        issuer,
        node_id,
        signature,
    })
}

/// Parse a BOLT12 invoice request string (`lnr1...` or `lnrt1...`), failing closed on malformed input.
pub fn parse_bolt12_invoice_request(request: &str) -> Result<Bolt12InvoiceRequest> {
    let normalized = normalize_bolt12_bech32_str(request)?;
    if !["lnr1", "lnrt1", "lnrb1", "lnrs1"]
        .iter()
        .any(|prefix| normalized.starts_with(prefix))
    {
        return Err(anyhow!(
            "Invalid BOLT12 invoice request: must start with 'lnr1' or 'lnrt1'"
        ));
    }

    let (hrp, raw) = decode_bolt12_bech32(&normalized)?;
    if !matches!(hrp.as_str(), "lnr" | "lnrt" | "lnrb" | "lnrs") {
        anyhow::bail!("invalid BOLT12 invoice request HRP: {hrp}");
    }
    let records = decode_tlv_stream(&raw).context("invalid BOLT12 invoice request TLV stream")?;

    let mut offer_id_hex = String::new();
    let mut amount_msats = 0;
    let mut quantity = None;
    let mut payer_node_id = None;
    let mut payer_note = None;
    let mut blinded_paths = Vec::new();
    let mut signature = None;

    for r in records {
        match r.tag {
            TLV_INVREQ_OFFER_ID => {
                offer_id_hex = hex::encode(r.value);
            }
            TLV_INVREQ_AMOUNT => {
                amount_msats = read_tu64(&r.value)?;
            }
            TLV_INVREQ_QUANTITY => {
                quantity = Some(read_tu64(&r.value)?);
            }
            TLV_INVREQ_PAYER_ID => {
                payer_node_id = Some(hex::encode(r.value));
            }
            TLV_INVREQ_PAYER_NOTE => {
                payer_note =
                    Some(String::from_utf8(r.value).context("invalid UTF-8 in payer_note")?);
            }
            TLV_INVREQ_PATHS => {
                let mut cursor = Cursor::new(r.value.as_slice());
                while (cursor.position() as usize) < r.value.len() {
                    blinded_paths.push(BlindedPath::decode_from_cursor(&mut cursor)?);
                }
            }
            TLV_SIGNATURE => {
                signature = Some(hex::encode(r.value));
            }
            TLV_INVREQ_METADATA | TLV_INVREQ_FEATURES => {}
            _ if r.tag.is_multiple_of(2) => {
                anyhow::bail!("unknown even BOLT12 invoice_request TLV type: {}", r.tag);
            }
            _ => {}
        }
    }

    validate_msats(amount_msats)?;
    if offer_id_hex.len() != 64 {
        anyhow::bail!("invalid request offer_id");
    }
    let key = payer_node_id.as_ref().context("missing payer key")?;
    validate_compressed_pubkey_bytes(&hex::decode(key)?)?;
    let sig = signature.as_ref().context("missing request signature")?;
    if !verify_legacy_wire_signature("invoice_request", &decode_tlv_stream(&raw)?, key, sig)? {
        anyhow::bail!("invalid request signature");
    }
    Ok(Bolt12InvoiceRequest {
        network: network_from_hrp(&hrp)?,
        offer: offer_id_hex,
        amount_msats,
        payer_node_id,
        quantity,
        payer_note,
        paths: None,
        blinded_paths: if blinded_paths.is_empty() {
            None
        } else {
            Some(blinded_paths)
        },
        absolute_expiry: None,
        relative_expiry: None,
        signature,
    })
}

const WIRE_INVOICE_PATHS: u64 = 160;
const WIRE_INVOICE_PAYINFO: u64 = 162;
const WIRE_INVOICE_CREATED_AT: u64 = 164;
const WIRE_INVOICE_RELATIVE_EXPIRY: u64 = 166;
const WIRE_INVOICE_PAYMENT_HASH: u64 = 168;
const WIRE_INVOICE_AMOUNT: u64 = 170;
const WIRE_INVOICE_NODE_ID: u64 = 176;
const WIRE_INVREQ_CHAIN: u64 = 80;

fn standard_invoice(records: &[TlvRecord]) -> bool {
    records
        .iter()
        .any(|record| (160..240).contains(&record.tag))
}

fn invoice_wire_network(hrp: &str, records: &[TlvRecord]) -> Result<BitcoinNetwork> {
    if !standard_invoice(records) {
        return network_from_hrp(hrp);
    }
    if hrp != "lni" {
        anyhow::bail!("standard BOLT12 invoices must use the lni prefix");
    }
    let chain = records
        .iter()
        .find(|record| record.tag == WIRE_INVREQ_CHAIN);
    let Some(chain) = chain else {
        return Ok(BitcoinNetwork::Mainnet);
    };
    for (hash, network) in SUPPORTED_CHAINS {
        if chain.value.as_slice() == hash.as_bytes() {
            return Ok(network);
        }
    }
    anyhow::bail!("unsupported invoice chain")
}

fn retain_usable_invoice_paths(
    paths: Vec<BlindedPath>,
    mut payinfo: &[u8],
) -> Result<Vec<BlindedPath>> {
    let mut usable = Vec::new();
    for path in paths {
        // Fixed fee, CLTV and HTLC limits occupy 26 bytes, followed by a u16 feature length.
        let (header, remaining) = payinfo
            .split_at_checked(28)
            .context("truncated invoice payinfo")?;
        let feature_len = usize::from(u16::from_be_bytes([header[26], header[27]]));
        let (features, remaining) = remaining
            .split_at_checked(feature_len)
            .context("truncated invoice payinfo features")?;
        if features.first() != Some(&0) && features.iter().all(|byte| byte & 0x55 == 0) {
            usable.push(path);
        }
        payinfo = remaining;
    }
    if usable.is_empty() || !payinfo.is_empty() {
        anyhow::bail!("invoice requires one payinfo per path and at least one usable path");
    }
    Ok(usable)
}

fn parse_standard_invoice(
    normalized: String,
    hrp: &str,
    records: &[TlvRecord],
) -> Result<Bolt12Invoice> {
    let network = invoice_wire_network(hrp, records)?;
    let mut paths = Vec::new();
    let mut payinfo = None;
    let mut request_metadata = None;
    let mut payer_key = None;
    let mut created_at = None;
    let mut relative_expiry = 7200;
    let mut payment_hash = None;
    let mut amount_msats = 0;
    let mut node_id = None;
    let mut signature = None;

    for record in records {
        let value = record.value.as_slice();
        match record.tag {
            WIRE_INVOICE_PATHS => {
                let mut cursor = Cursor::new(value);
                while (cursor.position() as usize) < value.len() {
                    paths.push(BlindedPath::decode_from_cursor(&mut cursor)?);
                }
            }
            WIRE_INVOICE_PAYINFO => payinfo = Some(value),
            WIRE_INVOICE_CREATED_AT => created_at = Some(read_tu64(value)?),
            WIRE_INVOICE_RELATIVE_EXPIRY => {
                relative_expiry = u64::from(u32::try_from(read_tu64(value)?)?)
            }
            WIRE_INVOICE_PAYMENT_HASH if value.len() == 32 => {
                payment_hash = Some(hex::encode(value))
            }
            WIRE_INVOICE_AMOUNT => amount_msats = read_tu64(value)?,
            WIRE_INVOICE_NODE_ID => {
                validate_compressed_pubkey_bytes(value)?;
                node_id = Some(hex::encode(value));
            }
            TLV_SIGNATURE => signature = Some(hex::encode(value)),
            0 => request_metadata = Some(value),
            88 => {
                validate_compressed_pubkey_bytes(value)?;
                payer_key = Some(value);
            }
            // Invoices echo the offer and the node's invoice request. Signed fallbacks
            // remain on the wire for the host to interpret.
            2 | 4 | 6 | 8 | 10 | 12 | 14 | 16 | 18 | 20 | 22 | WIRE_INVREQ_CHAIN | 82 | 84 | 86
            | 89 | 90 | 91 | 172 => {}
            174 => {
                // MPP is the only known required invoice feature.
                if value.first() == Some(&0)
                    || value
                        .iter()
                        .rev()
                        .enumerate()
                        .any(|(offset, bits)| bits & if offset == 2 { 0x54 } else { 0x55 } != 0)
                {
                    anyhow::bail!("invalid or unsupported invoice feature");
                }
            }
            tag if !(tag <= 239 || (1_000_000_000..=3_999_999_999).contains(&tag))
                || tag.is_multiple_of(2) =>
            {
                anyhow::bail!("unknown BOLT12 invoice field: {tag}");
            }
            _ => {}
        }
    }
    let key = node_id.as_deref().context("missing invoice node_id")?;
    let sig = signature.as_deref().context("missing invoice signature")?;
    let created_at = created_at.context("missing invoice creation time")?;
    request_metadata.context("missing invoice request metadata")?;
    payer_key.context("missing invoice request payer key")?;
    let payment_hash = payment_hash.context("missing or invalid invoice payment hash")?;
    validate_msats(amount_msats)?;
    let blinded_paths =
        retain_usable_invoice_paths(paths, payinfo.context("missing invoice payinfo")?)?;
    if !verify_bolt12_tlv_signature("invoice", records, key, sig)? {
        anyhow::bail!("invalid invoice signature");
    }

    Ok(Bolt12Invoice {
        invoice: normalized,
        description: None,
        amount_msats,
        currency: if network == BitcoinNetwork::Mainnet {
            "btc"
        } else {
            "tbtc"
        }
        .into(),
        created_at,
        relative_expiry: Some(relative_expiry),
        absolute_expiry: None,
        payment_hash: Some(payment_hash),
        fallback_address: None,
        routes: None,
        blinded_paths: Some(blinded_paths),
        node_id,
        signature,
    })
}

/// Parse a BOLT12 invoice string (`lni1...`, `lnit1...`, or `lnib1...`), failing closed on malformed input.
pub fn parse_bolt12_invoice(invoice: &str) -> Result<Bolt12Invoice> {
    let normalized = normalize_bolt12_bech32_str(invoice)?;
    if !normalized.starts_with("lni1")
        && !normalized.starts_with("lnit1")
        && !normalized.starts_with("lnib1")
        && !normalized.starts_with("lnis1")
    {
        return Err(anyhow!(
            "Invalid BOLT12 invoice: must start with 'lni1', 'lnit1', or 'lnib1'"
        ));
    }

    let (hrp, raw) = decode_bolt12_bech32(&normalized)?;
    if !matches!(hrp.as_str(), "lni" | "lnit" | "lnib" | "lnis") {
        anyhow::bail!("invalid BOLT12 invoice HRP: {hrp}");
    }
    let records = decode_tlv_stream(&raw).context("invalid BOLT12 invoice TLV stream")?;
    if standard_invoice(&records) {
        return parse_standard_invoice(normalized, &hrp, &records);
    }

    let mut created_at = 0;
    let mut relative_expiry = None;
    let mut payment_hash = None;
    let mut amount_msats = 0;
    let mut node_id = None;
    let mut fallback_address = None;
    let mut blinded_paths = Vec::new();
    let mut signature = None;

    for r in records {
        match r.tag {
            TLV_INVOICE_PATHS => {
                let mut cursor = Cursor::new(r.value.as_slice());
                while (cursor.position() as usize) < r.value.len() {
                    blinded_paths.push(BlindedPath::decode_from_cursor(&mut cursor)?);
                }
            }
            TLV_INVOICE_CREATED_AT => {
                created_at = read_tu64(&r.value)?;
            }
            TLV_INVOICE_RELATIVE_EXPIRY => {
                relative_expiry = Some(read_tu64(&r.value)?);
            }
            TLV_INVOICE_PAYMENT_HASH => {
                payment_hash = Some(hex::encode(r.value));
            }
            TLV_INVOICE_AMOUNT => {
                amount_msats = read_tu64(&r.value)?;
            }
            TLV_INVOICE_NODE_ID => {
                node_id = Some(hex::encode(r.value));
            }
            TLV_INVOICE_FALLBACK_ADDRESS => {
                fallback_address =
                    Some(String::from_utf8(r.value).context("invalid fallback_address UTF-8")?);
            }
            TLV_SIGNATURE => {
                signature = Some(hex::encode(r.value));
            }
            TLV_INVOICE_OFFER_ID | TLV_INVOICE_PAYER_ID | TLV_INVOICE_FEATURES => {}
            _ if r.tag.is_multiple_of(2) => {
                anyhow::bail!("unknown even BOLT12 invoice TLV type: {}", r.tag);
            }
            _ => {}
        }
    }

    validate_msats(amount_msats)?;
    let key = node_id.as_ref().context("missing invoice node_id")?;
    validate_compressed_pubkey_bytes(&hex::decode(key)?)?;
    if payment_hash.as_ref().is_none_or(|p| p.len() != 64) {
        anyhow::bail!("invalid invoice payment hash");
    }
    if let Some(ref address) = fallback_address {
        crate::validation::validate_bitcoin_address(address, network_from_hrp(&hrp)?)?;
    }
    let sig = signature.as_ref().context("missing invoice signature")?;
    if !verify_legacy_wire_signature("invoice", &decode_tlv_stream(&raw)?, key, sig)? {
        anyhow::bail!("invalid invoice signature");
    }
    Ok(Bolt12Invoice {
        invoice: normalized,
        description: None,
        amount_msats,
        currency: if network_from_hrp(&hrp)? != BitcoinNetwork::Mainnet {
            "tbtc".to_string()
        } else {
            "btc".to_string()
        },
        created_at,
        relative_expiry,
        absolute_expiry: None,
        payment_hash,
        fallback_address,
        routes: None,
        blinded_paths: if blinded_paths.is_empty() {
            None
        } else {
            Some(blinded_paths)
        },
        node_id,
        signature,
    })
}

// ============================================================================
// Factory, Signing, and Onion Message Dispatch Helpers
// ============================================================================

/// Create an unsigned [`Bolt12InvoiceRequest`] from a [`Bolt12Offer`].
#[allow(clippy::too_many_arguments)]
pub fn create_invoice_request(
    offer: &Bolt12Offer,
    amount_msats: u64,
    payer_node_id: Option<String>,
    quantity: Option<u64>,
    payer_note: Option<String>,
    paths: Option<Vec<Vec<String>>>,
    blinded_paths: Option<Vec<BlindedPath>>,
    relative_expiry: Option<u64>,
) -> Result<Bolt12InvoiceRequest> {
    let parsed_offer = parse_bolt12_offer(&offer.offer)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    if parsed_offer.is_expired(now)
        || offer.is_expired(now)
        || !parsed_offer.is_amount_valid(amount_msats)
        || !offer.is_amount_valid(amount_msats)
    {
        anyhow::bail!("invalid request amount");
    }
    let (hrp, wire) = decode_bolt12_bech32(&offer.offer)?;
    let networks = offer_wire_networks(&hrp, &decode_tlv_stream(&wire)?)?;
    Ok(Bolt12InvoiceRequest {
        network: networks[0],
        offer: offer.offer.clone(),
        amount_msats,
        payer_node_id,
        quantity,
        payer_note,
        paths,
        blinded_paths,
        absolute_expiry: None,
        relative_expiry,
        signature: None,
    })
}

/// Create and sign a [`Bolt12InvoiceRequest`] using the host wallet signer
/// and the standards-compliant BOLT #12 TLV Merkle root (`lightninginvoice_requestsignature`).
pub fn create_signed_invoice_request(
    offer: &Bolt12Offer,
    amount_msats: u64,
    payer_key: &dyn Bolt12Signer,
    payer_note: Option<&str>,
    quantity: Option<u64>,
) -> Result<Bolt12InvoiceRequest> {
    let payer_pubkey = hex::encode(payer_key.public_key().serialize());

    let mut req = create_invoice_request(
        offer,
        amount_msats,
        Some(payer_pubkey),
        quantity,
        payer_note.map(|s| s.to_string()),
        None,
        offer.blinded_paths.clone(),
        Some(3600),
    )?;

    let offer_id = offer.offer_id()?;

    let unsigned_records = req.to_unsigned_tlv_records(&offer_id)?;
    let sig = sign_bolt12_tlv_stream("invoice_request", &unsigned_records, payer_key)?;
    req.signature = Some(hex::encode(sig));

    Ok(req)
}

/// Encode a [`Bolt12InvoiceRequest`] to a checksumless BOLT #12 Bech32 string (`lnr1...`).
pub fn encode_invoice_request(request: &Bolt12InvoiceRequest) -> Result<String> {
    request.encode()
}

/// Create and sign a concrete [`Bolt12Invoice`] in response to a [`Bolt12InvoiceRequest`]
/// using the host node signer and the BOLT #12 TLV Merkle root (`lightninginvoicesignature`).
pub fn create_invoice_from_request(
    offer: &Bolt12Offer,
    request: &Bolt12InvoiceRequest,
    node_key: &dyn Bolt12Signer,
    payment_hash: [u8; 32],
    relative_expiry_secs: Option<u64>,
) -> Result<Bolt12Invoice> {
    let node_pubkey = hex::encode(node_key.public_key().serialize());
    let (hrp, wire) = decode_bolt12_bech32(&offer.offer)?;
    let networks = offer_wire_networks(&hrp, &decode_tlv_stream(&wire)?)?;
    if !offer.is_amount_valid(request.amount_msats) || !networks.contains(&request.network) {
        anyhow::bail!("request amount or network mismatch");
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let mut invoice = Bolt12Invoice {
        invoice: format!("{}1", invoice_hrp(request.network)),
        description: offer.description.clone(),
        amount_msats: request.amount_msats,
        currency: offer.currency.clone().unwrap_or_else(|| "btc".to_string()),
        created_at: now,
        relative_expiry: relative_expiry_secs.or(Some(7200)),
        absolute_expiry: None,
        payment_hash: Some(hex::encode(payment_hash)),
        fallback_address: None,
        routes: None,
        blinded_paths: offer.blinded_paths.clone(),
        node_id: Some(node_pubkey),
        signature: None,
    };

    let unsigned_records = invoice.to_unsigned_tlv_records()?;
    let sig = sign_bolt12_tlv_stream("invoice", &unsigned_records, node_key)?;
    invoice.signature = Some(hex::encode(sig));

    let encoded = invoice.encode()?;
    invoice.invoice = encoded;
    Ok(invoice)
}

/// Validate a BOLT12 invoice against expected parameters.
pub fn validate_bolt12_invoice(invoice: &Bolt12Invoice, expected_amount_msats: u64) -> Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    validate_bolt12_invoice_at(invoice, expected_amount_msats, now)
}

fn validate_bolt12_invoice_at(
    invoice: &Bolt12Invoice,
    expected_amount_msats: u64,
    now: u64,
) -> Result<()> {
    validate_msats(invoice.amount_msats)?;
    if invoice.amount_msats != expected_amount_msats {
        return Err(anyhow!(
            "Invoice amount mismatch: expected {} msats, got {} msats",
            expected_amount_msats,
            invoice.amount_msats
        ));
    }

    if invoice.is_expired(now) {
        return Err(anyhow!("Invoice has expired"));
    }

    Ok(())
}

/// Validate a BOLT12 invoice against both the offer and expected amount.
pub fn validate_bolt12_invoice_against_offer(
    invoice: &Bolt12Invoice,
    offer: &Bolt12Offer,
    expected_amount_msats: u64,
) -> Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    validate_bolt12_invoice_against_offer_at(invoice, offer, expected_amount_msats, now)
}

/// Validate an invoice and its offer against a timestamp supplied by the host.
pub fn validate_bolt12_invoice_against_offer_at(
    invoice: &Bolt12Invoice,
    offer: &Bolt12Offer,
    expected_amount_msats: u64,
    now: u64,
) -> Result<()> {
    validate_bolt12_invoice_at(invoice, expected_amount_msats, now)?;
    let parsed = parse_bolt12_invoice(&invoice.invoice)?;
    validate_bolt12_invoice_at(&parsed, expected_amount_msats, now)?;
    let parsed_offer = parse_bolt12_offer(&offer.offer)?;
    if parsed_offer.is_expired(now) || offer.is_expired(now) {
        anyhow::bail!("offer has expired");
    }
    if !parsed_offer.is_amount_valid(expected_amount_msats) {
        anyhow::bail!("invoice violates encoded offer amount");
    }
    if parsed.amount_msats != invoice.amount_msats
        || parsed.node_id != invoice.node_id
        || parsed.fallback_address != invoice.fallback_address
    {
        anyhow::bail!("invoice fields differ from signed wire data");
    }
    let (offer_hrp, offer_wire) = decode_bolt12_bech32(&offer.offer)?;
    let (invoice_hrp, invoice_wire) = decode_bolt12_bech32(&invoice.invoice)?;
    let invoice_records = decode_tlv_stream(&invoice_wire)?;
    let offer_records = decode_tlv_stream(&offer_wire)?;
    let invoice_network = invoice_wire_network(&invoice_hrp, &invoice_records)?;
    if !offer_wire_networks(&offer_hrp, &offer_records)?.contains(&invoice_network) {
        anyhow::bail!("invoice network mismatch");
    }
    let is_standard = standard_invoice(&invoice_records);
    if is_standard {
        if parsed != *invoice {
            anyhow::bail!("invoice fields differ from signed wire data");
        }
        let is_offer_field = |record: &&TlvRecord| {
            (1..80).contains(&record.tag) || (1_000_000_000..2_000_000_000).contains(&record.tag)
        };
        if !invoice_records
            .iter()
            .filter(is_offer_field)
            .eq(offer_records.iter().filter(is_offer_field))
        {
            anyhow::bail!("invoice does not commit to the requested offer");
        }
    }
    let invoice_key = invoice.node_id.as_ref();
    let signer_matches = if let Some(issuer) = parsed_offer.node_id.as_ref() {
        Some(issuer) == invoice_key
    } else if is_standard {
        // The gateway chooses the request path. Its invoice must be signed by
        // the final blinded node on one of the paths committed to by the offer.
        parsed_offer
            .blinded_paths
            .iter()
            .flatten()
            .any(|path| path.blinded_hops.last().map(|hop| &hop.blinded_node_id) == invoice_key)
    } else {
        parsed_offer
            .primary_blinded_path()
            .and_then(|path| path.blinded_hops.last().map(|hop| &hop.blinded_node_id))
            == invoice_key
    };
    if !signer_matches {
        anyhow::bail!("invoice signer does not match offer destination");
    }
    if !offer.is_amount_valid(expected_amount_msats) {
        anyhow::bail!("invoice amount outside offer bounds");
    }

    if let Some(offer_amt) = offer.amount_msats {
        if offer_amt > 0 && invoice.amount_msats != offer_amt {
            return Err(anyhow!(
                "Invoice amount {} does not match offer amount {}",
                invoice.amount_msats,
                offer_amt
            ));
        }
    }

    if let Some(ref ph) = invoice.payment_hash {
        if hex::decode(ph).map(|b| b.len() != 32).unwrap_or(true) {
            return Err(anyhow!(
                "Invalid invoice payment hash length (must be 32 bytes)"
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod signature_vectors {
    use super::*;

    #[test]
    fn verifies_the_bolt_12_signed_invoice_request_vector() {
        // lightning/bolts, bolt12/signature-test.json, invoice_request vector.
        let encoded = concat!(
            "lnr1qqyqqqqqqqqqqqqqqcp4256ypqqkgzshgysy6ct5dpjk6ct5d93kzmpq23ex2ct5d9ek293pqthvwfzadd7j",
            "ejes8q9lhc4rvjxd022zv5l44g6qah82ru5rdpnpjkppqvjx204vgdzgsqpvcp4mldl3plscny0rt707gvpdh6nd",
            "ydfacz43euzqhrurageg3n7kafgsek6gz3e9w52parv8gs2hlxzk95tzeswywffxlkeyhml0hh46kndmwf4m6xma",
            "3tkq2lu04qz3slje2rfthc89vss",
        );
        let (_, raw) = decode_bolt12_bech32(encoded).unwrap();
        let records = decode_tlv_stream(&raw).unwrap();
        assert_eq!(
            hex::encode(compute_bolt12_merkle_root(&records).unwrap()),
            "608407c18ad9a94d9ea2bcdbe170b6c20c462a7833a197621c916f78cf18e624"
        );
        let signature = records
            .iter()
            .find(|record| record.tag == TLV_SIGNATURE)
            .unwrap();
        assert!(verify_bolt12_tlv_signature(
            "invoice_request",
            &records,
            "0324653eac434488002cc06bbfb7f10fe18991e35f9fe4302dbea6d2353dc0ab1c",
            &hex::encode(&signature.value),
        )
        .unwrap());

        let mut altered = records;
        altered[0].value[0] ^= 1;
        assert!(!verify_bolt12_tlv_signature(
            "invoice_request",
            &altered,
            "0324653eac434488002cc06bbfb7f10fe18991e35f9fe4302dbea6d2353dc0ab1c",
            "b8f83ea3288cfd6ea510cdb481472575141e8d8744157f98562d162cc1c472526fdb24befefbdebab4dbb726bbd1b7d8aec057f8fa805187e5950d2bbe0e5642",
        ).unwrap());
    }

    #[test]
    fn accepts_existing_local_signatures_only_on_the_legacy_path() {
        let records = [TlvRecord {
            tag: 1,
            value: vec![1],
        }];
        let root = compute_merkle_root(&records, true).unwrap();
        let digest = bolt12_signature_digest("invoice", &root);
        let secp = secp256k1::Secp256k1::new();
        let secret = secp256k1::SecretKey::from_slice(&[1; 32]).unwrap();
        let keypair = secp256k1::Keypair::from_secret_key(&secp, &secret);
        let key = hex::encode(keypair.public_key().serialize());
        let signature = secp
            .sign_schnorr_no_aux_rand(&secp256k1::Message::from_digest(digest), &keypair)
            .to_string();

        assert!(verify_legacy_wire_signature("invoice", &records, &key, &signature).unwrap());
        assert!(!verify_bolt12_tlv_signature("invoice", &records, &key, &signature).unwrap());
    }

    #[test]
    fn validates_standard_invoice_and_binds_it_to_the_exact_offer() {
        let secp = secp256k1::Secp256k1::new();
        let secret = secp256k1::SecretKey::from_slice(&[2; 32]).unwrap();
        let keypair = secp256k1::Keypair::from_secret_key(&secp, &secret);
        let key = keypair.public_key().serialize();
        let key_hex = hex::encode(key);
        let path = BlindedPath {
            introduction_node_id: key_hex.clone(),
            blinding_point: Some(key_hex.clone()),
            blinded_hops: vec![BlindedHop {
                blinded_node_id: key_hex,
                encrypted_payload: "1234".into(),
            }],
        };
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let field = |tag, value| TlvRecord { tag, value };
        let offer_fields = [
            field(TLV_OFFER_DESCRIPTION, b"first offer".to_vec()),
            field(TLV_OFFER_NODE_ID, key.to_vec()),
        ];
        let offer_wire = |fields: &[TlvRecord]| {
            encode_bolt12_bech32_checksumless("lno", &encode_tlv_stream(fields)).unwrap()
        };
        let offer = parse_bolt12_offer(&offer_wire(&offer_fields)).unwrap();
        let mut records = offer_fields.to_vec();
        records.extend([
            field(0, vec![0; 8]),
            field(88, key.to_vec()),
            field(WIRE_INVOICE_PATHS, path.encode_bytes().unwrap()),
            field(WIRE_INVOICE_PAYINFO, vec![0; 28]),
            field(WIRE_INVOICE_CREATED_AT, write_tu64(created_at)),
            field(WIRE_INVOICE_PAYMENT_HASH, vec![3; 32]),
            field(WIRE_INVOICE_AMOUNT, write_tu64(2_000)),
            field(WIRE_INVOICE_NODE_ID, key.to_vec()),
        ]);
        let sign = |records: &[TlvRecord]| {
            let root = compute_bolt12_merkle_root(records).unwrap();
            let digest = bolt12_signature_digest("invoice", &root);
            let signature =
                secp.sign_schnorr_no_aux_rand(&secp256k1::Message::from_digest(digest), &keypair);
            let mut signed = records.to_vec();
            signed.push(field(TLV_SIGNATURE, signature.as_ref().to_vec()));
            encode_bolt12_bech32_checksumless("lni", &encode_tlv_stream(&signed)).unwrap()
        };
        let invoice_wire = sign(&records);
        let invoice = parse_bolt12_invoice(&invoice_wire).unwrap();
        assert_eq!(invoice.relative_expiry, Some(7200));
        assert_eq!(invoice.encode().unwrap(), invoice_wire);
        assert!(invoice.verify_signature().unwrap());
        let mut altered = invoice.clone();
        altered.payment_hash = Some("00".repeat(32));
        assert!(!altered.verify_signature().unwrap());
        assert!(altered.encode().is_err());
        assert!(validate_bolt12_invoice_against_offer(&altered, &offer, 2_000).is_err());
        validate_bolt12_invoice_against_offer(&invoice, &offer, 2_000).unwrap();
        assert!(validate_bolt12_invoice_against_offer(&invoice, &offer, 2_001).is_err());

        let mut other_fields = offer_fields;
        other_fields[0].value = b"second offer with same signer".to_vec();
        let other_offer = parse_bolt12_offer(&offer_wire(&other_fields)).unwrap();
        let mismatch =
            validate_bolt12_invoice_against_offer(&invoice, &other_offer, 2_000).unwrap_err();
        assert!(mismatch.to_string().contains("does not commit"));

        let mut different_chain = records.clone();
        different_chain.push(field(
            WIRE_INVREQ_CHAIN,
            bitcoin::blockdata::constants::ChainHash::SIGNET
                .as_bytes()
                .to_vec(),
        ));
        let signet = parse_bolt12_invoice(&sign(&different_chain)).unwrap();
        let mismatch = validate_bolt12_invoice_against_offer(&signet, &offer, 2_000).unwrap_err();
        assert!(mismatch.to_string().contains("network mismatch"));

        use bitcoin::blockdata::constants::ChainHash;
        let mut signet_offer_fields = other_fields.to_vec();
        signet_offer_fields.push(field(
            TLV_OFFER_CHAINS,
            ChainHash::SIGNET.as_bytes().to_vec(),
        ));
        // The standard offer and the invoice have network-neutral prefixes.
        let signet_offer = parse_bolt12_offer(&offer_wire(&signet_offer_fields)).unwrap();
        assert_eq!(signet_offer.currency.as_deref(), Some("tbtc"));
        let request =
            create_invoice_request(&signet_offer, 2_000, None, None, None, None, None, None)
                .unwrap();
        assert_eq!(request.network, BitcoinNetwork::Signet);
        let wrong_network =
            validate_bolt12_invoice_against_offer(&invoice, &signet_offer, 2_000).unwrap_err();
        assert!(wrong_network.to_string().contains("network mismatch"));

        different_chain.retain(|record| !(1..80).contains(&record.tag));
        different_chain.extend_from_slice(&signet_offer_fields);
        let signet_invoice = parse_bolt12_invoice(&sign(&different_chain)).unwrap();
        validate_bolt12_invoice_against_offer(&signet_invoice, &signet_offer, 2_000).unwrap();

        signet_offer_fields
            .last_mut()
            .unwrap()
            .value
            .extend_from_slice(ChainHash::BITCOIN.as_bytes());
        let multiple_networks = parse_bolt12_offer(&offer_wire(&signet_offer_fields)).unwrap();
        assert_eq!(multiple_networks.currency.as_deref(), Some("btc"));
        assert_eq!(
            offer_wire_networks("lno", &signet_offer_fields).unwrap(),
            [BitcoinNetwork::Mainnet, BitcoinNetwork::Signet]
        );
        assert!(offer_wire_networks("lnot", &signet_offer_fields).is_err());

        records.retain(|record| record.tag != WIRE_INVOICE_PAYINFO);
        assert!(parse_bolt12_invoice(&sign(&records))
            .unwrap_err()
            .to_string()
            .contains("payinfo"));
    }

    #[test]
    fn validates_core_lightning_regtest_invoice_from_the_proxy() {
        // Captured over HTTPS from the Core Lightning v25.09 REST plugin.
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/bolt12-cln-regtest.json"))
                .unwrap();
        let offer = parse_bolt12_offer(fixture["offer"].as_str().unwrap()).unwrap();
        let invoice = parse_bolt12_invoice(fixture["invoice"].as_str().unwrap()).unwrap();
        let amount = fixture["amount_msats"].as_u64().unwrap();
        let (hrp, wire) = decode_bolt12_bech32(&invoice.invoice).unwrap();
        assert_eq!(
            invoice_wire_network(&hrp, &decode_tlv_stream(&wire).unwrap()).unwrap(),
            BitcoinNetwork::Regtest
        );
        satspath_handoff::bolt12(
            &offer.offer,
            Some(bitcoin::Network::Regtest),
            invoice.created_at,
        )
        .expect("Core Lightning offer must also pass the receive parser");
        assert!(invoice.verify_signature().unwrap());
        validate_bolt12_invoice_against_offer_at(&invoice, &offer, amount, invoice.created_at)
            .unwrap();
        let expired_at = invoice.created_at + invoice.relative_expiry.unwrap();
        let error = validate_bolt12_invoice_against_offer_at(&invoice, &offer, amount, expired_at)
            .unwrap_err();
        assert!(error.to_string().contains("expired"));
    }
}

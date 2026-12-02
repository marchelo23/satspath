export type BitcoinNetwork = "Mainnet" | "Testnet" | "Regtest" | "Signet";

export type PaymentMethod =
  | { type: "Onchain"; label: string; network: BitcoinNetwork;
      address?: string | null; silent_payment_pubkey?: string | null;
      pubkey_hint?: string | null; descriptor_hint?: string | null; address_list?: string[] }
  | { type: "Lightning"; label: string; lightning_address?: string | null;
      lnurl?: string | null; bolt12?: string | null; receiver_pubkey?: string | null }
  | { type: "Bolt12"; label: string; offer: string; network: BitcoinNetwork;
      minimum_amount_sats?: number; expires_at?: number; issuer_pubkey: string }
  | { type: "Ark"; label: string; server: string; pubkey: string;
      vtxo_pointer?: string | null; opaque_uri?: string | null; expires_at?: number | null;
      proof?: unknown };

export interface SignedPaymentProfile {
  profile: {
    alias: string;
    identity_pubkey: string;
    methods: PaymentMethod[];
    updated_at: number;
    expires_at?: number;
    sequence?: number;
    preferences?: string[];
    nonce?: string;
    rotation?: unknown;
    method_verifications?: unknown[];
    hybrid_pubkey?: unknown;
    pqc_required?: boolean;
    revoked?: boolean;
    recovery_policy?: unknown;
    recovery?: unknown;
  };
  signature: string;
  hybrid_signature?: unknown;
}

export interface QuoteRecipient {
  alias: string;
  verified: boolean;
  profile_signature_verified: boolean;
  identifier_verified: boolean;
  identifier_verification: string;
  fingerprint?: string;
}

export type QuoteResponse =
  | { status: "ok"; recipient: QuoteRecipient; selected_method: PaymentMethod;
      fee_sats: number; eta: string; reason: string; qr: string;
      execution: "manual_wallet" | "preview" | "mainnet_preview" | "testnet_experimental"; wallet_hint: string }
  | { status: "no_route"; reason: string }
  | { status: "invalid_signature"; recipient: QuoteRecipient }
  | { status: "not_registered"; invite: {
      alias_hash: string; amount_sats: number; created_at: number; expires_at: number;
      claim_url: string; warning: string; invite_id?: string;
      sender_signature?: string; sender_pubkey?: string } };

export interface Bip353LookupError {
  code: "InvalidName" | "DnssecUnsigned" | "DnssecBogus" | "DnssecDisagreement"
    | "DnsUnavailable" | "NoPaymentInstruction";
}

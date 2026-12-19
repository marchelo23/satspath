import type { MaybePromise } from "./index.js";

export const DEFAULT_ARKADE_OWNERSHIP_TTL_SECS: 300;
export const MAX_ARKADE_OWNERSHIP_TTL_SECS: 900;
export type ArkadeOwnershipRail = "ark" | "onchain";
export type ArkadeProofType = "ArkPubkeySignature" | "OnchainAddressSignature";

export interface ArkadeOwnershipSdk {
  prepare_arkade_ownership_challenge(inputJson: string): string;
  attach_arkade_ownership_proof(inputJson: string): string;
}

export interface ArkadeIdentityLike {
  xOnlyPublicKey(): MaybePromise<Uint8Array>;
  signMessage(digest: Uint8Array, signatureType: "schnorr"): MaybePromise<Uint8Array>;
}

export interface ArkadeSigningWalletLike {
  readonly identity: ArkadeIdentityLike;
  getAddress?(): MaybePromise<string>;
  getBoardingAddress?(): MaybePromise<string>;
}

export interface ArkadeOwnershipConsentPrompt {
  readonly alias: string; readonly address: string; readonly rail: ArkadeOwnershipRail;
  readonly message: string; readonly identityPubkey: string; readonly walletSignerPubkey: string;
  readonly operatorPubkey: string; readonly sequence: number;
  readonly verifiedAt: number; readonly expiresAt: number; readonly ttlSeconds: number;
}

export type ArkadeConsentCallback = (prompt: ArkadeOwnershipConsentPrompt) => MaybePromise<boolean>;

export interface ArkadeContractProof {
  readonly proof: "ArkadeContractSignature"; readonly wallet_signer_pubkey: string;
  readonly operator_pubkey: string; readonly sequence: number;
  readonly signature: string; readonly message: string;
}

export interface ArkadeMethodVerification {
  readonly method_descriptor: string;
  readonly status: {
    readonly status: "Verified"; readonly proof_type: ArkadeProofType;
    readonly verified_at: number; readonly expires_at: number; readonly proof: ArkadeContractProof;
  };
}

export interface ProveArkadeOwnershipOptions {
  readonly signedProfile: Record<string, unknown>; readonly expectedAlias: string;
  readonly expectedIdentityPubkey: string; readonly rail: ArkadeOwnershipRail;
  readonly wallet: ArkadeSigningWalletLike; readonly operatorPubkey: string;
  readonly sequence: number; readonly requestConsent: ArkadeConsentCallback;
  readonly ttlSeconds?: number;
}

export interface ArkadeOwnershipResult {
  readonly alias: string; readonly address: string; readonly rail: ArkadeOwnershipRail;
  readonly profileHash: string; readonly verification: ArkadeMethodVerification;
  readonly activated: false; readonly canPay: false;
}

export interface ArkadeOwnershipAdapter {
  proveOwnership(options: ProveArkadeOwnershipOptions): Promise<ArkadeOwnershipResult>;
}

export function createArkadeOwnershipAdapter(sdk: ArkadeOwnershipSdk): Readonly<ArkadeOwnershipAdapter>;

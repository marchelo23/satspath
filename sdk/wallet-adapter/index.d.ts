import type * as Wasm from "../signed-profile/satspath_wasm.js";

export type WalletAdapterSdk = Pick<typeof Wasm, "inspect_wallet_receivers" | "Bip353Resolver" | "ChainResolver">;
export type MaybePromise<T> = T | Promise<T>;
export type WalletReader<T> = () => MaybePromise<T>;
export type InspectRail = "onchain" | "ark" | "lightning";
export type OnchainDnsNetwork = "mainnet" | "testnet" | "testnet4" | "signet" | "regtest";
export type ProfileNetwork = "mainnet" | "testnet" | "signet" | "regtest";
export type ArkNetwork = "testnet" | "signet" | "regtest" | "mutinynet";

export interface ArkReceiverData {
  readonly address: string;
  readonly info: unknown;
  readonly operatorPin?: string;
}

export type LightningReceiverData = {
  readonly address: string;
  readonly metadata: unknown;
} & BlinkEvidence;

export interface InspectOptions {
  readonly network: "mainnet";
  readonly amountSats: number;
  readonly onchain?: WalletReader<string>;
  readonly ark?: WalletReader<ArkReceiverData>;
  readonly lightning?: WalletReader<LightningReceiverData>;
}

export interface OnchainInspectCheck {
  readonly addressValid: true;
}

export interface ArkInspectCheck {
  readonly operatorMatches: true;
  readonly amountAllowed: true;
  readonly operatorPinned: boolean;
}

export interface LightningInspectCheck {
  readonly amountAllowed: true;
  readonly invoiceChecked: boolean;
  readonly receiverPinned: boolean;
}

export type InspectCheck = OnchainInspectCheck | ArkInspectCheck | LightningInspectCheck;

export interface InspectChecks {
  readonly onchain?: OnchainInspectCheck;
  readonly ark?: ArkInspectCheck;
  readonly lightning?: LightningInspectCheck;
}

export interface InspectResult {
  readonly network: "mainnet";
  readonly amountSats: number;
  readonly canPay: false;
  readonly ownershipVerified: false;
  readonly checks: InspectChecks;
}

export interface PrepareOnchainDnsRequest {
  readonly rail: "onchain";
  readonly alias: string;
  readonly amountSats: number;
  readonly network: OnchainDnsNetwork;
  readonly identityPin?: undefined;
}

export interface PrepareOnchainProfileRequest {
  readonly rail: "onchain";
  readonly alias: string;
  readonly amountSats: number;
  readonly network: ProfileNetwork;
  readonly identityPin: string;
}

export interface PrepareLightningRequest {
  readonly rail: "lightning";
  readonly alias: string;
  readonly amountSats: number;
  readonly network: ProfileNetwork;
  readonly identityPin: string;
  readonly receiverPin: string;
  readonly requestInvoice: true;
}

export interface PrepareArkRequest {
  readonly rail: "ark";
  readonly alias: string;
  readonly amountSats: number;
  readonly network: ArkNetwork;
  readonly operatorPin: string;
  readonly aspOrigin: string;
}

export type PrepareRequest = PrepareOnchainDnsRequest | PrepareOnchainProfileRequest | PrepareLightningRequest | PrepareArkRequest;
export type PrepareResult<R extends PrepareRequest> = R extends PrepareOnchainProfileRequest ? Wasm.ProfileHandoff : R extends PrepareOnchainDnsRequest ? Wasm.Bip353Handoff : R extends PrepareLightningRequest ? Wasm.LightningHandoff : R extends PrepareArkRequest ? Wasm.ArkHandoff : never;

export interface WalletAdapter {
  inspect(options: InspectOptions): Promise<InspectResult>;
  prepare(request: PrepareOnchainProfileRequest): Promise<Wasm.ProfileHandoff>;
  prepare(request: PrepareOnchainDnsRequest): Promise<Wasm.Bip353Handoff>;
  prepare(request: PrepareLightningRequest): Promise<Wasm.LightningHandoff>;
  prepare(request: PrepareArkRequest): Promise<Wasm.ArkHandoff>;
  prepare<R extends PrepareRequest>(request: R): Promise<PrepareResult<R>>;
}

export interface ArkadeWalletLike { getBoardingAddress(): MaybePromise<string>; getAddress(): MaybePromise<string>; }
export interface ArkadeReaders { readonly onchain: WalletReader<string>; readonly ark: () => Promise<ArkReceiverData>; }
export type BlinkEvidence = { readonly invoice: string; readonly receiverPin?: string } | { readonly invoice?: undefined; readonly receiverPin?: undefined };
export type BlinkMetadataReader = (url: string) => MaybePromise<unknown>;
export function createWalletAdapter(sdk: WalletAdapterSdk): Readonly<WalletAdapter>;
export function arkadeReaders(wallet: ArkadeWalletLike, readOperatorInfo: WalletReader<unknown>, operatorPin?: string): ArkadeReaders;
export function blinkReader(address: string, readMetadata: BlinkMetadataReader, evidence?: BlinkEvidence): () => Promise<LightningReceiverData>;

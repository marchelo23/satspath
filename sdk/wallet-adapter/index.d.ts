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

export type PreviewNetwork = "mainnet" | "testnet" | "testnet4" | "signet" | "regtest" | "mutinynet";
export type PreviewRail = InspectRail;

export interface FeePreviewQuote {
  readonly rail: PreviewRail;
  readonly network: PreviewNetwork;
  readonly recipient: string;
  readonly amountSats: number;
  readonly senderSupported: boolean;
  readonly recipientSupported: boolean;
  readonly ownershipCurrent: boolean;
  readonly expiresAt: number;
  readonly feeMsat?: number | null;
  readonly minAmountMsat?: number;
  readonly maxAmountMsat?: number;
}

export interface LowestFeePreviewInput {
  readonly amountSats: number;
  readonly recipient: string;
  readonly network: PreviewNetwork;
  readonly nowSec: number;
  readonly quotes: readonly FeePreviewQuote[];
  readonly maxFeeMsat?: number;
  readonly requestedRail?: PreviewRail;
}

export interface FeePreviewCandidate {
  readonly rail: PreviewRail;
  readonly feeMsat: number;
  readonly expiresAt: number;
}

export interface LowestFeePreviewRouteResult {
  readonly status: "preview";
  readonly canPay: false;
  readonly network: PreviewNetwork;
  readonly recipient: string;
  readonly amountSats: number;
  readonly requestedRail: PreviewRail | null;
  readonly maxFeeMsat: number | null;
  readonly selected: FeePreviewCandidate;
  readonly candidates: readonly FeePreviewCandidate[];
}

export interface LowestFeePreviewNoRouteResult {
  readonly status: "no_route";
  readonly canPay: false;
  readonly network: PreviewNetwork;
  readonly recipient: string;
  readonly amountSats: number;
  readonly requestedRail: PreviewRail | null;
  readonly maxFeeMsat: number | null;
  readonly selected: null;
  readonly candidates: readonly [];
}

export type LowestFeePreviewResult = LowestFeePreviewRouteResult | LowestFeePreviewNoRouteResult;

export interface ArkadeLnurlMetadataInput {
  readonly url: string;
  readonly metadata: unknown;
  readonly amountSats: number;
}

export interface ArkadeLnurlMetadataChecks {
  readonly urlValid: true;
  readonly callbackSameOrigin: true;
  readonly payRequest: true;
  readonly amountAllowed: boolean;
  readonly invoiceChecked: false;
}

export interface ArkadeLnurlMetadataResult {
  readonly url: string;
  readonly callback: string;
  readonly amountSats: number;
  readonly minSendableMsat: number;
  readonly maxSendableMsat: number;
  readonly canPay: false;
  readonly ownershipVerified: false;
  readonly checks: ArkadeLnurlMetadataChecks;
}

export function createWalletAdapter(sdk: WalletAdapterSdk): Readonly<WalletAdapter>;
export function arkadeReaders(wallet: ArkadeWalletLike, readOperatorInfo: WalletReader<unknown>, operatorPin?: string): ArkadeReaders;
export function blinkReader(address: string, readMetadata: BlinkMetadataReader, evidence?: BlinkEvidence): () => Promise<LightningReceiverData>;
export function chooseLowestFeePreview(input: LowestFeePreviewInput): LowestFeePreviewResult;
export function inspectArkadeLnurlMetadata(input: ArkadeLnurlMetadataInput): ArkadeLnurlMetadataResult;

export * from "./arkade-ownership.js";

/** Supply the trusted @arkade-os/sdk module and a fresh authenticated daemon response. */
export function previewArkadeFee(
  sdk: { readonly ArkAddress: unknown; readonly PaymentRouter: unknown; readonly arkRail: unknown },
  preview: unknown,
  maxFeeSats: number,
): Promise<Readonly<{
  amountSats: number;
  feeSats: number;
  totalSats: number;
  withinCap: boolean;
  source: "arkade-sdk-estimate";
  canPay: false;
}>>;

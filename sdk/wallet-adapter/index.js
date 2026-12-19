const MAX_SATS = 2_100_000_000_000_000;
const HEX_COMPRESSED_PIN = /^(02|03)[0-9a-f]{64}$/i;
const HEX_XONLY_PIN = /^[0-9a-f]{64}$/i;
const ASCII_ALIAS = /^[\x21-\x7e]+$/;
const BLINK_ADDRESS = /^([a-z0-9_-]{1,64})@blink\.sv$/i;
const ARKADE_LNURL_URL = /^https:\/\/arkade\.money\/lnurl\/([0-9a-f]{32})$/;
const FORBIDDEN_INVOICE_KEYS = ["pr", "invoice", "bolt11", "paymentRequest", "payment_request"];

const INSPECT_KEYS = new Set(["amountSats", "network", "onchain", "ark", "lightning"]);
const INSPECT_RESULT_KEYS = new Set(["network", "amountSats", "canPay", "ownershipVerified", "checks"]);
const ONCHAIN_CHECK_KEYS = new Set(["addressValid"]);
const ARK_CHECK_KEYS = new Set(["operatorMatches", "amountAllowed", "operatorPinned"]);
const LIGHTNING_CHECK_KEYS = new Set(["amountAllowed", "invoiceChecked", "receiverPinned"]);
const ARK_DATA_KEYS = new Set(["address", "info", "operatorPin"]);
const LIGHTNING_DATA_KEYS = new Set(["address", "metadata", "invoice", "receiverPin"]);
const BLINK_EVIDENCE_KEYS = new Set(["invoice", "receiverPin"]);
const PREVIEW_KEYS = new Set(["amountSats", "recipient", "network", "nowSec", "quotes", "maxFeeMsat", "requestedRail"]);
const QUOTE_KEYS = new Set([
  "rail",
  "network",
  "recipient",
  "amountSats",
  "senderSupported",
  "recipientSupported",
  "ownershipCurrent",
  "expiresAt",
  "feeMsat",
  "minAmountMsat",
  "maxAmountMsat",
]);
const QUOTE_RAILS = new Set(["onchain", "lightning", "ark"]);
const PREVIEW_NETS = new Set(["mainnet", "testnet", "testnet4", "signet", "regtest", "mutinynet"]);
const ARKADE_LNURL_INPUT_KEYS = new Set(["url", "metadata", "amountSats"]);

const ONCHAIN_DNS_NETS = new Set(["mainnet", "testnet", "testnet4", "signet", "regtest"]);
const PROFILE_NETS = new Set(["mainnet", "testnet", "signet", "regtest"]);
const ARK_NETS = new Set(["testnet", "signet", "regtest", "mutinynet"]);

const RAIL_KEYS = {
  onchain: new Set(["alias", "amountSats", "network", "rail", "identityPin"]),
  lightning: new Set(["alias", "amountSats", "network", "rail", "identityPin", "receiverPin", "requestInvoice"]),
  ark: new Set(["alias", "amountSats", "network", "rail", "operatorPin", "aspOrigin"]),
};

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const hasOnly = (o, allowed) => Object.keys(o).every((k) => allowed.has(k));
const isSats = (n) => typeof n === "number" && Number.isSafeInteger(n) && n > 0 && n <= MAX_SATS;
const isNonNegInt = (n) => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
const isPosInt = (n) => typeof n === "number" && Number.isSafeInteger(n) && n > 0;
const isTrimmedStr = (s) => typeof s === "string" && s.length > 0 && s.trim() === s;
const isCompressedPin = (s) => typeof s === "string" && HEX_COMPRESSED_PIN.test(s);
const isXOnlyPin = (s) => typeof s === "string" && HEX_XONLY_PIN.test(s);
const isStr = (s) => typeof s === "string" && s.length > 0;
const fail = (rail, stage) => { throw new Error(`SatsPath adapter error (${rail}:${stage})`); };

function canonicalizeAlias(value) {
  if (!isStr(value)) return null;
  let trimmed = value.trim();
  if (trimmed.startsWith("₿")) trimmed = trimmed.slice(1);
  if (!trimmed || !ASCII_ALIAS.test(trimmed)) return null;
  return trimmed.toLowerCase();
}

function dnsNameMatches(dnsName, canonicalAlias) {
  if (!isStr(dnsName)) return false;
  const at = canonicalAlias.indexOf("@");
  if (at <= 0 || at !== canonicalAlias.lastIndexOf("@") || at === canonicalAlias.length - 1) {
    return false;
  }
  const user = canonicalAlias.slice(0, at);
  const domain = canonicalAlias.slice(at + 1).replace(/\.$/, "");
  if (!domain) return false;
  return dnsName.toLowerCase().replace(/\.$/, "") === `${user}.user._bitcoin-payment.${domain}`;
}

function isHttpsOrigin(value) {
  if (!isStr(value)) return false;
  try {
    const u = new URL(value);
    return u.protocol === "https:" && u.origin === value && !u.username && !u.password;
  } catch {
    return false;
  }
}

export function createWalletAdapter(sdk) {
  let inspectFn;
  try {
    if (!isObj(sdk) || typeof sdk.inspect_wallet_receivers !== "function") fail("adapter", "init");
    inspectFn = sdk.inspect_wallet_receivers.bind(sdk);
  } catch {
    fail("adapter", "init");
  }

  async function inspect(opts) {
    let amountSats;
    let network;
    let readers;

    try {
      if (!isObj(opts) || !hasOnly(opts, INSPECT_KEYS)) fail("inspect", "input");
      network = opts.network;
      amountSats = opts.amountSats;
      if (network !== "mainnet" || !isSats(amountSats)) fail("inspect", "input");

      readers = [];
      for (const r of ["onchain", "ark", "lightning"]) {
        const fn = opts[r];
        if (fn !== undefined) {
          if (typeof fn !== "function") fail("inspect", "input");
          readers.push([r, fn]);
        }
      }
      if (readers.length === 0) fail("inspect", "input");
    } catch {
      fail("inspect", "input");
    }

    const payload = { network, amountSats };
    for (const [r, read] of readers) {
      let data;
      try {
        data = await read();
      } catch {
        fail(r, "read");
      }

      try {
        if (r === "onchain") {
          if (!isStr(data)) fail(r, "shape");
          payload.onchain = data;
        } else if (r === "ark") {
          if (!isObj(data) || !hasOnly(data, ARK_DATA_KEYS)) fail(r, "shape");
          const address = data.address;
          const info = data.info;
          const operatorPin = data.operatorPin;
          if (!isStr(address) || info === undefined || info === null) fail(r, "shape");
          const entry = { address, info };
          if (operatorPin !== undefined) {
            if (!isXOnlyPin(operatorPin)) fail(r, "shape");
            entry.operatorPin = operatorPin;
          }
          payload.ark = entry;
        } else {
          if (!isObj(data) || !hasOnly(data, LIGHTNING_DATA_KEYS)) fail(r, "shape");
          const address = data.address;
          const metadata = data.metadata;
          const invoice = data.invoice;
          const receiverPin = data.receiverPin;
          if (!isStr(address) || metadata === undefined || metadata === null) fail(r, "shape");
          const at = address.lastIndexOf("@");
          const normalizedAddress = at >= 0 ? `${address.slice(0, at + 1)}${address.slice(at + 1).toLowerCase()}` : address;
          const entry = { address: normalizedAddress, metadata };
          if (invoice !== undefined) {
            if (!isStr(invoice)) fail(r, "shape");
            entry.invoice = invoice;
          }
          if (receiverPin !== undefined) {
            if (invoice === undefined || !isCompressedPin(receiverPin)) fail(r, "shape");
            entry.receiverPin = receiverPin;
          }
          payload.lightning = entry;
        }
      } catch {
        fail(r, "shape");
      }
    }

    let raw;
    let res;
    try {
      raw = inspectFn(JSON.stringify(payload));
    } catch {
      fail("inspect", "sdk");
    }
    try {
      res = typeof raw === "string" ? JSON.parse(raw) : null;
    } catch {
      fail("inspect", "parse");
    }

    try {
      if (
        !isObj(res) ||
        !hasOnly(res, INSPECT_RESULT_KEYS) ||
        res.network !== network ||
        res.amountSats !== amountSats ||
        res.canPay !== false ||
        res.ownershipVerified !== false ||
        !isObj(res.checks) ||
        Object.keys(res.checks).length !== readers.length ||
        readers.some(([r]) => !Object.hasOwn(res.checks, r))
      ) {
        fail("inspect", "verify");
      }
      for (const [r] of readers) {
        const check = res.checks[r];
        if (!isObj(check)) fail("inspect", "verify");
        if (r === "onchain") {
          if (check.addressValid !== true || !hasOnly(check, ONCHAIN_CHECK_KEYS)) fail("inspect", "verify");
        } else if (r === "ark") {
          const expectPin = payload.ark.operatorPin !== undefined;
          if (check.operatorMatches !== true || check.amountAllowed !== true || !hasOnly(check, ARK_CHECK_KEYS) || check.operatorPinned !== expectPin) {
            fail("inspect", "verify");
          }
        } else {
          const expectInvoice = payload.lightning.invoice !== undefined;
          const expectPin = payload.lightning.receiverPin !== undefined;
          if (
            check.amountAllowed !== true || !hasOnly(check, LIGHTNING_CHECK_KEYS) ||
            check.invoiceChecked !== expectInvoice ||
            check.receiverPinned !== expectPin
          ) {
            fail("inspect", "verify");
          }
        }
      }
    } catch {
      fail("inspect", "verify");
    }

    return res;
  }

  async function prepare(req) {
    let rail;
    let alias;
    let canonicalAlias;
    let amountSats;
    let network;
    let net;
    let identityPin;
    let receiverPin;
    let requestInvoice;
    let operatorPin;
    let aspOrigin;
    let pinnedOnchain = false;

    try {
      if (!isObj(req) || typeof req.rail !== "string" || !Object.hasOwn(RAIL_KEYS, req.rail)) {
        fail("prepare", "input");
      }
      rail = req.rail;
      if (!hasOnly(req, RAIL_KEYS[rail])) fail("prepare", "input");

      alias = req.alias;
      canonicalAlias = canonicalizeAlias(alias);
      amountSats = req.amountSats;
      network = req.network;
      if (!canonicalAlias || !isSats(amountSats) || !isStr(network)) fail(rail, "input");

      if (rail === "onchain") {
        identityPin = req.identityPin;
        pinnedOnchain = identityPin !== undefined;
        if (pinnedOnchain) {
          if (!PROFILE_NETS.has(network) || !isCompressedPin(identityPin)) fail(rail, "input");
        } else if (!ONCHAIN_DNS_NETS.has(network)) {
          fail(rail, "input");
        }
        net = network === "mainnet" ? "bitcoin" : network;
      } else if (rail === "lightning") {
        identityPin = req.identityPin;
        receiverPin = req.receiverPin;
        requestInvoice = req.requestInvoice;
        if (
          !PROFILE_NETS.has(network) ||
          requestInvoice !== true ||
          !isCompressedPin(identityPin) ||
          !isCompressedPin(receiverPin)
        ) {
          fail(rail, "input");
        }
        net = network === "mainnet" ? "bitcoin" : network;
      } else {
        operatorPin = req.operatorPin;
        aspOrigin = req.aspOrigin;
        if (!ARK_NETS.has(network) || !isCompressedPin(operatorPin) || !isHttpsOrigin(aspOrigin)) {
          fail(rail, "input");
        }
        net = network;
      }
    } catch {
      fail(rail ?? "prepare", "input");
    }

    const useChain = rail === "lightning" || pinnedOnchain;
    let Ctor;
    try {
      Ctor = useChain ? sdk.ChainResolver : sdk.Bip353Resolver;
      if (typeof Ctor !== "function") fail(rail, "sdk");
    } catch {
      fail(rail, "sdk");
    }

    let resolver;
    try {
      resolver = new Ctor();
    } catch {
      fail(rail, "sdk");
    }

    const body = {
      alias: useChain ? canonicalAlias : alias,
      amount_sats: amountSats,
      network: net,
      rail,
    };
    let handoff;
    try {
      if (rail === "onchain") {
        handoff = pinnedOnchain
          ? await resolver.prepare_profile_handoff_async(body, identityPin)
          : await resolver.prepare_handoff_async(body);
      } else if (rail === "lightning") {
        handoff = await resolver.prepare_lightning_handoff_async(body, identityPin, receiverPin);
      } else {
        handoff = await resolver.prepare_ark_handoff_async(body, aspOrigin, operatorPin);
      }
    } catch {
      fail(rail, "prepare");
    } finally {
      try {
        if (resolver && typeof resolver.free === "function") resolver.free();
      } catch {}
    }

    try {
      if (!isObj(handoff)) fail(rail, "verify");
      const proof = handoff.proof;
      if (!isObj(proof)) fail(rail, "verify");

      const expectSignedProfile = useChain;
      const proofSourceOk = expectSignedProfile
        ? proof.source === "signed_profile" &&
          typeof proof.identity_pubkey === "string" &&
          proof.identity_pubkey.toLowerCase() === identityPin.toLowerCase()
        : proof.source === "dnssec" && dnsNameMatches(proof.dns_name, canonicalAlias);

      const now = Math.floor(Date.now() / 1000);
      const exp = proof.expires_at;
      const minTtl = rail === "lightning" ? 60 : 1;
      const expOk =
        (pinnedOnchain && exp === null) ||
        (typeof exp === "number" && Number.isSafeInteger(exp) && exp - now >= minTtl);

      if (
        canonicalizeAlias(handoff.alias) !== canonicalAlias ||
        handoff.amount_sats !== amountSats ||
        handoff.rail !== rail ||
        handoff.network !== net ||
        !isStr(handoff.payment_uri) ||
        !proofSourceOk ||
        !expOk
      ) {
        fail(rail, "verify");
      }
    } catch {
      fail(rail, "verify");
    }

    return handoff;
  }

  return Object.freeze({ inspect, prepare });
}

export function arkadeReaders(wallet, readOperatorInfo, operatorPin) {
  let getBoarding;
  let getAddress;

  try {
    if (
      !isObj(wallet) ||
      typeof wallet.getBoardingAddress !== "function" ||
      typeof wallet.getAddress !== "function" ||
      typeof readOperatorInfo !== "function" ||
      (operatorPin !== undefined && !isXOnlyPin(operatorPin))
    ) {
      fail("ark", "readers");
    }
    getBoarding = wallet.getBoardingAddress.bind(wallet);
    getAddress = wallet.getAddress.bind(wallet);
  } catch {
    fail("ark", "readers");
  }

  return {
    onchain: () => getBoarding(),
    ark: async () => {
      const address = await getAddress();
      const info = await readOperatorInfo();
      return operatorPin !== undefined ? { address, info, operatorPin } : { address, info };
    },
  };
}

export function blinkReader(address, readMetadata, evidence = {}) {
  let canonicalAddress;
  let url;
  let invoice;
  let receiverPin;

  try {
    if (!isStr(address) || typeof readMetadata !== "function") fail("lightning", "readers");
    const match = BLINK_ADDRESS.exec(address);
    if (!match) fail("lightning", "readers");
    canonicalAddress = `${match[1]}@blink.sv`;
    url = `https://blink.sv/.well-known/lnurlp/${match[1]}`;

    if (!isObj(evidence) || !hasOnly(evidence, BLINK_EVIDENCE_KEYS)) fail("lightning", "readers");
    invoice = evidence.invoice;
    receiverPin = evidence.receiverPin;
    if (invoice !== undefined && !isStr(invoice)) fail("lightning", "readers");
    if (receiverPin !== undefined && (invoice === undefined || !isCompressedPin(receiverPin))) fail("lightning", "readers");
  } catch {
    fail("lightning", "readers");
  }

  return async () => {
    const metadata = await readMetadata(url);
    const result = { address: canonicalAddress, metadata };
    if (invoice !== undefined) result.invoice = invoice;
    if (receiverPin !== undefined) result.receiverPin = receiverPin;
    return result;
  };
}

export function chooseLowestFeePreview(input) {
  let amountSats;
  let recipient;
  let network;
  let nowSec;
  let maxFeeMsat;
  let requestedRail;
  let quotes;

  try {
    if (!isObj(input) || !hasOnly(input, PREVIEW_KEYS)) fail("preview", "input");
    amountSats = input.amountSats;
    recipient = input.recipient;
    network = input.network;
    nowSec = input.nowSec;
    maxFeeMsat = input.maxFeeMsat;
    requestedRail = input.requestedRail;
    quotes = input.quotes;

    if (
      !isSats(amountSats) ||
      !isTrimmedStr(recipient) ||
      !PREVIEW_NETS.has(network) ||
      !isNonNegInt(nowSec) ||
      !Array.isArray(quotes) ||
      (maxFeeMsat !== undefined && !isNonNegInt(maxFeeMsat)) ||
      (requestedRail !== undefined && !QUOTE_RAILS.has(requestedRail))
    ) {
      fail("preview", "input");
    }

    const amountMsat = BigInt(amountSats) * 1000n;
    const candidates = [];

    for (let i = 0; i < quotes.length; i += 1) {
      if (!Object.hasOwn(quotes, i)) fail("preview", "input");
      const q = quotes[i];
      if (!isObj(q) || !hasOnly(q, QUOTE_KEYS)) fail("preview", "input");

      const rail = q.rail;
      const qNet = q.network;
      const qRecipient = q.recipient;
      const qAmountSats = q.amountSats;
      const senderSupported = q.senderSupported;
      const recipientSupported = q.recipientSupported;
      const ownershipCurrent = q.ownershipCurrent;
      const expiresAt = q.expiresAt;
      const feeMsat = q.feeMsat;
      const minAmountMsat = q.minAmountMsat;
      const maxAmountMsat = q.maxAmountMsat;

      if (
        !QUOTE_RAILS.has(rail) ||
        !PREVIEW_NETS.has(qNet) ||
        !isTrimmedStr(qRecipient) ||
        !isSats(qAmountSats) ||
        typeof senderSupported !== "boolean" ||
        typeof recipientSupported !== "boolean" ||
        typeof ownershipCurrent !== "boolean" ||
        !isNonNegInt(expiresAt) ||
        (feeMsat !== undefined && feeMsat !== null && !isNonNegInt(feeMsat)) ||
        (minAmountMsat !== undefined && !isNonNegInt(minAmountMsat)) ||
        (maxAmountMsat !== undefined && !isNonNegInt(maxAmountMsat)) ||
        (minAmountMsat !== undefined && maxAmountMsat !== undefined && minAmountMsat > maxAmountMsat)
      ) {
        fail("preview", "input");
      }

      if (requestedRail !== undefined && rail !== requestedRail) continue;
      if (!senderSupported || !recipientSupported || !ownershipCurrent) continue;
      if (expiresAt <= nowSec) continue;
      if (qAmountSats !== amountSats || qRecipient !== recipient || qNet !== network) continue;
      if (minAmountMsat !== undefined && amountMsat < BigInt(minAmountMsat)) continue;
      if (maxAmountMsat !== undefined && amountMsat > BigInt(maxAmountMsat)) continue;
      if (feeMsat === undefined || feeMsat === null) continue;
      if (maxFeeMsat !== undefined && feeMsat > maxFeeMsat) continue;

      candidates.push({ rail, feeMsat, expiresAt });
    }

    candidates.sort((a, b) => a.feeMsat - b.feeMsat);
    const selected = candidates.length > 0 ? candidates[0] : null;

    return {
      status: selected ? "preview" : "no_route",
      canPay: false,
      network,
      recipient,
      amountSats,
      requestedRail: requestedRail ?? null,
      maxFeeMsat: maxFeeMsat ?? null,
      selected,
      candidates,
    };
  } catch {
    fail("preview", "input");
  }
}

export function inspectArkadeLnurlMetadata(input) {
  try {
    if (!isObj(input) || !hasOnly(input, ARKADE_LNURL_INPUT_KEYS)) fail("arkade-lnurl", "input");

    const url = input.url;
    const amountSats = input.amountSats;
    const rawMeta = input.metadata;
    if (typeof url !== "string" || !ARKADE_LNURL_URL.test(url) || !isSats(amountSats)) {
      fail("arkade-lnurl", "input");
    }

    const meta = typeof rawMeta === "string" ? JSON.parse(rawMeta) : rawMeta;
    if (!isObj(meta)) fail("arkade-lnurl", "input");

    for (const k of FORBIDDEN_INVOICE_KEYS) {
      if (Object.hasOwn(meta, k)) fail("arkade-lnurl", "input");
    }

    if (meta.tag !== "payRequest") fail("arkade-lnurl", "input");
    if (meta.metadata !== undefined && !isStr(meta.metadata)) fail("arkade-lnurl", "input");

    const callback = meta.callback;
    if (callback !== `${url}/callback`) {
      fail("arkade-lnurl", "input");
    }

    const minSendable = meta.minSendable;
    const maxSendable = meta.maxSendable;
    if (!isPosInt(minSendable) || !isPosInt(maxSendable) || minSendable > maxSendable) {
      fail("arkade-lnurl", "input");
    }

    const amountMsat = BigInt(amountSats) * 1000n;
    const amountAllowed = amountMsat >= BigInt(minSendable) && amountMsat <= BigInt(maxSendable);

    return {
      url,
      callback,
      amountSats,
      minSendableMsat: minSendable,
      maxSendableMsat: maxSendable,
      canPay: false,
      ownershipVerified: false,
      checks: {
        urlValid: true,
        callbackSameOrigin: true,
        payRequest: true,
        amountAllowed,
        invoiceChecked: false,
      },
    };
  } catch {
    fail("arkade-lnurl", "input");
  }
}

export * from "./arkade-ownership.js";

// Read-only Arkade SDK estimates from an authenticated daemon preview.
const PROOFS = [
  "recipient_profile_signature_verified",
  "recipient_identity_pin_verified",
  "recipient_sequence_verified",
  "recipient_not_revoked",
  "recipient_not_expired",
  "sender_local_profile_verified",
  "asp_operator_pin_verified",
  "asp_live_discovery_verified",
  "asp_sdk_bounds_verified",
];

function hexBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

export async function previewArkadeFee(sdk, preview, maxFeeSats) {
  if (!sdk || !preview || typeof preview !== "object") throw new TypeError("invalid input");
  if (!Number.isSafeInteger(maxFeeSats) || maxFeeSats < 0) throw new RangeError("invalid maxFeeSats");
  const { network, mode, payable, rail, fallback_used, amount_sats: amount, proofs, ark, recipient } = preview;
  if (network !== "mainnet" || mode !== "preview_only" || payable !== false || rail !== "ark" || fallback_used !== false) {
    throw new Error("preview not eligible");
  }
  if (!Number.isSafeInteger(amount) || amount <= 0) throw new RangeError("invalid amount_sats");
  if (!proofs || !PROOFS.every((k) => proofs[k] === true)) throw new Error("unverified proofs");
  if (!ark || ark.amount_within_sdk_bounds !== true) throw new Error("amount outside sdk bounds");
  const opHex = ark.operator_xonly;
  const pkHex = recipient?.ark_pubkey;
  if (typeof opHex !== "string" || !/^[0-9a-f]{64}$/.test(opHex)) throw new Error("invalid operator_xonly");
  if (typeof pkHex !== "string" || !/^(02|03)[0-9a-f]{64}$/.test(pkHex)) throw new Error("invalid ark_pubkey");
  const address = new sdk.ArkAddress(hexBytes(opHex), hexBytes(pkHex.slice(2)), "ark").encode();
  const cap = maxFeeSats;
  const router = new sdk.PaymentRouter({}).use(sdk.arkRail());
  const options = await router.options({ raw: address, amount });
  const arkOptions = Array.isArray(options) ? options.filter((o) => o && o.railId === "ark") : [];
  if (arkOptions.length !== 1 || typeof arkOptions[0].quote !== "function") throw new Error("missing ark option");
  const q = await arkOptions[0].quote();
  if (!q || q.railId !== "ark" || q.amount !== amount) throw new Error("quote mismatch");
  const feeSats = q.fee;
  const totalSats = q.total;
  if (!Number.isSafeInteger(feeSats) || feeSats < 0) throw new RangeError("invalid quote fee");
  if (!Number.isSafeInteger(totalSats) || totalSats !== amount + feeSats) throw new RangeError("invalid quote total");
  return Object.freeze({
    amountSats: amount,
    feeSats,
    totalSats,
    withinCap: feeSats <= cap,
    source: "arkade-sdk-estimate",
    canPay: false,
  });
}

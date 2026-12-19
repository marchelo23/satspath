import test from "node:test";
import assert from "node:assert/strict";
import {
  createWalletAdapter,
  arkadeReaders,
  blinkReader,
  chooseLowestFeePreview,
  inspectArkadeLnurlMetadata,
} from "./index.js";

const ID_PIN = "02" + "11".repeat(32);
const RX_PIN = "03" + "22".repeat(32);
const OP_XONLY = "aa".repeat(32);
const OP_COMP = "02" + "33".repeat(32);
const WRONG_PIN = "03" + "ff".repeat(32);
const SECRET = "nsec1_do_not_leak_secret_999";
const ALICE_DNS = "alice.user._bitcoin-payment.example.com";
const now = () => Math.floor(Date.now() / 1000);
const noLeak = (e) => e instanceof Error && !e.message.includes(SECRET);

function makeSdk({ inspectRes, inspectErr, onPrepare } = {}) {
  const calls = { inspect: [], prepare: [], freed: 0 };
  class Bip353Resolver {
    free() { calls.freed += 1; }
    async prepare_handoff_async(b) { calls.prepare.push(["dns", b]); return onPrepare("dns", b); }
    async prepare_ark_handoff_async(b, o, p) { calls.prepare.push(["ark", b, o, p]); return onPrepare("ark", b, o, p); }
  }
  class ChainResolver {
    free() { calls.freed += 1; }
    async prepare_profile_handoff_async(b, p) { calls.prepare.push(["profile", b, p]); return onPrepare("profile", b, p); }
    async prepare_lightning_handoff_async(b, i, r) { calls.prepare.push(["ln", b, i, r]); return onPrepare("ln", b, i, r); }
  }
  return {
    calls,
    sdk: {
      inspect_wallet_receivers(json) {
        calls.inspect.push(JSON.parse(json));
        if (inspectErr) throw inspectErr;
        return JSON.stringify(typeof inspectRes === "function" ? inspectRes(JSON.parse(json)) : inspectRes);
      },
      Bip353Resolver,
      ChainResolver,
    },
  };
}

test("inspect delegates Arkade/Blink inputs, counts callbacks, no spend or eager calls", async () => {
  const counts = { boarding: 0, ark: 0, opInfo: 0, meta: 0, spend: 0 };
  const wallet = {
    async getBoardingAddress() { counts.boarding += 1; return "bc1qtestaddr"; },
    async getAddress() { counts.ark += 1; return "ark1testaddr"; },
    async send() { counts.spend += 1; throw new Error("must not spend"); },
  };
  let metaUrl = null;
  const readers = arkadeReaders(wallet, async () => { counts.opInfo += 1; return { asp: "mock" }; }, OP_XONLY);
  const blink = blinkReader("Alice_1@blink.sv", async (u) => { counts.meta += 1; metaUrl = u; return { tag: "payRequest" }; }, { invoice: "lnbc100n1test", receiverPin: RX_PIN });
  assert.deepEqual(counts, { boarding: 0, ark: 0, opInfo: 0, meta: 0, spend: 0 });

  const { sdk, calls } = makeSdk({
    inspectRes: (p) => ({
      network: p.network, amountSats: p.amountSats, canPay: false, ownershipVerified: false,
      checks: {
        onchain: { addressValid: true },
        ark: { amountAllowed: true, operatorMatches: true, operatorPinned: true },
        lightning: { amountAllowed: true, invoiceChecked: true, receiverPinned: true },
      },
    }),
  });
  const res = await createWalletAdapter(sdk).inspect({ network: "mainnet", amountSats: 2100, ...readers, lightning: blink });
  assert.equal(res.canPay, false);
  assert.equal(res.ownershipVerified, false);
  assert.deepEqual(counts, { boarding: 1, ark: 1, opInfo: 1, meta: 1, spend: 0 });
  assert.equal(metaUrl, "https://blink.sv/.well-known/lnurlp/Alice_1");
  assert.deepEqual(calls.inspect[0], {
    network: "mainnet", amountSats: 2100, onchain: "bc1qtestaddr",
    ark: { address: "ark1testaddr", info: { asp: "mock" }, operatorPin: OP_XONLY },
    lightning: { address: "Alice_1@blink.sv", metadata: { tag: "payRequest" }, invoice: "lnbc100n1test", receiverPin: RX_PIN },
  });
});

test("inspect single subset, explicit mainnet, no wrong fields, redaction, and bad diagnostics", async () => {
  const okSdk = makeSdk({
    inspectRes: { network: "mainnet", amountSats: 500, canPay: false, ownershipVerified: false, checks: { onchain: { addressValid: true } } },
  }).sdk;
  const adapter = createWalletAdapter(okSdk);
  const sub = await adapter.inspect({ network: "mainnet", amountSats: 500, onchain: () => "bc1qonly" });
  assert.deepEqual(Object.keys(sub.checks), ["onchain"]);

  for (const bad of [
    { amountSats: 500, onchain: () => "bc1q" },
    { network: "testnet", amountSats: 500, onchain: () => "bc1q" },
    { network: "mainnet", amountSats: 500, onchain: () => "bc1q", extra: true },
    { network: "mainnet", amountSats: 500 },
  ]) {
    await assert.rejects(() => adapter.inspect(bad), noLeak);
  }
  await assert.rejects(() => adapter.inspect({ network: "mainnet", amountSats: 500, onchain: () => { throw new Error(SECRET); } }), noLeak);
  await assert.rejects(() => createWalletAdapter(makeSdk({ inspectErr: new Error(SECRET) }).sdk).inspect({ network: "mainnet", amountSats: 500, onchain: () => "bc1q" }), noLeak);

  for (const badRes of [
    { network: "mainnet", amountSats: 500, canPay: true, ownershipVerified: false, checks: { onchain: { addressValid: true } } },
    { network: "mainnet", amountSats: 500, canPay: false, ownershipVerified: true, checks: { onchain: { addressValid: true } } },
    { network: "mainnet", amountSats: 501, canPay: false, ownershipVerified: false, checks: { onchain: { addressValid: true } } },
    { network: "mainnet", amountSats: 500, canPay: false, ownershipVerified: false, checks: { ark: { amountAllowed: true, operatorMatches: true, operatorPinned: false } } },
    { network: "mainnet", amountSats: 500, canPay: false, ownershipVerified: false, extra: SECRET, checks: { onchain: { addressValid: true } } },
    { network: "mainnet", amountSats: 500, canPay: false, ownershipVerified: false, checks: { onchain: { addressValid: true, error: SECRET } } },
    { network: "mainnet", amountSats: 500, canPay: false, ownershipVerified: false, checks: { onchain: { addressValid: "yes" } } },
  ]) {
    await assert.rejects(() => createWalletAdapter(makeSdk({ inspectRes: badRes }).sdk).inspect({ network: "mainnet", amountSats: 500, onchain: () => "bc1q" }), noLeak);
  }
  await assert.rejects(() => createWalletAdapter(makeSdk({
    inspectRes: { network: "mainnet", amountSats: 500, canPay: false, ownershipVerified: false, checks: { ark: { amountAllowed: true, operatorMatches: true, operatorPinned: true } } },
  }).sdk).inspect({ network: "mainnet", amountSats: 500, ark: () => ({ address: "ark1", info: {} }) }), noLeak);
  await assert.rejects(() => createWalletAdapter(makeSdk({
    inspectRes: { network: "mainnet", amountSats: 500, canPay: false, ownershipVerified: false, checks: { lightning: { amountAllowed: true, invoiceChecked: true, receiverPinned: false } } },
  }).sdk).inspect({ network: "mainnet", amountSats: 500, lightning: () => ({ address: "a@blink.sv", metadata: {} }) }), noLeak);
});

test("blinkReader rejects '.', '..', and bad domains pre-call", () => {
  let called = 0;
  const readMeta = () => { called += 1; return {}; };
  for (const bad of [".@blink.sv", "..@blink.sv", "alice@evil.sv", "alice@blink.sv.evil"]) {
    assert.throws(() => blinkReader(bad, readMeta), noLeak);
  }
  assert.equal(called, 0);
});

test("prepare DNS ₿-prefixed, pinned onchain null expiry, and free on success/failure", async () => {
  let mode = "dns";
  const { sdk, calls } = makeSdk({
    onPrepare() {
      if (mode === "throw") throw new Error(SECRET);
      if (mode === "dnsNull") return { alias: "₿Alice@Example.com", amount_sats: 1000, network: "bitcoin", rail: "onchain", payment_uri: "bitcoin:bc1q", proof: { source: "dnssec", dns_name: ALICE_DNS, expires_at: null } };
      if (mode === "dnsMissingName") return { alias: "₿Alice@Example.com", amount_sats: 1000, network: "bitcoin", rail: "onchain", payment_uri: "bitcoin:bc1q", proof: { source: "dnssec", expires_at: now() + 60 } };
      if (mode === "pinned") return { alias: "alice@example.com", amount_sats: 1000, network: "bitcoin", rail: "onchain", payment_uri: "bitcoin:bc1q", proof: { source: "signed_profile", identity_pubkey: ID_PIN.toUpperCase(), expires_at: null } };
      return { alias: "₿Alice@Example.com", amount_sats: 1000, network: "bitcoin", rail: "onchain", payment_uri: "bitcoin:bc1q", proof: { source: "dnssec", dns_name: `${ALICE_DNS}.`, expires_at: now() + 60 } };
    },
  });
  const adapter = createWalletAdapter(sdk);
  const dns = await adapter.prepare({ rail: "onchain", alias: "alice@example.com", amountSats: 1000, network: "mainnet" });
  assert.equal(dns.network, "bitcoin");
  assert.equal(calls.freed, 1);

  mode = "dnsNull";
  await assert.rejects(() => adapter.prepare({ rail: "onchain", alias: "alice@example.com", amountSats: 1000, network: "mainnet" }), noLeak);
  assert.equal(calls.freed, 2);

  mode = "dnsMissingName";
  await assert.rejects(() => adapter.prepare({ rail: "onchain", alias: "alice@example.com", amountSats: 1000, network: "mainnet" }), noLeak);
  assert.equal(calls.freed, 3);

  mode = "pinned";
  const pinned = await adapter.prepare({ rail: "onchain", alias: "₿alice@example.com", amountSats: 1000, network: "mainnet", identityPin: ID_PIN });
  assert.equal(pinned.proof.expires_at, null);
  assert.equal(calls.prepare[3][0], "profile");
  assert.equal(calls.prepare[3][1].alias, "alice@example.com");
  assert.equal(calls.freed, 4);

  mode = "throw";
  await assert.rejects(() => adapter.prepare({ rail: "onchain", alias: "alice@example.com", amountSats: 1000, network: "mainnet" }), noLeak);
  assert.equal(calls.freed, 5);
});

test("prepare passes canonicalAlias for pinned profile requests on both onchain and lightning rails", async () => {
  const { sdk, calls } = makeSdk({
    onPrepare(kind, body) {
      if (kind === "profile") {
        return {
          alias: body.alias,
          amount_sats: body.amount_sats,
          network: body.network,
          rail: "onchain",
          payment_uri: "bitcoin:bc1qtest",
          proof: { source: "signed_profile", identity_pubkey: ID_PIN, expires_at: null },
        };
      }
      if (kind === "ln") {
        return {
          alias: body.alias,
          amount_sats: body.amount_sats,
          network: body.network,
          rail: "lightning",
          payment_uri: "lnbc10u1p0test",
          proof: { source: "signed_profile", identity_pubkey: ID_PIN, expires_at: now() + 120 },
        };
      }
      return {
        alias: "₿Alice@Example.com",
        amount_sats: body.amount_sats,
        network: body.network,
        rail: "onchain",
        payment_uri: "bitcoin:bc1qtest",
        proof: { source: "dnssec", dns_name: ALICE_DNS, expires_at: now() + 60 },
      };
    },
  });
  const adapter = createWalletAdapter(sdk);

  await adapter.prepare({
    rail: "onchain",
    alias: " ₿Alice@Example.COM ",
    amountSats: 1000,
    network: "mainnet",
    identityPin: ID_PIN,
  });
  await adapter.prepare({
    rail: "lightning",
    alias: " ₿Alice@Example.COM ",
    amountSats: 1000,
    network: "mainnet",
    identityPin: ID_PIN,
    receiverPin: RX_PIN,
    requestInvoice: true,
  });
  await adapter.prepare({
    rail: "onchain",
    alias: "₿Alice@Example.COM",
    amountSats: 1000,
    network: "mainnet",
  });

  assert.equal(calls.prepare[0][0], "profile");
  assert.equal(calls.prepare[0][1].alias, "alice@example.com");
  assert.equal(calls.prepare[1][0], "ln");
  assert.equal(calls.prepare[1][1].alias, "alice@example.com");
  assert.equal(calls.prepare[2][0], "dns");
  assert.equal(calls.prepare[2][1].alias, "₿Alice@Example.COM");
});

test("prepare LN requires explicit invoice opt, both pins, and >=60s expiry", async () => {
  let ret = () => ({ alias: "alice@example.com", amount_sats: 1000, network: "bitcoin", rail: "lightning", payment_uri: "lnbc10u1p0test", proof: { source: "signed_profile", identity_pubkey: ID_PIN, expires_at: now() + 120 } });
  const { sdk, calls } = makeSdk({ onPrepare: () => ret() });
  const adapter = createWalletAdapter(sdk);
  const base = { rail: "lightning", alias: "alice@example.com", amountSats: 1000, network: "mainnet", identityPin: ID_PIN, receiverPin: RX_PIN, requestInvoice: true };

  assert.equal((await adapter.prepare(base)).rail, "lightning");
  for (const bad of [
    { ...base, requestInvoice: false }, { ...base, requestInvoice: undefined },
    { ...base, identityPin: undefined }, { ...base, receiverPin: undefined },
    { ...base, receiverPin: OP_XONLY }, { ...base, extra: 1 },
  ]) {
    await assert.rejects(() => adapter.prepare(bad), noLeak);
  }
  ret = () => ({ alias: "alice@example.com", amount_sats: 1000, network: "bitcoin", rail: "lightning", payment_uri: "lnbc10u1p0test", proof: { source: "signed_profile", identity_pubkey: WRONG_PIN, expires_at: now() + 120 } });
  await assert.rejects(() => adapter.prepare(base), noLeak);
  ret = () => ({ alias: "alice@example.com", amount_sats: 1000, network: "bitcoin", rail: "lightning", payment_uri: "lnbc10u1p0test", proof: { source: "signed_profile", identity_pubkey: ID_PIN, expires_at: now() + 59 } });
  await assert.rejects(() => adapter.prepare(base), noLeak);
  assert.equal(calls.freed, 3);
});

test("prepare Ark origin/mainnet rules and mismatched returned fields", async () => {
  let override = {};
  const { sdk } = makeSdk({
    onPrepare: () => ({
      alias: "alice@example.com", amount_sats: 1000, network: "signet", rail: "ark",
      payment_uri: "ark:test", proof: { source: "dnssec", dns_name: ALICE_DNS, expires_at: now() + 60 }, ...override,
    }),
  });
  const adapter = createWalletAdapter(sdk);
  const base = { rail: "ark", alias: "alice@example.com", amountSats: 1000, network: "signet", operatorPin: OP_COMP, aspOrigin: "https://asp.example.com" };
  assert.equal((await adapter.prepare(base)).rail, "ark");

  for (const bad of [
    { ...base, network: "mainnet" }, { ...base, aspOrigin: "http://asp.example.com" },
    { ...base, aspOrigin: "https://asp.example.com/path" }, { ...base, aspOrigin: "https://u:p@asp.example.com" },
  ]) {
    await assert.rejects(() => adapter.prepare(bad), noLeak);
  }
  for (const badRet of [
    { alias: "bob@example.com" }, { amount_sats: 999 }, { rail: "onchain" }, { network: "testnet" },
    { proof: { source: "signed_profile", expires_at: now() + 60 } },
    { proof: { source: "dnssec", dns_name: ALICE_DNS, expires_at: now() } },
    { proof: { source: "dnssec", expires_at: now() + 60 } },
    { proof: { source: "dnssec", dns_name: "bob.user._bitcoin-payment.example.com", expires_at: now() + 60 } },
  ]) {
    override = badRet;
    await assert.rejects(() => adapter.prepare(base), noLeak);
  }
});

test("blinkReader canonicalizes uppercase domain and rejects receiverPin without invoice pre-call", async () => {
  let fetchedUrl = null;
  const reader = blinkReader("Alice@BLINK.SV", (url) => {
    fetchedUrl = url;
    return { tag: "payRequest" };
  });
  const res = await reader();
  assert.equal(fetchedUrl, "https://blink.sv/.well-known/lnurlp/Alice");
  assert.deepEqual(res, { address: "Alice@blink.sv", metadata: { tag: "payRequest" } });

  let called = 0;
  const readMeta = () => { called += 1; return {}; };
  assert.throws(() => blinkReader("alice@blink.sv", readMeta, { receiverPin: RX_PIN }), noLeak);
  assert.equal(called, 0);
});

test("inspect normalizes lightning domain case and rejects receiverPin without invoice", async () => {
  let seen = null;
  const adapter = createWalletAdapter({
    inspect_wallet_receivers(raw) {
      seen = JSON.parse(raw);
      return JSON.stringify({
        network: "mainnet",
        amountSats: 1000,
        canPay: false,
        ownershipVerified: false,
        checks: { lightning: { amountAllowed: true, invoiceChecked: false, receiverPinned: false } },
      });
    },
    Bip353Resolver: class {},
    ChainResolver: class {},
  });

  const metadata = JSON.stringify([["text/identifier", "Alice@BLINK.SV"]]);
  await adapter.inspect({
    network: "mainnet",
    amountSats: 1000,
    lightning: () => ({ address: "Alice@BLINK.SV", metadata }),
  });
  assert.equal(seen.lightning.address, "Alice@blink.sv");
  assert.equal(seen.lightning.metadata, metadata);

  await assert.rejects(
    () => adapter.inspect({
      network: "mainnet",
      amountSats: 1000,
      lightning: () => ({ address: "alice@blink.sv", metadata, receiverPin: RX_PIN }),
    }),
    noLeak,
  );
});

const makeQuote = (overrides = {}) => ({
  rail: "lightning",
  network: "mainnet",
  recipient: "alice@example.com",
  amountSats: 1000,
  senderSupported: true,
  recipientSupported: true,
  ownershipCurrent: true,
  expiresAt: 1_700_000_120,
  feeMsat: 500,
  ...overrides,
});

test("chooseLowestFeePreview selects lowest fee across compatible rails with no URI and canPay:false", () => {
  const res = chooseLowestFeePreview({
    amountSats: 1000,
    recipient: "alice@example.com",
    network: "mainnet",
    nowSec: 1_700_000_000,
    quotes: [
      makeQuote({ rail: "onchain", feeMsat: 120_000, expiresAt: 1_700_000_600 }),
      makeQuote({ rail: "lightning", feeMsat: 1_500, expiresAt: 1_700_000_120 }),
      makeQuote({ rail: "ark", feeMsat: 200, expiresAt: 1_700_000_300 }),
    ],
  });

  assert.equal(res.status, "preview");
  assert.equal(res.canPay, false);
  assert.deepEqual(res.selected, { rail: "ark", feeMsat: 200, expiresAt: 1_700_000_300 });
  assert.deepEqual(res.candidates.map((c) => c.rail), ["ark", "lightning", "onchain"]);
  assert.equal("paymentUri" in res, false);
  assert.equal("payment_uri" in res, false);
  assert.equal("uri" in res, false);

  // Tie preserves input order; explicit 0 fee is allowed
  const zeroTie = chooseLowestFeePreview({
    amountSats: 1,
    recipient: "alice@example.com",
    network: "mainnet",
    nowSec: 1_700_000_000,
    quotes: [
      makeQuote({ rail: "ark", amountSats: 1, feeMsat: 0 }),
      makeQuote({ rail: "lightning", amountSats: 1, feeMsat: 0 }),
    ],
  });
  assert.equal(zeroTie.status, "preview");
  assert.equal(zeroTie.selected.rail, "ark");
  assert.equal(zeroTie.selected.feeMsat, 0);
});

test("chooseLowestFeePreview never routes unknown fee as free and enforces compatibility, ownership, expiry, and matching fields", () => {
  const base = {
    amountSats: 1000,
    recipient: "alice@example.com",
    network: "mainnet",
    nowSec: 1_700_000_000,
  };

  // Unknown fee (undefined / null) is skipped, never treated as 0
  const skipUnknown = chooseLowestFeePreview({
    ...base,
    quotes: [
      makeQuote({ rail: "ark", feeMsat: undefined }),
      makeQuote({ rail: "onchain", feeMsat: null }),
      makeQuote({ rail: "lightning", feeMsat: 2_000 }),
    ],
  });
  assert.equal(skipUnknown.status, "preview");
  assert.equal(skipUnknown.selected.rail, "lightning");

  // Every single eligibility requirement independently blocks routing
  const ineligibleCases = [
    makeQuote({ feeMsat: undefined }),
    makeQuote({ feeMsat: null }),
    makeQuote({ senderSupported: false }),
    makeQuote({ recipientSupported: false }),
    makeQuote({ ownershipCurrent: false }),
    makeQuote({ expiresAt: 1_700_000_000 }), // expired at exact boundary
    makeQuote({ expiresAt: 1_699_999_999 }), // expired in past
    makeQuote({ amountSats: 999 }),
    makeQuote({ recipient: "bob@example.com" }),
    makeQuote({ network: "signet" }),
  ];

  for (const quote of ineligibleCases) {
    const res = chooseLowestFeePreview({ ...base, quotes: [quote] });
    assert.equal(res.status, "no_route");
    assert.equal(res.canPay, false);
    assert.equal(res.selected, null);
    assert.deepEqual(res.candidates, []);
  }
});

test("chooseLowestFeePreview enforces min/max ONLY when supplied, optional fee cap, and requestedRail with no fallback", () => {
  const base = {
    amountSats: 1,
    recipient: "alice@example.com",
    network: "mainnet",
    nowSec: 1_700_000_000,
  };

  // No hardcoded minimum: 1 sat onchain succeeds when provider supplies no minAmountMsat
  const noMin = chooseLowestFeePreview({
    ...base,
    quotes: [makeQuote({ rail: "onchain", amountSats: 1, feeMsat: 500 })],
  });
  assert.equal(noMin.status, "preview");
  assert.equal(noMin.selected.rail, "onchain");

  // Enforced when supplied by protocol/provider
  assert.equal(
    chooseLowestFeePreview({
      ...base,
      quotes: [makeQuote({ rail: "onchain", amountSats: 1, feeMsat: 500, minAmountMsat: 1_001 })],
    }).status,
    "no_route",
  );
  assert.equal(
    chooseLowestFeePreview({
      ...base,
      quotes: [makeQuote({ rail: "lightning", amountSats: 1, feeMsat: 500, maxAmountMsat: 999 })],
    }).status,
    "no_route",
  );
  assert.equal(
    chooseLowestFeePreview({
      ...base,
      quotes: [makeQuote({ rail: "lightning", amountSats: 1, feeMsat: 500, minAmountMsat: 1_000, maxAmountMsat: 1_000 })],
    }).status,
    "preview",
  );

  // Optional maxFeeMsat cap
  const capped = chooseLowestFeePreview({
    ...base,
    amountSats: 1000,
    maxFeeMsat: 1_000,
    quotes: [
      makeQuote({ rail: "onchain", feeMsat: 1_001 }),
      makeQuote({ rail: "ark", feeMsat: 1_000 }),
    ],
  });
  assert.equal(capped.status, "preview");
  assert.equal(capped.selected.rail, "ark");

  const overCap = chooseLowestFeePreview({
    ...base,
    amountSats: 1000,
    maxFeeMsat: 999,
    quotes: [makeQuote({ rail: "ark", feeMsat: 1_000 })],
  });
  assert.equal(overCap.status, "no_route");

  // Requested rail has NO fallback even when another rail is valid and cheaper
  const noFallback = chooseLowestFeePreview({
    ...base,
    amountSats: 1000,
    requestedRail: "ark",
    quotes: [
      makeQuote({ rail: "lightning", feeMsat: 1 }),
      makeQuote({ rail: "ark", senderSupported: false, feeMsat: 10 }),
    ],
  });
  assert.equal(noFallback.status, "no_route");
  assert.equal(noFallback.requestedRail, "ark");
  assert.equal(noFallback.selected, null);
});

test("chooseLowestFeePreview rejects malformed inputs without leaking secrets", () => {
  const valid = {
    amountSats: 1000,
    recipient: "alice@example.com",
    network: "mainnet",
    nowSec: 1_700_000_000,
    quotes: [makeQuote()],
  };
  const sparse = [];
  sparse[1] = makeQuote();

  const badInputs = [
    null,
    { ...valid, extra: SECRET },
    { ...valid, amountSats: 0 },
    { ...valid, amountSats: 1.5 },
    { ...valid, recipient: " alice@example.com " },
    { ...valid, network: "bitcoin" },
    { ...valid, nowSec: -1 },
    { ...valid, maxFeeMsat: -1 },
    { ...valid, requestedRail: "bolt12" },
    { ...valid, quotes: "not-array" },
    { ...valid, quotes: sparse },
    { ...valid, quotes: [makeQuote({ paymentUri: "bitcoin:bc1qtest" })] },
    { ...valid, quotes: [makeQuote({ uri: "lnbc10u1test" })] },
    { ...valid, quotes: [makeQuote({ rail: "liquid" })] },
    { ...valid, quotes: [makeQuote({ feeMsat: -1 })] },
    { ...valid, quotes: [makeQuote({ feeMsat: 1.5 })] },
    { ...valid, quotes: [makeQuote({ feeMsat: Number.NaN })] },
    { ...valid, quotes: [makeQuote({ feeMsat: Number.POSITIVE_INFINITY })] },
    { ...valid, quotes: [makeQuote({ feeMsat: "0" })] },
    { ...valid, quotes: [makeQuote({ feeMsat: Number.MAX_SAFE_INTEGER + 1 })] },
    { ...valid, quotes: [makeQuote({ expiresAt: null })] },
    { ...valid, quotes: [makeQuote({ senderSupported: "yes" })] },
    { ...valid, quotes: [makeQuote({ minAmountMsat: 5_000, maxAmountMsat: 1_000 })] },
  ];

  for (const bad of badInputs) {
    assert.throws(() => chooseLowestFeePreview(bad), noLeak);
  }
});

test("inspectArkadeLnurlMetadata validates exact URL, strict callback, payRequest bounds, no invoice, no I/O, canPay:false", () => {
  const url = "https://arkade.money/lnurl/0123456789abcdef0123456789abcdef";
  const metadata = {
    tag: "payRequest",
    callback: `${url}/callback`,
    minSendable: 1_000,
    maxSendable: 100_000_000,
    metadata: '[["text/plain","Arkade"]]',
  };

  const origFetch = globalThis.fetch;
  let fetchCalls = 0;
  globalThis.fetch = () => {
    fetchCalls += 1;
    throw new Error("must not perform I/O");
  };

  try {
    const res = inspectArkadeLnurlMetadata({ url, metadata, amountSats: 1 });
    assert.equal(res.canPay, false);
    assert.equal(res.ownershipVerified, false);
    assert.equal(res.url, url);
    assert.equal(res.callback, metadata.callback);
    assert.equal(res.minSendableMsat, 1_000);
    assert.equal(res.maxSendableMsat, 100_000_000);
    assert.deepEqual(res.checks, {
      urlValid: true,
      callbackSameOrigin: true,
      payRequest: true,
      amountAllowed: true,
      invoiceChecked: false,
    });

    // Also supports JSON string metadata and exact upper bound
    const resStr = inspectArkadeLnurlMetadata({
      url,
      metadata: JSON.stringify(metadata),
      amountSats: 100_000,
    });
    assert.equal(resStr.canPay, false);
    assert.equal(resStr.checks.invoiceChecked, false);
    assert.equal(fetchCalls, 0);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("inspectArkadeLnurlMetadata rejects bad URLs, unsafe callbacks, bad bounds, invoices, and extra fields", () => {
  const validUrl = "https://arkade.money/lnurl/0123456789abcdef0123456789abcdef";
  const validMeta = {
    tag: "payRequest",
    callback: `${validUrl}/callback`,
    minSendable: 2_000,
    maxSendable: 10_000,
  };

  const badUrls = [
    "http://arkade.money/lnurl/0123456789abcdef0123456789abcdef",
    "https://ARKADE.MONEY/lnurl/0123456789abcdef0123456789abcdef",
    "https://arkade.money:443/lnurl/0123456789abcdef0123456789abcdef",
    "https://arkade.money/lnurl/0123456789ABCDEF0123456789abcdef",
    "https://arkade.money/lnurl/0123456789abcdef0123456789abcde",
    "https://arkade.money/lnurl/0123456789abcdef0123456789abcdef0",
    "https://arkade.money/lnurl/0123456789abcdef0123456789abcdef/",
    "https://arkade.money/lnurl/0123456789abcdef0123456789abcdef?a=1",
    "https://arkade.money/lnurl/0123456789abcdef0123456789abcdef#x",
    "https://evil.com/lnurl/0123456789abcdef0123456789abcdef",
  ];
  for (const url of badUrls) {
    assert.throws(() => inspectArkadeLnurlMetadata({ url, metadata: validMeta, amountSats: 5 }), noLeak);
  }

  const badCallbacks = [
    "http://arkade.money/lnurl/0123456789abcdef0123456789abcdef/callback",
    "https://evil.com/lnurl/0123456789abcdef0123456789abcdef/callback",
    "https://sub.arkade.money/lnurl/0123456789abcdef0123456789abcdef/callback",
    "https://arkade.money.evil.com/lnurl/0123456789abcdef0123456789abcdef/callback",
    "https://arkade.money:443/lnurl/0123456789abcdef0123456789abcdef/callback",
    "https://user:pass@arkade.money/lnurl/0123456789abcdef0123456789abcdef/callback",
    "https://arkade.money/",
    "https://arkade.money/lnurl/fedcba9876543210fedcba9876543210/callback",
    "https://arkade.money/lnurl/pay/0123456789abcdef0123456789abcdef",
    "https://arkade.money/lnurl/0123456789abcdef0123456789abcdef/other",
    "https://arkade.money/lnurl/0123456789abcdef0123456789abcdef/callback?foo=bar",
    "https://arkade.money/lnurl/0123456789abcdef0123456789abcdef/callback?",
    "https://arkade.money/lnurl/0123456789abcdef0123456789abcdef/callback#frag",
    "https://arkade.money/lnurl/0123456789abcdef0123456789abcdef/callback#",
    "https://arkade.money/lnurl/../evil",
    "https://arkade.money/lnurl/%2e%2e/evil",
    "https://arkade.money/lnurl//0123456789abcdef0123456789abcdef/callback",
    "https://arkade.money/lnurl\\0123456789abcdef0123456789abcdef/callback",
    "https://arkade.money/lnurl/0123456789abcdef0123456789abcdef/callback ",
  ];
  for (const callback of badCallbacks) {
    assert.throws(
      () => inspectArkadeLnurlMetadata({ url: validUrl, metadata: { ...validMeta, callback }, amountSats: 5 }),
      noLeak,
    );
  }

  const badMetas = [
    { ...validMeta, tag: "withdrawRequest" },
    { ...validMeta, minSendable: 0 },
    { ...validMeta, minSendable: 11_000, maxSendable: 10_000 },
    { ...validMeta, pr: "lnbc10u1test" },
    { ...validMeta, invoice: "lnbc10u1test" },
    { ...validMeta, bolt11: "lnbc10u1test" },
    { ...validMeta, paymentRequest: "lnbc10u1test" },
    { ...validMeta, payment_request: "lnbc10u1test" },
    "{not-json",
  ];
  for (const metadata of badMetas) {
    assert.throws(
      () => inspectArkadeLnurlMetadata({ url: validUrl, metadata, amountSats: 5 }),
      noLeak,
    );
  }

  // Out of bounds returns amountAllowed:false with canPay:false instead of throwing
  for (const amountSats of [1, 11]) {
    const outOfRange = inspectArkadeLnurlMetadata({ url: validUrl, metadata: validMeta, amountSats });
    assert.equal(outOfRange.canPay, false);
    assert.equal(outOfRange.ownershipVerified, false);
    assert.equal(outOfRange.amountSats, amountSats);
    assert.deepEqual(outOfRange.checks, {
      urlValid: true,
      callbackSameOrigin: true,
      payRequest: true,
      amountAllowed: false,
      invoiceChecked: false,
    });
  }

  // Extra input keys still throw
  assert.throws(() => inspectArkadeLnurlMetadata({ url: validUrl, metadata: validMeta, amountSats: 5, extra: SECRET }), noLeak);
});

import test from "node:test";
import assert from "node:assert/strict";
import { createWalletAdapter, arkadeReaders, blinkReader } from "./index.js";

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

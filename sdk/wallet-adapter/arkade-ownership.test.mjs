import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import {
  DEFAULT_ARKADE_OWNERSHIP_TTL_SECS,
  MAX_ARKADE_OWNERSHIP_TTL_SECS,
  createArkadeOwnershipAdapter,
} from "./arkade-ownership.js";

const ID_PIN = "02" + "11".repeat(32);
const OP_HEX = "aa".repeat(32);
const PROFILE_HASH = "cc".repeat(32);
const WALLET_XONLY = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
const SIG_BYTES = Uint8Array.from({ length: 64 }, (_, i) => (i + 7) & 0xff);
const SIG_HEX = Buffer.from(SIG_BYTES).toString("hex");
const ARK_ADDR = "ark1qqexamplemainnetaddress";
const BOARDING_ADDR = "bc1pexamplemainnetboarding";
const NOW = 1_750_000_000;
const SECRET = "xprv_secret_must_not_leak";
const noLeak = (e) => e instanceof Error && !e.message.includes(SECRET);

async function withMockedNow(initialSec, fn) {
  let currentSec = initialSec;
  const origNow = Date.now;
  Date.now = () => currentSec * 1000;
  try {
    return await fn({
      get: () => currentSec,
      set: (sec) => { currentSec = sec; },
      advance: (secs) => { currentSec += secs; },
    });
  } finally {
    Date.now = origNow;
  }
}

function challengeMessage(c) {
  return [
    "SatsPath Arkade Contract Ownership Proof v1", "version=1",
    `identity=${c.identity_pubkey}`, `method=${c.method_descriptor}`, `address=${c.address}`,
    `signer=${c.wallet_signer_pubkey}`, `operator=${c.operator_pubkey}`, `sequence=${c.sequence}`,
    `verified_at=${c.verified_at}`, `expires_at=${c.expires_at}`,
  ].join("\n");
}

function rehashChallenge(c) {
  c.message = challengeMessage(c);
  c.digest_hex = createHash("sha256").update(c.message, "utf8").digest("hex");
}

function makeSdk({ actualTtl, mutateChallenge, mutateVerification, prepareErr, attachErr } = {}) {
  const calls = { prepare: [], attach: [] };
  return {
    calls,
    sdk: {
      prepare_arkade_ownership_challenge(json) {
        if (prepareErr) throw prepareErr;
        const req = JSON.parse(json);
        if ("now" in req) throw new Error("unknown field `now`");
        calls.prepare.push(req);
        const requestedTtl = req.ttl_seconds ?? DEFAULT_ARKADE_OWNERSHIP_TTL_SECS;
        const ttl = actualTtl ?? requestedTtl;
        const verified_at = Math.floor(Date.now() / 1000);
        const out = {
          alias: req.expected_alias.toLowerCase(),
          identity_pubkey: req.expected_identity_pubkey.toLowerCase(),
          profile_hash: PROFILE_HASH,
          rail: req.rail,
          proof_type: req.rail === "ark" ? "ArkPubkeySignature" : "OnchainAddressSignature",
          address: req.wallet_address,
          method_descriptor: req.rail === "ark" ? `ark:02${"22".repeat(32)}` : `onchain:mainnet:${req.wallet_address}`,
          wallet_signer_pubkey: req.wallet_signer_pubkey,
          operator_pubkey: req.operator_pubkey,
          sequence: req.sequence,
          verified_at,
          expires_at: verified_at + ttl,
          message: "",
          digest_hex: "",
        };
        rehashChallenge(out);
        if (mutateChallenge) mutateChallenge(out);
        return JSON.stringify(out);
      },
      attach_arkade_ownership_proof(json) {
        if (attachErr) throw attachErr;
        const req = JSON.parse(json);
        if ("now" in req) throw new Error("unknown field `now`");
        calls.attach.push(req);
        const descriptor = req.rail === "ark" ? `ark:02${"22".repeat(32)}` : `onchain:mainnet:${req.wallet_address}`;
        const msg = challengeMessage({
          identity_pubkey: req.expected_identity_pubkey.toLowerCase(),
          method_descriptor: descriptor,
          address: req.wallet_address,
          wallet_signer_pubkey: req.wallet_signer_pubkey,
          operator_pubkey: req.operator_pubkey,
          sequence: req.sequence,
          verified_at: req.verified_at,
          expires_at: req.expires_at,
        });
        const out = {
          method_descriptor: descriptor,
          status: {
            status: "Verified",
            proof_type: req.rail === "ark" ? "ArkPubkeySignature" : "OnchainAddressSignature",
            verified_at: req.verified_at,
            expires_at: req.expires_at,
            proof: {
              proof: "ArkadeContractSignature",
              wallet_signer_pubkey: req.wallet_signer_pubkey,
              operator_pubkey: req.operator_pubkey,
              sequence: req.sequence,
              signature: req.signature,
              message: msg,
            },
          },
        };
        if (mutateVerification) mutateVerification(out);
        return JSON.stringify(out);
      },
    },
  };
}

function makeWallet({ xOnly = WALLET_XONLY, sig = SIG_BYTES, signErr } = {}) {
  const counts = { address: 0, boarding: 0, xOnly: 0, sign: 0, forbidden: 0 };
  const signed = [];
  return {
    counts,
    signed,
    wallet: {
      async getAddress() { counts.address += 1; return ARK_ADDR; },
      async getBoardingAddress() { counts.boarding += 1; return BOARDING_ADDR; },
      async send() { counts.forbidden += 1; throw new Error("must not spend"); },
      async exportPrivateKey() { counts.forbidden += 1; throw new Error("must not export key"); },
      identity: {
        async xOnlyPublicKey() { counts.xOnly += 1; return xOnly; },
        async signMessage(digest, type) {
          counts.sign += 1;
          if (signErr) throw signErr;
          signed.push({ digest, type });
          return sig;
        },
      },
    },
  };
}

test("proves Ark and boarding ownership with explicit consent, SHA-256 digest, and no spend/export", async () => {
  await withMockedNow(NOW, async (clock) => {
    for (const [rail, expectedAddr, expectedProofType] of [
      ["ark", ARK_ADDR, "ArkPubkeySignature"],
      ["onchain", BOARDING_ADDR, "OnchainAddressSignature"],
    ]) {
      clock.set(NOW);
      const { sdk, calls } = makeSdk();
      const { wallet, counts, signed } = makeWallet();
      let seenPrompt = null;
      const result = await createArkadeOwnershipAdapter(sdk).proveOwnership({
        signedProfile: { profile: { alias: "alice@example.com" }, signature: "00".repeat(64) },
        expectedAlias: "Alice@Example.com",
        expectedIdentityPubkey: ID_PIN,
        rail,
        wallet,
        operatorPubkey: OP_HEX,
        sequence: 144,
        ttlSeconds: 300,
        requestConsent: async (prompt) => {
          seenPrompt = prompt;
          clock.advance(5);
          return true;
        },
      });

      assert.equal("now" in calls.prepare[0], false);
      assert.equal("now" in calls.attach[0], false);
      assert.equal(seenPrompt.alias, "alice@example.com");
      assert.equal(seenPrompt.address, expectedAddr);
      assert.equal(seenPrompt.rail, rail);
      assert.equal(seenPrompt.verifiedAt, NOW);
      assert.equal(seenPrompt.expiresAt, NOW + 300);
      assert.equal(seenPrompt.ttlSeconds, 300);
      assert.ok(seenPrompt.message.startsWith("SatsPath Arkade Contract Ownership Proof v1\n"));
      assert.equal(counts.sign, 1);
      assert.equal(counts.forbidden, 0);
      assert.equal(signed[0].type, "schnorr");
      assert.ok(signed[0].digest instanceof Uint8Array && signed[0].digest.length === 32);
      assert.equal(
        Buffer.from(signed[0].digest).toString("hex"),
        createHash("sha256").update(seenPrompt.message, "utf8").digest("hex"),
      );
      assert.equal(calls.attach[0].expected_profile_hash, PROFILE_HASH);
      assert.equal(result.activated, false);
      assert.equal(result.canPay, false);
      assert.equal(result.verification.status.proof_type, expectedProofType);
      assert.equal(result.verification.status.proof.signature, SIG_HEX);
    }
  });
});

test("accepts shortened actual TTL in 1..requested and presents actual TTL in consent prompt", async () => {
  await withMockedNow(NOW, async () => {
    for (const actualTtl of [1, 120]) {
      const { sdk } = makeSdk({ actualTtl });
      const { wallet, counts } = makeWallet();
      let seenPrompt = null;
      const result = await createArkadeOwnershipAdapter(sdk).proveOwnership({
        signedProfile: { profile: { alias: "alice@example.com" } },
        expectedAlias: "alice@example.com",
        expectedIdentityPubkey: ID_PIN,
        rail: "ark",
        wallet,
        operatorPubkey: OP_HEX,
        sequence: 144,
        ttlSeconds: 300,
        requestConsent: async (prompt) => { seenPrompt = prompt; return true; },
      });

      assert.equal(counts.sign, 1);
      assert.equal(seenPrompt.ttlSeconds, actualTtl);
      assert.equal(seenPrompt.verifiedAt, NOW);
      assert.equal(seenPrompt.expiresAt, NOW + actualTtl);
      assert.equal(result.verification.status.expires_at, NOW + actualTtl);
    }
  });
});

test("denies signing without explicit true consent or on arbitrary/tampered challenges", async () => {
  await withMockedNow(NOW, async () => {
    const base = {
      signedProfile: { profile: {} }, expectedAlias: "alice@example.com",
      expectedIdentityPubkey: ID_PIN, rail: "ark", operatorPubkey: OP_HEX, sequence: 144, ttlSeconds: 120,
    };

    for (const consent of [undefined, () => false, () => "yes", () => { throw new Error(SECRET); }]) {
      const { sdk } = makeSdk();
      const { wallet, counts } = makeWallet();
      await assert.rejects(
        () => createArkadeOwnershipAdapter(sdk).proveOwnership({ ...base, wallet, requestConsent: consent }),
        noLeak,
      );
      assert.equal(counts.sign, 0);
    }

    for (const mutateChallenge of [
      (c) => { c.message = "Sign arbitrary network message"; c.digest_hex = createHash("sha256").update(c.message).digest("hex"); },
      (c) => { c.digest_hex = "ff".repeat(32); },
      (c) => { c.alias = "evil@example.com"; },
      (c) => { c.expires_at = c.verified_at + 121; rehashChallenge(c); },
      (c) => { c.expires_at = c.verified_at; rehashChallenge(c); },
      (c) => { c.expires_at = c.verified_at + MAX_ARKADE_OWNERSHIP_TTL_SECS + 1; rehashChallenge(c); },
      (c) => { c.verified_at = NOW + 1; c.expires_at = NOW + 121; rehashChallenge(c); },
      (c) => { c.verified_at = NOW - 61; c.expires_at = NOW + 59; rehashChallenge(c); },
      (c) => { c.verified_at = NOW - 30; c.expires_at = NOW; rehashChallenge(c); },
    ]) {
      const { sdk } = makeSdk({ mutateChallenge });
      const { wallet, counts } = makeWallet();
      await assert.rejects(
        () => createArkadeOwnershipAdapter(sdk).proveOwnership({ ...base, wallet, requestConsent: () => true }),
        noLeak,
      );
      assert.equal(counts.sign, 0);
    }
  });
});

test("rejects signing if challenge expires or clock moves behind verified_at during consent", async () => {
  await withMockedNow(NOW, async (clock) => {
    for (const delta of [60, 61, -1]) {
      clock.set(NOW);
      const { sdk } = makeSdk();
      const { wallet, counts } = makeWallet();
      await assert.rejects(
        () => createArkadeOwnershipAdapter(sdk).proveOwnership({
          signedProfile: { profile: {} },
          expectedAlias: "alice@example.com",
          expectedIdentityPubkey: ID_PIN,
          rail: "ark",
          wallet,
          operatorPubkey: OP_HEX,
          sequence: 144,
          ttlSeconds: 60,
          requestConsent: async () => {
            clock.advance(delta);
            return true;
          },
        }),
        noLeak,
      );
      assert.equal(counts.sign, 0);
    }
  });
});

test("enforces short TTL, rejects nowSec and unknown inputs, bad wallet bytes, and redacts errors", async () => {
  await withMockedNow(NOW, async () => {
    const { sdk } = makeSdk();
    const { wallet, counts } = makeWallet();
    const adapter = createArkadeOwnershipAdapter(sdk);
    const base = {
      signedProfile: { profile: {} }, expectedAlias: "alice@example.com",
      expectedIdentityPubkey: ID_PIN, rail: "ark", wallet, operatorPubkey: OP_HEX,
      sequence: 144, requestConsent: () => true,
    };

    await assert.rejects(() => adapter.proveOwnership({ ...base, nowSec: NOW }), noLeak);
    await assert.rejects(() => adapter.proveOwnership({ ...base, message: "arbitrary" }), noLeak);
    await assert.rejects(() => adapter.proveOwnership({ ...base, ttlSeconds: 0 }), noLeak);
    await assert.rejects(() => adapter.proveOwnership({ ...base, ttlSeconds: MAX_ARKADE_OWNERSHIP_TTL_SECS + 1 }), noLeak);
    assert.equal(counts.sign, 0);

    const badWallet = makeWallet({ xOnly: new Uint8Array(31) }).wallet;
    await assert.rejects(() => adapter.proveOwnership({ ...base, wallet: badWallet }), noLeak);

    const errWallet = makeWallet({ signErr: new Error(SECRET) }).wallet;
    await assert.rejects(() => adapter.proveOwnership({ ...base, wallet: errWallet }), noLeak);

    const badAttach = makeSdk({ mutateVerification: (v) => { v.status.proof.signature = "00".repeat(64); } }).sdk;
    await assert.rejects(() => createArkadeOwnershipAdapter(badAttach).proveOwnership(base), noLeak);
  });
});

test("rejects before requesting consent if challenge expires or clock moves back during digest", async () => {
  await withMockedNow(NOW, async (clock) => {
    const origDigest = globalThis.crypto.subtle.digest;
    for (const delta of [1, -1]) {
      clock.set(NOW);
      const { sdk } = makeSdk();
      const { wallet, counts } = makeWallet();
      let consentCalls = 0;
      globalThis.crypto.subtle.digest = async function (...args) {
        clock.advance(delta);
        return origDigest.apply(this, args);
      };
      try {
        await assert.rejects(
          () => createArkadeOwnershipAdapter(sdk).proveOwnership({
            signedProfile: { profile: {} },
            expectedAlias: "alice@example.com",
            expectedIdentityPubkey: ID_PIN,
            rail: "ark",
            wallet,
            operatorPubkey: OP_HEX,
            sequence: 144,
            ttlSeconds: 1,
            requestConsent: async () => {
              consentCalls += 1;
              return true;
            },
          }),
          noLeak,
        );
      } finally {
        globalThis.crypto.subtle.digest = origDigest;
      }
      assert.equal(consentCalls, 0);
      assert.equal(counts.sign, 0);
    }
  });
});

test("rejects without invoking either signer if wallet identity is replaced during consent", async () => {
  await withMockedNow(NOW, async () => {
    const { sdk } = makeSdk();
    const { wallet, counts } = makeWallet();
    const replacement = makeWallet({ xOnly: Uint8Array.from({ length: 32 }, (_, i) => i + 100) });
    await assert.rejects(
      () => createArkadeOwnershipAdapter(sdk).proveOwnership({
        signedProfile: { profile: {} },
        expectedAlias: "alice@example.com",
        expectedIdentityPubkey: ID_PIN,
        rail: "ark",
        wallet,
        operatorPubkey: OP_HEX,
        sequence: 144,
        ttlSeconds: 60,
        requestConsent: async () => {
          wallet.identity = replacement.wallet.identity;
          return true;
        },
      }),
      noLeak,
    );
    assert.equal(counts.sign, 0);
    assert.equal(replacement.counts.sign, 0);
  });
});

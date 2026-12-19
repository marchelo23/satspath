export const DEFAULT_ARKADE_OWNERSHIP_TTL_SECS = 300;
export const MAX_ARKADE_OWNERSHIP_TTL_SECS = 900;

const MAX_PREPARE_CLOCK_SKEW_SECS = 60;
const HEX_COMPRESSED = /^(02|03)[0-9a-f]{64}$/i;
const HEX_XONLY = /^[0-9a-f]{64}$/;
const ASCII_ALIAS = /^[\x21-\x7e]+$/;
const INPUT_KEYS = new Set(["signedProfile", "expectedAlias", "expectedIdentityPubkey", "rail", "wallet", "operatorPubkey", "sequence", "requestConsent", "ttlSeconds"]);
const CHALLENGE_KEYS = new Set(["alias", "identity_pubkey", "profile_hash", "rail", "proof_type", "address", "method_descriptor", "wallet_signer_pubkey", "operator_pubkey", "sequence", "verified_at", "expires_at", "message", "digest_hex"]);
const VERIFY_KEYS = new Set(["method_descriptor", "status"]);
const STATUS_KEYS = new Set(["status", "proof_type", "verified_at", "expires_at", "proof"]);
const PROOF_KEYS = new Set(["proof", "wallet_signer_pubkey", "operator_pubkey", "sequence", "signature", "message"]);

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const hasOnly = (o, keys) => Object.keys(o).every((k) => keys.has(k));
const isPosInt = (n) => typeof n === "number" && Number.isSafeInteger(n) && n > 0;
const isCleanStr = (s) => typeof s === "string" && s.length > 0 && s.trim() === s && !/[\x00-\x1f\x7f]/.test(s);
const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const currentNowSec = () => Math.floor(Date.now() / 1000);
const fail = (stage) => { throw new Error(`SatsPath arkade ownership error (${stage})`); };
const expectedMsg = (c) => `SatsPath Arkade Contract Ownership Proof v1\nversion=1\nidentity=${c.identity_pubkey}\nmethod=${c.method_descriptor}\naddress=${c.address}\nsigner=${c.wallet_signer_pubkey}\noperator=${c.operator_pubkey}\nsequence=${c.sequence}\nverified_at=${c.verified_at}\nexpires_at=${c.expires_at}`;

export function createArkadeOwnershipAdapter(sdk) {
  if (!isObj(sdk) || typeof sdk.prepare_arkade_ownership_challenge !== "function" || typeof sdk.attach_arkade_ownership_proof !== "function") fail("init");
  const prepareFn = sdk.prepare_arkade_ownership_challenge.bind(sdk);
  const attachFn = sdk.attach_arkade_ownership_proof.bind(sdk);

  async function proveOwnership(opts) {
    if (!isObj(opts) || !hasOnly(opts, INPUT_KEYS)) fail("input");
    const { signedProfile, expectedAlias, expectedIdentityPubkey, rail, wallet, operatorPubkey, sequence, requestConsent, ttlSeconds } = opts;
    const ttl = ttlSeconds === undefined ? DEFAULT_ARKADE_OWNERSHIP_TTL_SECS : ttlSeconds;
    const addrReader = rail === "ark" ? wallet?.getAddress : rail === "onchain" ? wallet?.getBoardingAddress : null;
    const identity = wallet?.identity;
    if (
      !isObj(signedProfile) || !isCleanStr(expectedAlias) || !ASCII_ALIAS.test(expectedAlias) ||
      typeof expectedIdentityPubkey !== "string" || !HEX_COMPRESSED.test(expectedIdentityPubkey) ||
      typeof operatorPubkey !== "string" || !HEX_XONLY.test(operatorPubkey) ||
      !isPosInt(sequence) || sequence > 0xffff_ffff || typeof requestConsent !== "function" ||
      !isPosInt(ttl) || ttl > MAX_ARKADE_OWNERSHIP_TTL_SECS ||
      !isObj(wallet) || !isObj(identity) || typeof addrReader !== "function" ||
      typeof identity.xOnlyPublicKey !== "function" || typeof identity.signMessage !== "function"
    ) fail("input");

    let walletAddress, walletSignerPubkey;
    try {
      walletAddress = await addrReader.call(wallet);
      const xOnly = await identity.xOnlyPublicKey();
      if (!isCleanStr(walletAddress) || !(xOnly instanceof Uint8Array) || xOnly.length !== 32) fail("wallet");
      walletSignerPubkey = toHex(xOnly);
    } catch { fail("wallet"); }

    const beforePrepare = currentNowSec();
    let ch;
    try {
      ch = JSON.parse(prepareFn(JSON.stringify({
        signed_profile: signedProfile, expected_alias: expectedAlias, expected_identity_pubkey: expectedIdentityPubkey,
        rail, wallet_address: walletAddress, wallet_signer_pubkey: walletSignerPubkey,
        operator_pubkey: operatorPubkey, sequence, ttl_seconds: ttl,
      })));
    } catch { fail("prepare"); }
    const afterPrepare = currentNowSec();

    const expectedType = rail === "ark" ? "ArkPubkeySignature" : "OnchainAddressSignature";
    const actualTtl =
      isObj(ch) && isPosInt(ch.verified_at) && isPosInt(ch.expires_at)
        ? ch.expires_at - ch.verified_at
        : 0;
    if (
      !isObj(ch) || !hasOnly(ch, CHALLENGE_KEYS) ||
      !isPosInt(beforePrepare) || !isPosInt(afterPrepare) ||
      ch.alias !== expectedAlias.toLowerCase() ||
      typeof ch.identity_pubkey !== "string" || ch.identity_pubkey.toLowerCase() !== expectedIdentityPubkey.toLowerCase() ||
      typeof ch.profile_hash !== "string" || !HEX_XONLY.test(ch.profile_hash) ||
      ch.rail !== rail || ch.proof_type !== expectedType || ch.address !== walletAddress || !isCleanStr(ch.method_descriptor) ||
      (rail === "ark" ? !ch.method_descriptor.startsWith("ark:") : ch.method_descriptor !== `onchain:mainnet:${walletAddress}`) ||
      ch.wallet_signer_pubkey !== walletSignerPubkey || ch.operator_pubkey !== operatorPubkey || ch.sequence !== sequence ||
      !isPosInt(ch.verified_at) || !isPosInt(ch.expires_at) ||
      !isPosInt(actualTtl) || actualTtl > ttl ||
      ch.verified_at > afterPrepare || beforePrepare - ch.verified_at > MAX_PREPARE_CLOCK_SKEW_SECS ||
      ch.expires_at <= afterPrepare ||
      typeof ch.digest_hex !== "string" || !HEX_XONLY.test(ch.digest_hex) ||
      ch.message !== expectedMsg(ch)
    ) fail("challenge");

    let digestBytes;
    try {
      digestBytes = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(ch.message)));
    } catch { fail("digest"); }
    if (digestBytes.length !== 32 || toHex(digestBytes) !== ch.digest_hex) fail("digest");

    const beforeConsent = currentNowSec();
    if (!isPosInt(beforeConsent) || ch.verified_at > beforeConsent || beforeConsent >= ch.expires_at) fail("challenge");

    let approved;
    try {
      approved = await requestConsent(Object.freeze({
        alias: ch.alias, address: ch.address, rail: ch.rail, message: ch.message,
        identityPubkey: ch.identity_pubkey, walletSignerPubkey, operatorPubkey, sequence,
        verifiedAt: ch.verified_at, expiresAt: ch.expires_at, ttlSeconds: actualTtl,
      }));
    } catch { fail("consent"); }
    if (approved !== true) fail("consent");

    const beforeSign = currentNowSec();
    if (!isPosInt(beforeSign) || ch.verified_at > beforeSign || beforeSign >= ch.expires_at) fail("challenge");

    let signature;
    try {
      if (wallet.identity !== identity) fail("sign");
      const sigBytes = await identity.signMessage(new Uint8Array(digestBytes), "schnorr");
      if (!(sigBytes instanceof Uint8Array) || sigBytes.length !== 64) fail("sign");
      signature = toHex(sigBytes);
    } catch { fail("sign"); }

    let verification;
    try {
      verification = JSON.parse(attachFn(JSON.stringify({
        signed_profile: signedProfile, expected_alias: expectedAlias, expected_identity_pubkey: expectedIdentityPubkey,
        expected_profile_hash: ch.profile_hash, rail, wallet_address: walletAddress,
        wallet_signer_pubkey: walletSignerPubkey, operator_pubkey: operatorPubkey, sequence,
        verified_at: ch.verified_at, expires_at: ch.expires_at, signature,
      })));
    } catch { fail("attach"); }

    const st = verification?.status, pr = st?.proof;
    if (
      !isObj(verification) || !hasOnly(verification, VERIFY_KEYS) || verification.method_descriptor !== ch.method_descriptor ||
      !isObj(st) || !hasOnly(st, STATUS_KEYS) || st.status !== "Verified" || st.proof_type !== expectedType ||
      st.verified_at !== ch.verified_at || st.expires_at !== ch.expires_at || !isObj(pr) || !hasOnly(pr, PROOF_KEYS) ||
      pr.proof !== "ArkadeContractSignature" || pr.wallet_signer_pubkey !== walletSignerPubkey ||
      pr.operator_pubkey !== operatorPubkey || pr.sequence !== sequence || pr.signature !== signature || pr.message !== ch.message
    ) fail("verify");

    return Object.freeze({
      alias: ch.alias, address: ch.address, rail: ch.rail, profileHash: ch.profile_hash,
      verification: Object.freeze({ method_descriptor: verification.method_descriptor, status: Object.freeze({ ...st, proof: Object.freeze({ ...pr }) }) }),
      activated: false, canPay: false,
    });
  }

  return Object.freeze({ proveOwnership });
}

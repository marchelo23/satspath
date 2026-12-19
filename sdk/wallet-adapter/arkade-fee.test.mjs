import test from 'node:test';
import assert from 'node:assert/strict';
import { previewArkadeFee } from './index.js';

const sample = () => ({
  network: 'mainnet',
  mode: 'preview_only',
  payable: false,
  rail: 'ark',
  fallback_used: false,
  amount_sats: 10000,
  proofs: {
    recipient_profile_signature_verified: true,
    recipient_identity_pin_verified: true,
    recipient_sequence_verified: true,
    recipient_not_revoked: true,
    recipient_not_expired: true,
    sender_local_profile_verified: true,
    asp_operator_pin_verified: true,
    asp_live_discovery_verified: true,
    asp_sdk_bounds_verified: true,
  },
  ark: { amount_within_sdk_bounds: true, operator_xonly: 'a'.repeat(64) },
  recipient: { ark_pubkey: '02' + 'b'.repeat(64), expires_at: 4102444800 },
});

const stubSdk = (quoteRes) => ({
  ArkAddress: class {
    encode() { return 'ark1stub'; }
  },
  arkRail: () => ({ id: 'ark' }),
  PaymentRouter: class {
    use() { return this; }
    async send() { throw new Error('send forbidden'); }
    async options() {
      return [{
        railId: 'ark',
        quote: async () => quoteRes,
        send: async () => { throw new Error('send forbidden'); },
      }];
    }
  },
});

test('success quote-only without pay', async () => {
  const sdk = stubSdk({ railId: 'ark', amount: 10000, fee: 250, total: 10250 });
  const res = await previewArkadeFee(sdk, sample(), 500);
  assert.deepEqual(res, {
    amountSats: 10000,
    feeSats: 250,
    totalSats: 10250,
    withinCap: true,
    source: 'arkade-sdk-estimate',
    canPay: false,
  });
  assert.equal(Object.isFrozen(res), true);
});

test('overcap sets withinCap false', async () => {
  const sdk = stubSdk({ railId: 'ark', amount: 10000, fee: 600, total: 10600 });
  const res = await previewArkadeFee(sdk, sample(), 500);
  assert.equal(res.withinCap, false);
  assert.equal(res.canPay, false);
});

test('quote mismatch throws', async () => {
  const sdk = stubSdk({ railId: 'ark', amount: 9999, fee: 100, total: 10099 });
  await assert.rejects(() => previewArkadeFee(sdk, sample(), 500), /quote mismatch/);
});

test('invalid fee throws', async () => {
  const sdk = stubSdk({ railId: 'ark', amount: 10000, fee: -1, total: 9999 });
  await assert.rejects(() => previewArkadeFee(sdk, sample(), 500), /invalid quote fee/);
});

test('missing proof throws', async () => {
  const p = sample();
  delete p.proofs.recipient_not_expired;
  const sdk = stubSdk({ railId: 'ark', amount: 10000, fee: 100, total: 10100 });
  await assert.rejects(() => previewArkadeFee(sdk, p, 500), /unverified proofs/);
});

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const pkgDir = path.resolve(process.argv[2] ?? 'pkg/release');
const ONCHAIN_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const ARK_ADDR = 'ark1qzpq904am6clw3pgqwyh4p02708fy4xs0hcpwt7rwfdttuxsjameetl3ujgrw8089sl27rtp79aqcl0xspkahwnm4teg5lmhe47pxulw9m6rn8';
const OP_PUBKEY = '028202bebddeb1f7442803897a85eaf3ce9254d07df0172fc3725ab5f0d097779c';
const WRONG_OP_PUBKEY = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const BLINK_META = '[["text/plain","Public test receiver"],["text/identifier","alice@blink.sv"]]';
const META_URL = 'https://blink.sv/.well-known/lnurlp/alice';
const CALLBACK_URL = 'https://lnurl.blink.sv/lnurlp/blink.sv/alice/invoice';

const pkgJson = JSON.parse(await readFile(path.join(pkgDir, 'package.json'), 'utf8'));
assert.ok(pkgJson.exports?.['./wallet'], 'package.json must export ./wallet');
const walletExport = typeof pkgJson.exports['./wallet'] === 'string'
  ? pkgJson.exports['./wallet']
  : pkgJson.exports['./wallet'].import ?? pkgJson.exports['./wallet'].default;
assert.equal(path.normalize(walletExport), path.normalize('./wallet/index.js'));

const sdk = await import(pathToFileURL(path.join(pkgDir, 'signed-profile/satspath_wasm.js')).href);
const { createWalletAdapter, arkadeReaders, blinkReader } = await import(
  pathToFileURL(path.join(pkgDir, 'wallet/index.js')).href
);
await sdk.default({ module_or_path: await readFile(path.join(pkgDir, 'signed-profile/satspath_wasm_bg.wasm')) });

const makeArkdInfo = (network = 'bitcoin', signerPubkey = OP_PUBKEY) => ({
  signerPubkey, network, sessionDuration: '10', unilateralExitDelay: '512', dust: '546',
  fees: { intentFee: { offchainInput: '0', offchainOutput: 'amount * 0.001', onchainInput: '250', onchainOutput: '350' }, txFeeRate: '1.5' },
});
const makeLnMeta = (callback = CALLBACK_URL) => ({
  tag: 'payRequest', callback, minSendable: 1_000, maxSendable: 100_000_000, metadata: BLINK_META,
});
const mockWallet = { getBoardingAddress: async () => ONCHAIN_ADDR, getAddress: async () => ARK_ADDR };
const readMetadata = (callback = CALLBACK_URL) => async (url) => {
  assert.equal(String(url), META_URL);
  const body = makeLnMeta(callback);
  assert.equal(body.tag, 'payRequest');
  assert.ok(body.metadata.includes('["text/identifier","alice@blink.sv"]'));
  return body;
};

const adapter = createWalletAdapter(sdk);
const res = await adapter.inspect({
  network: 'mainnet', amountSats: 1000,
  ...arkadeReaders(mockWallet, async () => makeArkdInfo()),
  lightning: blinkReader('alice@blink.sv', readMetadata()),
});

assert.deepEqual(res, {
  network: 'mainnet', amountSats: 1000, canPay: false, ownershipVerified: false,
  checks: {
    onchain: { addressValid: true },
    ark: { operatorMatches: true, operatorPinned: false, amountAllowed: true },
    lightning: { amountAllowed: true, invoiceChecked: false, receiverPinned: false },
  },
});

await assert.rejects(() => adapter.inspect({
  network: 'mainnet', amountSats: 1000,
  ...arkadeReaders(mockWallet, async () => makeArkdInfo('bitcoin', WRONG_OP_PUBKEY)),
  lightning: blinkReader('alice@blink.sv', readMetadata()),
}));
await assert.rejects(() => adapter.inspect({
  network: 'mainnet', amountSats: 1000,
  ...arkadeReaders(mockWallet, async () => makeArkdInfo()),
  lightning: blinkReader('alice@blink.sv', readMetadata('http://insecure.example/callback')),
}));
await assert.rejects(() => adapter.inspect({
  network: 'testnet', amountSats: 1000,
  ...arkadeReaders(mockWallet, async () => makeArkdInfo('bitcoin')),
  lightning: blinkReader('alice@blink.sv', readMetadata()),
}));

// Seed a real WASM resolver with a signed fixture so prepare stays offline.
const fixture = JSON.parse(await readFile(
  new URL('../../satspath-conformance/vectors/sdk-signed-onchain.json', import.meta.url), 'utf8',
));
class FixtureResolver extends sdk.ChainResolver {
  constructor() {
    super();
    this.local_registry.add_profile(JSON.stringify(fixture));
  }
}
const local = createWalletAdapter({ ...sdk, ChainResolver: FixtureResolver });
const request = {
  alias: fixture.profile.alias, network: 'regtest', amountSats: 1, rail: 'onchain',
  identityPin: fixture.profile.identity_pubkey,
};
const handoff = await local.prepare(request);
assert.equal(handoff.payment_uri, 'bitcoin:' + fixture.profile.methods[0].address + '?amount=0.00000001');
await assert.rejects(() => local.prepare({ ...request, network: 'mainnet' }));

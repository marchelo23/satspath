import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import test, { after } from 'node:test';
import ts from 'typescript';

// Load the actual worker under the Node version used in CI.
const directory = await mkdtemp(join(fileURLToPath(new URL('.', import.meta.url)), '.compiled-'));
after(() => rm(directory, { recursive: true, force: true }));
const source = await readFile(new URL('../src/index.ts', import.meta.url), 'utf8');
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2021 },
});
const compiled = join(directory, 'index.mjs');
await writeFile(compiled, outputText);
const { default: app } = await import(pathToFileURL(compiled).href);

const offer = 'lno1qqqq';
const url = `https://proxy.example.test/invoice?offer=${offer}&amount_msats=1500`;
const bindings = {
  CLN_REST_ORIGIN: 'https://cln.example.test',
  CLN_FETCHINVOICE_RUNE: 'only-a-test-rune',
};

test('returns unavailable without a configured node, including old client paths', async () => {
  for (const route of [url, url.replace('/invoice', '/resolve/invoice'),
    `https://proxy.example.test/resolve/${offer}?amount=2`]) {
    const response = await app.request(route);
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { error: 'backend_unavailable' });
  }
});

test('rejects malformed or ambiguous amounts before making a node request', async (t) => {
  const fetch = t.mock.method(globalThis, 'fetch', () => assert.fail('must not contact the node'));
  for (const value of ['0', '-1', '1.2', '2e3', '2100000000000000001', '1500&amount_msats=1700']) {
    const response = await app.request(url.replace('1500', value), {}, bindings);
    assert.equal(response.status, 400);
    assert.deepEqual(await response.json(), { error: 'invalid_amount' });
  }
  assert.equal(fetch.mock.callCount(), 0);
});

test('forwards exact millisatoshis with the restricted rune and returns the BOLT12 envelope', async (t) => {
  t.mock.method(globalThis, 'fetch', async (target, request) => {
    assert.equal(target.href, 'https://cln.example.test/v1/fetchinvoice');
    assert.equal(request.method, 'POST');
    assert.equal(request.redirect, 'error');
    assert.equal(request.headers.Rune, bindings.CLN_FETCHINVOICE_RUNE);
    assert.deepEqual(JSON.parse(request.body), {
      offer, amount_msat: '2100000000000000000msat', timeout: 7,
    });
    // This is a transport-shape fixture. The SDK performs the cryptographic checks.
    return Response.json({ invoice: 'lni1qqqq', changes: {} });
  });

  const response = await app.request(url.replace('1500', '2100000000000000000'), {}, bindings);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { invoice: 'lni1qqqq' });
});

test('normalizes uppercase and continued offers and rejects mixed case', async (t) => {
  const fetch = t.mock.method(globalThis, 'fetch', async (_target, request) => {
    assert.equal(JSON.parse(request.body).offer, offer);
    return Response.json({ invoice: 'lni1qqqq' });
  });
  const route = new URL(url);
  route.searchParams.set('offer', ' LNO1QQ+\n QQ ');
  assert.equal((await app.request(route.href, {}, bindings)).status, 200);

  for (const invalid of ['lno1QQqq', 'lno1qq+ ', 'lno+1qqqq', 'lno1+qqqq', 'lno1qq++qq']) {
    route.searchParams.set('offer', invalid);
    const response = await app.request(route.href, {}, bindings);
    assert.equal(response.status, 400);
    assert.deepEqual(await response.json(), { error: 'invalid_offer' });
  }
  assert.equal(fetch.mock.callCount(), 1);
});

test('rejects BOLT11 placeholders, malformed JSON and oversized node responses', async (t) => {
  const responses = [
    Response.json({ invoice: 'lnbc1dummy_invoice_resolved_from_bolt12_offer' }),
    new Response('{'),
    Response.json({ invoice: `lni1${'q'.repeat(51 * 1024)}` }),
  ];
  t.mock.method(globalThis, 'fetch', async () => responses.shift());
  for (let index = 0; index < 3; index += 1) {
    const response = await app.request(url, {}, bindings);
    assert.equal(response.status, 502);
    assert.deepEqual(await response.json(), { error: 'invalid_backend_response' });
  }
});

test('rejects a non-HTTPS backend origin without forwarding a rune', async (t) => {
  const fetch = t.mock.method(globalThis, 'fetch', () => assert.fail('must not contact the node'));
  const response = await app.request(url, {}, { ...bindings, CLN_REST_ORIGIN: 'http://cln.example.test' });
  assert.equal(response.status, 503);
  assert.equal(fetch.mock.callCount(), 0);
});

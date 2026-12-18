import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createDashboardClient, requiresAuthentication } from '../src/dashboard-auth.mjs';

const adminToken = 'a'.repeat(64);
const origin = 'http://127.0.0.1:9737';
const ownerMutations = [
  ['POST', '/v1/send'], ['GET', '/v1/invites'], ['GET', '/v1/invites/notifications'],
  ['POST', '/v1/claim'],
  ['POST', '/v1/payment-request/prepare'], ['POST', '/v1/payment-request/compare'],
  ['POST', '/v1/payment-request/confirm'],
  ['POST', '/v1/profile/challenge'], ['POST', '/v1/profile/verify'],
  ['POST', '/v1/onboarding/challenge'], ['POST', '/v1/onboarding/verify'],
  ['POST', '/v1/profile/methods/proof'],
  ['PUT', '/v1/profile'], ['POST', '/v1/profile/methods'],
  ['POST', '/v1/claimed/profile/methods'], ['POST', '/v1/claimed/profile/methods/proof'],
  ['POST', '/v1/profile/rotate-key'], ['POST', '/v1/broadcast'],
  ['POST', '/v1/p2p/resolve'], ['POST', '/v1/invites/notifications/id/read'],
];

test('one unlock authenticates all owner mutations but no public requests', async () => {
  const calls = [];
  const client = createDashboardClient({ origin, fetchImpl: async (url, options) => {
    calls.push({ url, options }); return { ok: true, status: 200 };
  }});
  await client.unlock(adminToken);
  assert.equal(calls[0].options.headers.get('authorization'), `Bearer ${adminToken}`);
  for (const [method, path] of ownerMutations) {
    await client.request(path, { method });
    assert.equal(calls.at(-1).options.headers.get('authorization'), `Bearer ${adminToken}`);
  }
  for (const path of ['/health', '/v1/control', '/v1/transparency/status', '/v1/claim?invite_id=id']) {
    await client.request(path);
    assert.equal(calls.at(-1).options.headers.has('authorization'), false);
  }
  for (const path of ['/v1/receive', '/v1/payment-request', '/v1/dns/resolve', '/v1/transparency/verify/inclusion', '/v1/transparency/verify/catena', '/v1/profile/recover', '/v2/resolve']) {
    await client.request(path, { method: 'POST' });
    assert.equal(calls.at(-1).options.headers.has('authorization'), false);
  }
  assert.equal(requiresAuthentication('POST', '/v1/future-owner-action'), true);
});

test('expired registration and claim challenges request a fresh authorization', async () => {
  const html = await readFile(new URL('../src/index.html', import.meta.url), 'utf8');
  for (const [name, button, responseVariable] of [
    ['pendingDomainRegistration', 'p-save', 'response'],
    ['pendingDomainClaim', 'c-claim-go', 'r'],
  ]) {
    const handler = html.match(new RegExp(`\\$\\("${button}"\\)\\.addEventListener\\("click", async \\(\\) => \\{([\\s\\S]*?)\\n  \\}\\);`));
    assert.ok(handler, `${button} handler exists`);
    const source = handler[1];
    const candidateDeclaration = source.match(/const challengeRequest = ([^;]+);/);
    assert.ok(candidateDeclaration);
    assert.ok(source.includes('const candidate = JSON.stringify(challengeRequest)'));
    const setup = 'const hasMethods = ' + source.match(/const hasMethods = ([^;]+);/)[1] +
      '; const challengeRequest = ' + candidateDeclaration[1] + '; ';
    const methods = { onchain_address: 'independent-destination' };
    const payload = { lightning_address: 'registration@example.com' };
    const expectedMethods = button === 'p-save' ? payload : methods;
    const candidateObject = new Function('alias', 'payload', 'methods', 'invite_id', `${setup} return challengeRequest;`);
    assert.deepEqual(candidateObject('alice@example.com', payload, methods, 'invite-1').methods, expectedMethods,
      `${button} binds the receive methods into the candidate`);
    const declaration = source.match(new RegExp(`const verifying = ${name}([\\s\\S]*?);`));
    assert.ok(declaration, name);
    const check = new Function(name, 'candidate', 'Date', `return Boolean(${name}${declaration[1]});`);
    const clock = { now: () => 200_000 };
    assert.equal(check(null, 'unchanged', clock), false);
    assert.equal(check({ candidate: 'unchanged', expires_at: 199 }, 'unchanged', clock), false);
    assert.equal(check({ candidate: 'unchanged', expires_at: 200 }, 'unchanged', clock), false);
    assert.equal(check({ candidate: 'unchanged', expires_at: 201 }, 'unchanged', clock), true);
    assert.equal(check({ candidate: 'changed', expires_at: 201 }, 'unchanged', clock), false);
    const responseJson = source.match(new RegExp(`const (\\w+) = await ${responseVariable}\\.json\\(\\);`));
    assert.ok(responseJson, `${button} reads its own response JSON`);
    assert.match(source, new RegExp(`${name} = \\{candidate, challenge_id: ${responseJson[1]}\\.challenge_id, expires_at:`));
    const request = source.match(new RegExp(`const ${responseVariable} = await apiFetch\\((verifying \\? [^,]+), \\{([\\s\\S]*?)\\n\\s*\\}\\);`));
    assert.ok(request, `${button} uses its own ${responseVariable} request`);
    assert.match(request[2], /\bmethod:\s*["']POST["']/, `${button} sends onboarding requests with POST`);
    const endpoint = new Function('verifying', `return ${request[1]};`);
    assert.equal(endpoint(true), '/v1/onboarding/verify', `${button} verifies a current challenge`);
    assert.equal(endpoint(false), '/v1/onboarding/challenge', `${button} creates a fresh challenge`);
    const bodyVariable = button === 'p-save' ? 'requestBody' : 'body';
    assert.match(request[2], new RegExp(`body: JSON\\.stringify\\(${bodyVariable}\\)`));
    const bodyDeclaration = source.match(new RegExp(`const ${bodyVariable} = (verifying[\\s\\S]*?);`));
    assert.ok(bodyDeclaration, `${button} constructs the selected request body`);
    const body = new Function('verifying', 'alias', name, 'payload', 'methods', 'invite_id', `${setup} return (${bodyDeclaration[1]});`);
    const empty = { lightning_address: undefined, onchain_address: undefined };
    assert.deepEqual(body(false, 'alice@example.com', null, empty, empty, 'invite-1'),
      { ...(button === 'c-claim-go' ? { invite_id: 'invite-1' } : {}), alias: 'alice@example.com' });
    const pending = { challenge_id: `${button}-server-challenge` };
    assert.deepEqual(body(true, 'alice@example.com', pending, payload, methods, 'invite-1'),
      { alias: 'alice@example.com', challenge_id: pending.challenge_id }, `${button} verifies the stored challenge`);
    assert.deepEqual(body(false, 'alice@example.com', pending, payload, methods, 'invite-1'),
      { ...(button === 'c-claim-go' ? { invite_id: 'invite-1' } : {}), alias: 'alice@example.com', methods: expectedMethods },
      `${button} creates a challenge bound to the receive methods`);
    assert.match(source, /Reloading clears the dashboard's pending challenge/);
  }
});

test('lock and 401 remove authorization; public access remains usable', async () => {
  let status = 200;
  const client = createDashboardClient({ origin, fetchImpl: async () => ({ ok: status === 200, status }) });
  await assert.rejects(client.request('/v1/profile', { method: 'PUT' }), /Unlock/);
  await client.request('/health');
  await client.unlock(adminToken);
  status = 401;
  await assert.rejects(client.request('/v1/profile', { method: 'PUT' }), /authorization/);
  status = 200;
  await assert.rejects(client.request('/v1/profile', { method: 'PUT' }), /Unlock/);
  await client.unlock(adminToken);
  client.lock();
  await assert.rejects(client.request('/v1/profile', { method: 'PUT' }), /Unlock/);
});

test('no off-origin credentials, insecure remote sign-in, or redirect forwarding', async () => {
  let seen;
  const client = createDashboardClient({ origin, fetchImpl: async (_, options) => { seen = options; return { ok: true, status: 200 }; } });
  await client.unlock(adminToken);
  await assert.rejects(client.request('https://example.com/v1/profile', { method: 'PUT' }), /origin/);
  await assert.rejects(client.request('//example.com/health'), /origin/);
  await assert.rejects(client.request('/health', { headers: { Authorization: `Bearer ${adminToken}` } }), /managed/);
  await client.request('/v1/profile', { method: 'PUT', redirect: 'follow', credentials: 'include', mode: 'cors' });
  assert.equal(seen.redirect, 'error');
  assert.equal(seen.credentials, 'omit');
  assert.equal(seen.mode, 'same-origin');
  const remote = createDashboardClient({ origin: 'http://192.0.2.1:9737', fetchImpl: async () => ({ ok: true, status: 200 }) });
  await assert.rejects(remote.unlock(adminToken), /HTTPS/);
  await remote.request('/health');
  for (const address of ['https://example.com', 'http://localhost:9737', 'http://[::1]:9737']) {
    await createDashboardClient({ origin: address, fetchImpl: async () => ({ ok: true, status: 200 }) }).unlock(adminToken);
  }
});

test('sign-in failure never surfaces the token or transport exception', async () => {
  const client = createDashboardClient({ origin, fetchImpl: async () => { throw new Error(adminToken); } });
  await assert.rejects(client.unlock(adminToken), error => !error.message.includes(adminToken));
  await assert.rejects(client.request('/v1/broadcast', { method: 'POST' }), /Unlock/);
});

test('navigation or lock during sign-in cannot resurrect the token', async () => {
  let complete;
  const client = createDashboardClient({ origin, fetchImpl: () => new Promise(resolve => { complete = resolve; }) });
  const unlocking = client.unlock(adminToken);
  client.lock();
  complete({ ok: true, status: 200 });
  await assert.rejects(unlocking, /sign-in failed/);
  await assert.rejects(client.request('/v1/broadcast', { method: 'POST' }), /Unlock/);
});

test('successful dashboard unlock retries notifications without a tab change', async () => {
  const html = await readFile(new URL('../src/index.html', import.meta.url), 'utf8');
  const handler = html.match(/\$\('dashboard-auth-form'\)\.addEventListener\('submit', async event => \{([\s\S]*?)\n  \}\);/);
  assert.ok(handler, 'dashboard submit handler exists');
  const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
  const submit = new AsyncFunction('event', 'authInput', '$', 'dashboardAuth', 'loadNotifications', handler[1]);
  for (const success of [true, false]) {
    let complete;
    let notifications = 0;
    const elements = new Map();
    const $ = id => {
      if (!elements.has(id)) elements.set(id, { classList: { add() {}, remove() {} } });
      return elements.get(id);
    };
    const dashboardAuth = { unlock: () => new Promise((resolve, reject) => {
      complete = () => success ? resolve() : reject(new Error('rejected'));
    }) };
    const pending = submit({ preventDefault() {} }, { value: adminToken }, $, dashboardAuth, () => { notifications++; });
    assert.equal(notifications, 0, 'do not request notifications before unlock succeeds');
    complete();
    await pending;
    assert.equal(notifications, success ? 1 : 0, 'retry only after successful unlock');
    assert.equal($('dashboard-unlock').disabled, false);
  }
});

// Execute the page's actual lock callback and notification loader with a tiny DOM.
async function notificationHarness(apiFetch) {
  const html = await readFile(new URL('../src/index.html', import.meta.url), 'utf8');
  const onLock = html.match(/onLock: \(\) => \{([\s\S]*?)\n  \}\}\);/);
  const loader = html.match(/const loadNotifications = async \(\) => \{([\s\S]*?)\n  \};/);
  assert.ok(onLock);
  assert.ok(loader);
  const elements = new Map();
  const $ = id => {
    if (!elements.has(id)) {
      const classes = new Set(['hidden']);
      elements.set(id, {
        innerHTML: '', querySelectorAll: () => [],
        classList: { add: c => classes.add(c), remove: c => classes.delete(c), contains: c => classes.has(c) },
      });
    }
    return elements.get(id);
  };
  const hide = el => { el.classList.add('hidden'); el.classList.remove('show'); };
  const show = el => { el.classList.remove('hidden'); el.classList.add('show'); };
  const create = new Function('$', 'authInput', 'apiFetch', 'hide', 'show', 'esc', 'fillSend', 'dismissNotification', `
    let notificationGeneration = 0;
    let proofRequestGeneration = 0;
    const clearVerifiedMethodProof = () => {};
    const paymentRequests = { lock() {} };
    const lock = () => { ${onLock[1]} };
    const loadNotifications = async () => { ${loader[1]} };
    return { lock, loadNotifications };
  `);
  return { ...create($, { value: '' }, apiFetch, hide, show, String, () => {}, () => {}), box: $('s-notifications') };
}

const privateNote = { read: false, display_hint: 'private-identifier', amount_sats: 5000, notification_id: 'note-1' };

test('locking clears and hides already rendered private notifications', async () => {
  const view = await notificationHarness(async () => ({ ok: true, json: async () => [privateNote] }));
  await view.loadNotifications();
  assert.match(view.box.innerHTML, /private-identifier/);
  assert.equal(view.box.classList.contains('hidden'), false);
  view.lock();
  assert.equal(view.box.innerHTML, '');
  assert.equal(view.box.classList.contains('hidden'), true);
  assert.equal(view.box.classList.contains('show'), false);
});

for (const stage of ['fetch', 'json']) {
  test(`locking discards notifications pending at the ${stage} boundary`, async () => {
    let complete;
    let started;
    let parses = 0;
    const ready = new Promise(resolve => { started = resolve; });
    const pending = new Promise(resolve => { complete = resolve; });
    const response = { ok: true, json: async () => {
      parses++;
      if (stage === 'json') { started(); return pending; }
      return [privateNote];
    } };
    const view = await notificationHarness(async () => {
      if (stage === 'fetch') { started(); return pending; }
      return response;
    });
    const loading = view.loadNotifications();
    await ready;
    view.lock();
    complete(stage === 'fetch' ? response : [privateNote]);
    await loading;
    assert.equal(view.box.innerHTML, '');
    assert.equal(view.box.classList.contains('hidden'), true);
    assert.equal(parses, stage === 'fetch' ? 0 : 1);
  });
}

test('dashboard uses only the centralized helper and no persistent token storage', async () => {
  const html = await readFile(new URL('../src/index.html', import.meta.url), 'utf8');
  const module = await readFile(new URL('../src/dashboard-auth.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(html, /\bfetch\s*\(/);
  assert.doesNotMatch(html, /onclick="/);
  assert.doesNotMatch(html + module, /localStorage|sessionStorage/);
  assert.match(html, /window\.addEventListener\('pagehide', dashboardAuth\.lock\)/);
  assert.match(html, /type="password"/);
  assert.match(html, /authInput\.value = ''; \/\/ Clear/);
  assert.doesNotMatch(html + module, new RegExp(adminToken));
});

test('method check does not activate and edits invalidate the checked proof', async () => {
  const html = await readFile(new URL('../src/index.html', import.meta.url), 'utf8');
  const controls = new Map();
  const $ = id => {
    if (!controls.has(id)) controls.set(id, {
      value: '', disabled: true, addEventListener(type, handler) { this[type] = handler; },
    });
    return controls.get(id);
  };
  const requests = [];
  const apiFetch = async (path, options) => {
    assert.equal(path, '/v1/profile/methods/proof');
    const body = JSON.parse(options.body);
    requests.push(body);
    return { ok: true, json: async () => body.verify_only
      ? { verified: true, activated: false } : { signed_profile: {} } };
  };
  const state = html.slice(html.indexOf('  let verifiedMethodProof'), html.indexOf('  let paymentRequests;'));
  const handlers = html.slice(html.indexOf('  const invalidateProofCheck ='), html.indexOf('  $("p-broadcast").addEventListener'));
  const mount = new Function('$', 'apiFetch', 'hide', 'show', 'window', state + handlers);
  mount($, apiFetch, () => {}, () => {}, { confirm: () => true });
  const field = $('p-proof-json'), activate = $('p-proof-activate');
  field.value = JSON.stringify({ method_descriptor: 'onchain:example', status: {status: 'Verified'} });
  await $('p-proof-verify').click();
  assert.equal(activate.disabled, false);
  assert.deepEqual(requests.map(r => r.verify_only), [true]);
  field.input();
  assert.equal(activate.disabled, true);
  await activate.click();
  assert.equal(requests.length, 1);
  await $('p-proof-verify').click();
  await activate.click();
  assert.deepEqual(requests.map(r => r.verify_only), [true, true, false]);
  assert.equal(activate.disabled, true);
});

test('claimed edits use distinct route with no fallback and verify status and alias', async () => {
  const html = await readFile(new URL('../src/index.html', import.meta.url), 'utf8');
  const controls = new Map();
  const $ = id => {
    if (!controls.has(id)) controls.set(id, {
      value: '', checked: false, disabled: false, textContent: '', innerHTML: '',
      addEventListener(type, handler) { this[type] = handler; },
    });
    return controls.get(id);
  };
  const calls = [];
  let nextWriteResponse;
  const apiFetch = async (path, options = {}) => {
    calls.push({ path, method: options.method ?? 'GET', body: options.body ? JSON.parse(options.body) : undefined });
    if (path === '/v1/profile' && !options.method) {
      return { ok: true, status: 200, json: async () => ({ wallet: { alias: 'operator@example.com' } }) };
    }
    return nextWriteResponse;
  };
  const state = html.slice(html.indexOf('  let verifiedMethodProof'), html.indexOf('  let paymentRequests;'));
  const saveBlock = html.slice(html.indexOf('  let pendingDomainRegistration = null;'), html.indexOf('  const invalidateProofCheck ='));
  const mount = new Function('$', 'apiFetch', 'hide', 'show', 'esc', state + saveBlock);
  mount($, apiFetch, () => {}, () => {}, String);

  $('p-claimed').checked = true;
  $('p-alias').value = 'Alice@Example.com';
  $('p-ln').value = 'alice@ln.example';

  // Old daemon 404 must fail without falling back to /v1/profile/methods or /v1/profile.
  nextWriteResponse = { ok: false, status: 404, json: async () => ({ error: 'endpoint not found' }) };
  await $('p-save').click();
  assert.deepEqual(calls.map(c => `${c.method} ${c.path}`), ['GET /v1/profile', 'POST /v1/claimed/profile/methods']);
  assert.match($('p-err').textContent, /endpoint not found/);
  assert.equal($('p-ln').value, 'alice@ln.example');

  // Non-ok status without JSON error field must still fail.
  calls.length = 0;
  nextWriteResponse = { ok: false, status: 500, json: async () => ({}) };
  await $('p-save').click();
  assert.deepEqual(calls.map(c => `${c.method} ${c.path}`), ['GET /v1/profile', 'POST /v1/claimed/profile/methods']);
  assert.match($('p-err').textContent, /500/);
  assert.equal($('p-ln').value, 'alice@ln.example');

  // Mismatched wallet alias in response must fail and preserve inputs.
  calls.length = 0;
  nextWriteResponse = { ok: true, status: 200, json: async () => ({ wallet: { alias: 'operator@example.com' } }) };
  await $('p-save').click();
  assert.match($('p-err').textContent, /alias/i);
  assert.equal($('p-ln').value, 'alice@ln.example');

  // Matching canonical wallet alias succeeds and clears destination inputs.
  calls.length = 0;
  nextWriteResponse = { ok: true, status: 200, json: async () => ({ wallet: { alias: 'alice@example.com' } }) };
  await $('p-save').click();
  assert.deepEqual(calls.map(c => `${c.method} ${c.path}`), ['GET /v1/profile', 'POST /v1/claimed/profile/methods']);
  assert.equal(calls[1].body.alias, 'Alice@Example.com');
  assert.equal(calls[1].body.lightning_address, 'alice@ln.example');
  assert.equal($('p-ln').value, '');

  // Operator edit also checks returned wallet alias.
  calls.length = 0;
  $('p-claimed').checked = false;
  $('p-alias').value = '';
  $('p-ln').value = 'op@ln.example';
  nextWriteResponse = { ok: true, status: 200, json: async () => ({ wallet: { alias: 'wrong@example.com' } }) };
  await $('p-save').click();
  assert.deepEqual(calls.map(c => `${c.method} ${c.path}`), ['GET /v1/profile', 'PUT /v1/profile']);
  assert.match($('p-err').textContent, /alias/i);
  assert.equal($('p-ln').value, 'op@ln.example');
});

test('claimed proof verify and activate use distinct route with no fallback', async () => {
  const html = await readFile(new URL('../src/index.html', import.meta.url), 'utf8');
  const controls = new Map();
  const $ = id => {
    if (!controls.has(id)) controls.set(id, {
      value: '', checked: false, disabled: true, textContent: '',
      addEventListener(type, handler) { this[type] = handler; },
    });
    return controls.get(id);
  };
  const calls = [];
  let nextResponse;
  const apiFetch = async (path, options) => {
    const body = JSON.parse(options.body);
    calls.push({ path, method: options.method, body });
    return nextResponse;
  };
  const state = html.slice(html.indexOf('  let verifiedMethodProof'), html.indexOf('  let paymentRequests;'));
  const handlers = html.slice(html.indexOf('  const invalidateProofCheck ='), html.indexOf('  $("p-broadcast").addEventListener'));
  const mount = new Function('$', 'apiFetch', 'hide', 'show', 'window', state + handlers);
  mount($, apiFetch, () => {}, () => {}, { confirm: () => true });

  $('p-claimed').checked = true;
  $('p-alias').value = 'alice@example.com';
  $('p-proof-json').value = JSON.stringify({ method_descriptor: 'onchain:example', status: { status: 'Verified' } });

  // Old daemon 404 must fail without falling back to /v1/profile/methods/proof.
  nextResponse = { ok: false, status: 404, json: async () => ({ error: 'endpoint not found' }) };
  await $('p-proof-verify').click();
  assert.deepEqual(calls.map(c => c.path), ['/v1/claimed/profile/methods/proof']);
  assert.equal($('p-proof-activate').disabled, true);
  assert.match($('p-proof-err').textContent, /endpoint not found/);

  // Verify succeeds on /v1/claimed/profile/methods/proof.
  calls.length = 0;
  nextResponse = { ok: true, status: 200, json: async () => ({ verified: true, activated: false }) };
  await $('p-proof-verify').click();
  assert.deepEqual(calls.map(c => c.path), ['/v1/claimed/profile/methods/proof']);
  assert.equal(calls[0].body.alias, 'alice@example.com');
  assert.equal(calls[0].body.verify_only, true);
  assert.equal($('p-proof-activate').disabled, false);

  // Activate rejects mismatched wallet alias.
  calls.length = 0;
  nextResponse = { ok: true, status: 200, json: async () => ({ signed_profile: {}, wallet: { alias: 'operator@example.com' } }) };
  await $('p-proof-activate').click();
  assert.deepEqual(calls.map(c => c.path), ['/v1/claimed/profile/methods/proof']);
  assert.equal(calls[0].body.alias, 'alice@example.com');
  assert.equal(calls[0].body.verify_only, false);
  assert.match($('p-proof-err').textContent, /alias/i);

  // Activate succeeds when returned wallet alias matches.
  calls.length = 0;
  nextResponse = { ok: true, status: 200, json: async () => ({ signed_profile: {}, wallet: { alias: 'alice@example.com' } }) };
  await $('p-proof-activate').click();
  assert.deepEqual(calls.map(c => c.path), ['/v1/claimed/profile/methods/proof']);
  assert.match($('p-proof-msg').textContent, /activated/);
  assert.equal($('p-proof-activate').disabled, true);
});

import assert from "node:assert/strict";
import test from "node:test";
import { cloudflareClaimRoutes } from "./cloudflare.js";
import { claimAlias } from "./client.js";
import { createHostedClaims, daemonClient } from "./hosted.js";
import { createR2AuthorizationPublisher } from "./index.js";

test("chello claims locally without payment methods, with independent domain policies", async () => {
  const objects = new Map();
  const bucket = {
    async put(key, body, options) { objects.set(key, { body, ...options }); },
    async get(key) { return objects.get(key) ?? null; },
    async delete(key) { objects.delete(key); },
  };
  const now = () => 1700000000000;
  const setup = domain => createR2AuthorizationPublisher(bucket, domain, now);
  const reserved = setup("satspath.com");
  const publicDomain = setup("daemon.satspath.com");
  const requests = [];
  const identifier_hash = "a".repeat(64);
  const expires_at = now() / 1000 + 600;
  let pending;
  let breakVerify = false;
  const daemon = daemonClient(async (account, path, body) => {
    requests.push(path);
    const publisher = body.alias.endsWith("@satspath.com") ? reserved : publicDomain;
    if (path.endsWith("/challenge")) {
      assert.deepEqual(Object.keys(body), ["alias"]);
      const domain = body.alias.split("@")[1];
      const profile = { alias: body.alias, methods: [], identity_pubkey: account.identityPubkey };
      const url = `https://${domain}/.well-known/satspath/authorization/${identifier_hash}`;
      pending = { url, challenge_id: "fixture", expires_at, body: JSON.stringify({
        protocol: "satspath-domain-authorization.v1", challenge_id: "fixture", expires_at,
        identifier_hash, signed_profile: { profile }, invite_id: null,
      }) };
      return pending;
    }
    assert.equal(body.challenge_id, pending.challenge_id);
    const response = await publisher.serve(new Request(pending.url));
    assert.equal(response.status, 200);
    assert.equal(await response.text(), pending.body);
    if (breakVerify) throw new Error("Verify failed");
    return { status: "registered", moves_funds: false, signed_profile: { profile: { alias: body.alias, methods: [], identity_pubkey: account.identityPubkey } } };
  });
  const claim = createHostedClaims({
    domains: {
      "satspath.com": { publisher: reserved, mayClaim: account => account.reserved },
      "daemon.satspath.com": { publisher: publicDomain, mayClaim: () => true },
    },
    authenticate: async session => session && { ...session, identityPubkey: "02" + "ab".repeat(32) },
    withAliasLease: async ({ accountId }, run) => { assert.ok(accountId); return run(); },
    daemon, now,
  });
  await assert.rejects(async () => claim({ name: "chello", domain: "satspath.com", session: { id: "public" } }));
  assert.equal(requests.length, 0);
  const result = await claim({ name: "chello", domain: "satspath.com", session: { id: "fixture", reserved: true } });
  assert.equal(result.status, "registered");
  assert.equal(result.moves_funds, false);
  assert.equal(objects.size, 0);
  const route = cloudflareClaimRoutes({
    publishers: new Map([["satspath.com", reserved]]),
    claim: ({ name, domain }) => claim({ name, domain, session: { id: "fixture", reserved: true } }),
  });
  const endpoint = "https://satspath.com/api/aliases/claim";
  const remote = await claimAlias(endpoint, { name: "chello", domain: "satspath.com" },
    (url, options) => route(new Request(url, { ...options, headers: { ...options.headers, origin: "https://satspath.com" } })));
  assert.deepEqual(remote, { status: "registered", alias: "chello@satspath.com" });
  const blocked = await route(new Request(endpoint, { method: "POST", headers: { origin: "https://example.com" } }));
  assert.equal(blocked.status, 403);
  breakVerify = true;
  await assert.rejects(() => claim({ name: "chello", domain: "daemon.satspath.com", session: { id: "public" } }));
  assert.equal(objects.size, 0);
  assert.equal((await publicDomain.serve(new Request(pending.url))).status, 404);
});

test("daemon transport rejects an identity different from the authenticated account", async () => {
  const account = { identityPubkey: "02" + "ab".repeat(32) };
  const profile = { identity_pubkey: "03" + "cd".repeat(32) };
  const daemon = daemonClient(async () => ({
    body: JSON.stringify({ signed_profile: { profile } }),
    signed_profile: { profile },
  }));
  await assert.rejects(() => daemon.challenge(account, {}), /identity/);
  await assert.rejects(() => daemon.verify(account, {}), /identity/);
});

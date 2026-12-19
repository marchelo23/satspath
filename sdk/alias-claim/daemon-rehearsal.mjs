import assert from "node:assert/strict";
import { rename, rm, writeFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { createHostedClaims, daemonClient } from "./hosted.js";
import { createSqliteClaimRegistry } from "./sqlite.js";

const [base, proofPath] = process.argv.slice(2);
assert.match(base, /^http:\/\/127\.0\.0\.1:\d+$/);
const token = process.env.SATSPATH_TEST_DAEMON_TOKEN;
assert.ok(token);
const request = async (account, path, body) => {
  const response = await fetch(new URL(path, account.daemonUrl), {
    redirect: "error",
    method: body ? "POST" : "GET",
    headers: { authorization: `Bearer ${account.daemonToken}`, "content-type": "application/json" },
    body: body && JSON.stringify(body),
  });
  if (!response.ok) throw new Error(`Daemon rejected ${path} (${response.status})`);
  return response.json();
};
const account = { id: "local-chello", daemonUrl: base, daemonToken: token };
account.identityPubkey = (await request(account, "/v1/profile")).wallet.identity_pubkey;
assert.match(account.identityPubkey, /^(02|03)[0-9a-f]{64}$/);
const session = randomUUID();
const registry = createSqliteClaimRegistry(`${proofPath}.sqlite`);
try {
  const records = [];
  const claim = createHostedClaims({
    authenticate: async sessionToken => sessionToken === session ? account : null,
    domains: {
      "satspath.com": {
        mayClaim: (user, alias) => user.id === account.id && alias === "chello@satspath.com",
        dns: {
          async readPublishedProfile(url, signed) {
            assert.equal(url, "https://satspath.com/.well-known/satspath/chello");
            return structuredClone(signed);
          },
          async publishTxt(record) { records.push(record); },
        },
        publisher: {
          async put(_url, body) {
            await writeFile(`${proofPath}.tmp`, body, { mode: 0o600 });
            await rename(`${proofPath}.tmp`, proofPath);
          },
          async remove() { await rm(proofPath, { force: true }); },
        },
      },
    },
    withAliasLease: registry.withAliasLease,
    daemon: daemonClient(request),
  });
  const options = { name: "chello", domain: "satspath.com" };
  await assert.rejects(() => claim({ ...options, session: "invalid" }));
  const result = await claim({ ...options, session });
  assert.equal(result.signed_profile.profile.identity_pubkey, account.identityPubkey);
  assert.deepEqual(result.signed_profile.profile.methods, []);
  assert.equal(result.moves_funds, false);
  assert.deepEqual(result.dns, { status: "published", name: "chello.user._bitcoin-payment.satspath.com" });
  assert.deepEqual(records, [{
    type: "TXT", ttl: 300, name: result.dns.name,
    content: "bitcoin:?sp-profile=https%3A%2F%2Fsatspath.com%2F.well-known%2Fsatspath%2Fchello",
  }]);
  await assert.rejects(() => registry.withAliasLease(
    { alias: "chello@satspath.com", accountId: "other" },
    async () => {},
  ), /Alias is reserved/);
} finally {
  registry.close();
}

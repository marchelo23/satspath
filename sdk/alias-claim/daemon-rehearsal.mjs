import assert from "node:assert/strict";
import { rename, rm, writeFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { createManagedClaimHandler } from "./managed-handler.js";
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
  const route = createManagedClaimHandler({
    authenticate: async request => request.headers.get("Authorization") === `Bearer ${session}` ? account : null,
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
          async serve() { return new Response(null, { status: 404 }); },
          async put(_url, body) {
            await writeFile(`${proofPath}.tmp`, body, { mode: 0o600 });
            await rename(`${proofPath}.tmp`, proofPath);
          },
          async remove() { await rm(proofPath, { force: true }); },
        },
      },
    },
    registry,
    callAccountDaemon: request,
  });
  const submit = token => route(new Request("https://satspath.com/api/aliases/claim", {
    method: "POST",
    headers: { Origin: "https://satspath.com", "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: JSON.stringify({ name: "chello", domain: "satspath.com" }),
  }));
  assert.equal((await submit("invalid")).status, 400);
  const response = await submit(session);
  assert.equal(response.status, 200);
  const result = await response.json();
  assert.equal(result.alias, "chello@satspath.com");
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

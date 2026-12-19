import assert from "node:assert/strict";
import test from "node:test";
import { createCloudflareTxtPublisher } from "./cloudflare.js";
import { publishClaimDns } from "./index.js";

test("publishes a stable pointer after public profile confirmation", async () => {
  const alias = "chello@daemon.satspath.com";
  const signed = { profile: { alias, methods: [] }, signature: "fixture" };
  const records = [];
  const options = {
    alias, result: { signed_profile: signed },
    readPublishedProfile: async () => ({ signature: signed.signature, profile: { methods: [], alias } }),
    publishTxt: async record => records.push(record),
  };
  const status = await publishClaimDns(options);
  assert.equal(status.name, "chello.user._bitcoin-payment.daemon.satspath.com");
  assert.equal(status.status, "published");
  assert.equal(records[0].content, "bitcoin:?sp-profile=https%3A%2F%2Fdaemon.satspath.com%2F.well-known%2Fsatspath%2Fchello");
  assert.deepEqual(await publishClaimDns({ ...options, readPublishedProfile: async () => null }), { status: "pending" });
  assert.equal(records.length, 1);
  assert.deepEqual(await publishClaimDns({
    ...options, publishTxt: async () => { throw new Error("DNS unavailable"); },
  }), { status: "pending" });
});

test("Cloudflare DNS creates once and preserves conflicts", async () => {
  const records = [];
  let writes = 0;
  const publish = createCloudflareTxtPublisher({
    zoneId: "a".repeat(32), token: "fixture", zone: "satspath.com",
    async request(url, init) {
      assert.equal(init.redirect, "error");
      assert.equal(new URL(url).hostname, "api.cloudflare.com");
      if (init.method === "POST") {
        writes += 1;
        records.push(JSON.parse(init.body));
      } else {
        assert.equal(new URL(url).searchParams.get("name.exact"), record.name);
      }
      return Response.json({ success: true, result: records, result_info: { total_count: records.length } });
    },
  });
  const record = { type: "TXT", name: "chello.user._bitcoin-payment.satspath.com", ttl: 300, content: "bitcoin:?sp-profile=example" };
  await publish(record);
  assert.equal(records[0].content, JSON.stringify(record.content));
  await publish(record);
  await assert.rejects(publish({ ...record, content: "conflict" }), /Conflicting/);
  await assert.rejects(publish({ ...record, name: "chello.user._bitcoin-payment.example.com" }), /namespace/);
  assert.equal(writes, 1);
});

import assert from "node:assert/strict";
import test from "node:test";
import { createManagedClaimHandler } from "./managed-handler.js";

test("managed endpoint authenticates before reserving or calling the daemon", async () => {
  const route = createManagedClaimHandler({
    domains: { "example.com": {
      publisher: { async put() {}, async remove() {}, async serve() { assert.fail("unexpected challenge request"); } },
      mayClaim: () => true,
    } },
    authenticate: async request => {
      assert.ok(request instanceof Request);
      return null;
    },
    registry: { withAliasLease() { assert.fail("must not reserve"); } },
    callAccountDaemon() { assert.fail("must not call the daemon"); },
  });
  const response = await route(new Request("https://example.com/api/aliases/claim", {
    method: "POST", headers: { origin: "https://example.com", "content-type": "application/json" },
    body: JSON.stringify({ name: "pilot", domain: "example.com" }),
  }));
  assert.equal(response.status, 400);
});

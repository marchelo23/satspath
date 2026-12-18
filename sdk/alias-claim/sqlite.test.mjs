import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createSqliteClaimRegistry } from "./sqlite.js";

test("sqlite claim registry enforces cross-connection leases and ownership across restarts", async () => {
  const dir = mkdtempSync(join(tmpdir(), "claim-registry-"));
  const dbPath = join(dir, "claims.sqlite");

  const registryA = createSqliteClaimRegistry(dbPath);
  const registryB = createSqliteClaimRegistry(dbPath);

  let releaseLease;
  const leaseHeld = new Promise((resolve) => {
    releaseLease = resolve;
  });

  let markEntered;
  const enteredLease = new Promise((resolve) => {
    markEntered = resolve;
  });

  try {
    const alias = "satoshi@example.com";
    const ownerAccount = "account-a";
    const otherAccount = "account-b";

    const pendingClaim = registryA.withAliasLease({ alias, accountId: ownerAccount }, async () => {
      markEntered();
      await leaseHeld;
      return { ok: true };
    });

    await enteredLease;

    await assert.rejects(
      () => registryB.withAliasLease({ alias, accountId: ownerAccount }, async () => ({ ok: true })),
      /reserved|in progress/i
    );

    await assert.rejects(
      () => registryB.withAliasLease({ alias, accountId: otherAccount }, async () => ({ ok: true })),
      /reserved|in progress/i
    );

    releaseLease();
    const result = await pendingClaim;
    assert.deepEqual(result, { ok: true });

    await registryA.close();
    await registryB.close();

    const reopened = createSqliteClaimRegistry(dbPath);
    try {
      await assert.rejects(
        () => reopened.withAliasLease({ alias, accountId: otherAccount }, async () => ({ ok: true })),
        /reserved/i
      );

      const retryResult = await reopened.withAliasLease({ alias, accountId: ownerAccount }, async () => ({
        retried: true,
      }));
      assert.deepEqual(retryResult, { retried: true });
    } finally {
      await reopened.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

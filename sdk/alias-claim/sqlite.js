import { randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { validateCanonicalAlias } from "./index.js";

/** Single shared SQLite database for all managed domains of this operator. */
export function createSqliteClaimRegistry(path) {
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS alias_claim_owners (
      alias TEXT PRIMARY KEY NOT NULL,
      account_id TEXT NOT NULL,
      operation TEXT
    ) STRICT;
  `);
  const acquire = db.prepare(`
    INSERT INTO alias_claim_owners VALUES (?, ?, ?)
    ON CONFLICT(alias) DO UPDATE SET operation = excluded.operation
    WHERE account_id = excluded.account_id AND operation IS NULL
    RETURNING alias
  `);
  const release = db.prepare(`
    UPDATE alias_claim_owners SET operation = NULL WHERE alias = ? AND operation = ?
  `);

  return {
    async withAliasLease({ alias, accountId }, run) {
      validateCanonicalAlias(alias);
      if (typeof accountId !== "string" || !accountId.trim()) {
        throw new TypeError("Expected a stable account ID");
      }
      const operation = randomUUID();
      if (!acquire.get(alias, accountId, operation)) {
        throw new Error("Alias is reserved or a claim is already in progress");
      }
      try {
        return await run();
      } finally {
        // Keep ownership even after ambiguous errors, such as a lost response after commit.
        release.run(alias, operation);
      }
    },
    close() { db.close(); },
  };
}

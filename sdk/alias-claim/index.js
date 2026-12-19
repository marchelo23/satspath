import { publishClaimDns } from "./dns.js";
export { publishClaimDns } from "./dns.js";

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const AUTH_PATH_RE = /^\/\.well-known\/satspath\/authorization\/([0-9a-f]{64})$/;
const MAX_BODY_BYTES = 16384;
const MAX_TTL_MS = 600_000;
const encoder = new TextEncoder();

function normalizeLabel(value, field) {
  if (typeof value !== "string") {
    throw new TypeError(`${field} must be a string`);
  }
  const normalized = value.toLowerCase();
  if (normalized !== value || !LABEL_RE.test(normalized)) {
    throw new RangeError(`Invalid canonical DNS label for ${field}`);
  }
  return normalized;
}

function normalizeDomain(value) {
  if (typeof value !== "string") {
    throw new TypeError("domain must be a string");
  }
  const normalized = value.toLowerCase();
  if (
    normalized !== value ||
    normalized.length === 0 ||
    normalized.length > 253 ||
    normalized.startsWith(".") ||
    normalized.endsWith(".")
  ) {
    throw new RangeError("Invalid canonical DNS domain");
  }
  const labels = normalized.split(".");
  if (labels.length < 2) {
    throw new RangeError("Domain must contain at least two DNS labels");
  }
  for (const label of labels) {
    if (!LABEL_RE.test(label)) {
      throw new RangeError("Invalid DNS label in domain");
    }
  }
  if (/^\d+$/.test(labels[labels.length - 1])) {
    throw new RangeError("Top-level domain must not be all-numeric");
  }
  return normalized;
}

export function validateCanonicalAlias(alias) {
  if (typeof alias !== "string") throw new TypeError("Expected alias");
  const parts = alias.split("@");
  if (parts.length !== 2) throw new RangeError("Expected name@domain");
  return `${normalizeLabel(parts[0], "name")}@${normalizeDomain(parts[1])}`;
}

function parseAuthorizationUrl(rawUrl, expectedDomain) {
  if (typeof rawUrl !== "string") {
    throw new TypeError("Authorization URL must be a string");
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new RangeError("Invalid authorization URL");
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.hostname !== expectedDomain ||
    parsed.port !== "" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    throw new RangeError("Authorization URL must be an exact HTTPS alias domain URL");
  }
  const match = AUTH_PATH_RE.exec(parsed.pathname);
  if (!match) {
    throw new RangeError("Authorization URL path must be /.well-known/satspath/authorization/<64 lowercase hex>");
  }
  const hash = match[1];
  const canonicalUrl = `https://${expectedDomain}/.well-known/satspath/authorization/${hash}`;
  if (rawUrl !== canonicalUrl) {
    throw new RangeError("Authorization URL is not in canonical form");
  }
  return { url: canonicalUrl, hash };
}

function parseExpiryMs(value, field = "expiresAt") {
  let ms;
  if (typeof value === "number" && Number.isFinite(value)) {
    ms = value;
  } else if (typeof value === "string" && value.length > 0) {
    ms = Date.parse(value);
  } else {
    throw new RangeError(`Invalid ${field}`);
  }
  if (!Number.isFinite(ms)) {
    throw new RangeError(`Invalid ${field}`);
  }
  return Math.trunc(ms);
}

function assertValidExpiry(expiresAtMs, currentNow) {
  if (expiresAtMs <= currentNow) {
    throw new RangeError("Authorization expiry must be in the future");
  }
  if (expiresAtMs - currentNow > MAX_TTL_MS) {
    throw new RangeError("Authorization expiry exceeds 600 seconds");
  }
}

function assertValidBody(body) {
  if (typeof body !== "string") {
    throw new TypeError("Authorization body must be a UTF-8 string");
  }
  const bytes = encoder.encode(body);
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_BODY_BYTES) {
    throw new RangeError("Authorization body must be between 1 and 16384 UTF-8 bytes");
  }
  return bytes;
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function validateParsedAuthorizationBody(rawBody, expected) {
  let parsed;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    throw new RangeError("Authorization body must be valid JSON");
  }
  if (!isPlainObject(parsed)) {
    throw new RangeError("Authorization body must be a JSON object");
  }

  if (parsed.protocol !== "satspath-domain-authorization.v1" ||
      parsed.signed_profile?.profile?.alias !== expected.alias) {
    throw new RangeError("Authorization body alias mismatch");
  }

  const bodyChallengeId = parsed.challenge_id ?? parsed.challenge;
  if (typeof bodyChallengeId !== "string" || bodyChallengeId !== expected.challengeId) {
    throw new RangeError("Authorization body challenge_id mismatch");
  }

  const bodyExpiresRaw = parsed.expires_at ?? parsed.expires;
  const bodyExpiresMs = parseExpiryMs(bodyExpiresRaw * 1000, "body expires");
  if (bodyExpiresMs !== expected.expiresAtMs) {
    throw new RangeError("Authorization body expiry mismatch");
  }

  const bodyHash = parsed.identifier_hash ?? parsed.identifierHash;
  if (bodyHash !== expected.identifierHash) {
    throw new RangeError("Authorization body identifier hash mismatch");
  }

  if (parsed.invite_id !== null) {
    throw new RangeError("Authorization body must not contain an invite");
  }

  if (!isPlainObject(parsed.signed_profile)) {
    throw new RangeError("Authorization body missing signed_profile");
  }
  if (parsed.signed_profile.invite !== undefined && parsed.signed_profile.invite !== null) {
    throw new RangeError("signed_profile must not contain an invite");
  }

  const profile = parsed.signed_profile.profile;
  if (!isPlainObject(profile)) {
    throw new RangeError("Authorization body missing signed_profile.profile");
  }
  if (profile.invite !== undefined && profile.invite !== null) {
    throw new RangeError("signed_profile.profile must not contain an invite");
  }
  if (!Array.isArray(profile.methods) || profile.methods.length !== 0) {
    throw new RangeError("signed_profile.profile.methods must be an empty array");
  }
}

export function createAliasClaimer({ authorizeAndLease, daemon, publisher, dns, now = Date.now } = {}) {
  if (typeof authorizeAndLease !== "function") {
    throw new TypeError("authorizeAndLease must be a function");
  }
  if (!daemon || typeof daemon.challenge !== "function" || typeof daemon.verify !== "function") {
    throw new TypeError("daemon must provide challenge() and verify()");
  }
  if (!publisher || typeof publisher.put !== "function" || typeof publisher.remove !== "function") {
    throw new TypeError("publisher must provide put() and remove()");
  }
  if (typeof now !== "function") {
    throw new TypeError("now must be a function");
  }

  return {
    async claim({ name, domain, session } = {}) {
      const canonicalName = normalizeLabel(name, "name");
      const canonicalDomain = normalizeDomain(domain);
      const alias = `${canonicalName}@${canonicalDomain}`;

      return authorizeAndLease({ alias, domain: canonicalDomain, session }, async (context) => {
        const challenge = await daemon.challenge(context, { alias });
        if (!isPlainObject(challenge)) {
          throw new TypeError("daemon.challenge must return an object");
        }

        const challengeId = challenge.challenge_id;
        if (typeof challengeId !== "string" || challengeId.length === 0) {
          throw new RangeError("daemon.challenge must return a non-empty challenge_id");
        }

        const { url, hash } = parseAuthorizationUrl(challenge.url, canonicalDomain);
        assertValidBody(challenge.body);

        const expiresAtMs = parseExpiryMs(challenge.expires_at * 1000, "challenge expiresAt");
        const currentNow = now();
        assertValidExpiry(expiresAtMs, currentNow);

        validateParsedAuthorizationBody(challenge.body, {
          alias,
          challengeId,
          expiresAtMs,
          identifierHash: hash,
        });

        let published = false;
        try {
          await publisher.put(url, challenge.body, expiresAtMs);
          published = true;
          const result = await daemon.verify(context, { alias, challenge_id: challengeId });
          if (result?.status !== "registered" || result.signed_profile?.profile?.alias !== alias
            || result.moves_funds !== false || result.signed_profile.profile.methods?.length !== 0) {
            throw new Error("Unexpected daemon registration response");
          }
          if (!dns) return result;
          const dnsStatus = await publishClaimDns({
            alias, result,
            readPublishedProfile: url => dns.readPublishedProfile(url, result.signed_profile, context),
            publishTxt: record => dns.publishTxt(record),
          });
          return { ...result, dns: dnsStatus };
        } finally {
          if (published) {
            await publisher.remove(url).catch(() => {});
          }
        }
      });
    },
  };
}

function noStoreHeaders(extra = {}) {
  return {
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    ...extra,
  };
}

function r2Key(domain, hash) {
  return `satspath-authorization/${domain}/.well-known/satspath/authorization/${hash}`;
}

export function createR2AuthorizationPublisher(bucket, domain, now = Date.now) {
  if (
    !bucket ||
    typeof bucket.put !== "function" ||
    typeof bucket.get !== "function" ||
    typeof bucket.delete !== "function"
  ) {
    throw new TypeError("bucket must be an R2Bucket with put(), get(), and delete()");
  }
  const canonicalDomain = normalizeDomain(domain);
  if (typeof now !== "function") {
    throw new TypeError("now must be a function");
  }

  return {
    async put(url, body, expiresAt) {
      const { hash } = parseAuthorizationUrl(url, canonicalDomain);
      assertValidBody(body);
      const expiresAtMs = parseExpiryMs(expiresAt, "expiresAt");
      assertValidExpiry(expiresAtMs, now());

      await bucket.put(r2Key(canonicalDomain, hash), body, {
        httpMetadata: {
          contentType: "application/json; charset=utf-8",
          cacheControl: "no-store",
        },
        customMetadata: {
          expiresAt: String(expiresAtMs),
        },
      });
    },

    async remove(url) {
      const { hash } = parseAuthorizationUrl(url, canonicalDomain);
      await bucket.delete(r2Key(canonicalDomain, hash));
    },

    async serve(request) {
      const method = request?.method;
      if (method !== "GET" && method !== "HEAD") {
        return new Response("Method Not Allowed", {
          status: 405,
          headers: noStoreHeaders({ allow: "GET, HEAD" }),
        });
      }

      let hash;
      try {
        ({ hash } = parseAuthorizationUrl(request.url, canonicalDomain));
      } catch {
        return new Response("Not Found", {
          status: 404,
          headers: noStoreHeaders(),
        });
      }

      const object = await bucket.get(r2Key(canonicalDomain, hash));
      if (!object) {
        return new Response("Not Found", {
          status: 404,
          headers: noStoreHeaders(),
        });
      }

      const expiresRaw = object.customMetadata?.expiresAt;
      const expiresAtMs = expiresRaw ? Number(expiresRaw) : NaN;
      if (!Number.isFinite(expiresAtMs) || expiresAtMs <= now()) {
        return new Response("Not Found", {
          status: 404,
          headers: noStoreHeaders(),
        });
      }

      const headers = noStoreHeaders({
        "content-type": "application/json; charset=utf-8",
      });

      if (method === "HEAD") {
        return new Response(null, { status: 200, headers });
      }
      return new Response(object.body, { status: 200, headers });
    },
  };
}

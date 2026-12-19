import { createAliasClaimer } from "./index.js";

/** Resolve configured domains only. The app supplies authentication and a durable alias lease. */
export function createHostedClaims({ domains, authenticate, withAliasLease, daemon, now }) {
  const claimers = new Map(Object.entries(domains).map(([domain, policy]) => [
    domain,
    createAliasClaimer({
      daemon, publisher: policy.publisher, dns: policy.dns, now,
      authorizeAndLease: async ({ alias, domain: requestedDomain, session }, run) => {
        const account = await authenticate(session);
        if (requestedDomain !== domain || !account || !await policy.mayClaim(account, alias)) {
          throw new Error("Alias claim is forbidden");
        }
        return withAliasLease({ alias, accountId: account.id }, () => run(account));
      },
    }),
  ]));
  return ({ name, domain, session }) => {
    const claim = claimers.get(domain);
    if (!claim) throw new Error("Domain does not accept managed alias claims");
    return claim.claim({ name, domain, session });
  };
}

/** Server-side adapter to an authenticated daemon transport scoped to the account. */
export function daemonClient(request) {
  return {
    async challenge(account, body) {
      const result = await request(account, "/v1/onboarding/challenge", body);
      if (!/^(02|03)[0-9a-f]{64}$/.test(account.identityPubkey ?? "") ||
          JSON.parse(result.body).signed_profile?.profile?.identity_pubkey !== account.identityPubkey) {
        throw new Error("Daemon identity does not match the account");
      }
      return result;
    },
    async verify(account, body) {
      const result = await request(account, "/v1/onboarding/verify", body);
      if (result?.signed_profile?.profile?.identity_pubkey !== account.identityPubkey) {
        throw new Error("Registered identity does not match the account");
      }
      return result;
    },
  };
}

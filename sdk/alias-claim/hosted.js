import { createAliasClaimer } from "./index.js";

/** Resolve configured domains only. The app supplies authentication and a durable alias lease. */
export function createHostedClaims({ domains, authenticate, withAliasLease, daemon, now }) {
  const claimers = new Map(Object.entries(domains).map(([domain, policy]) => [
    domain,
    createAliasClaimer({
      daemon, publisher: policy.publisher, now,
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
    challenge: (account, body) => request(account, "/v1/onboarding/challenge", body),
    verify: (account, body) => request(account, "/v1/onboarding/verify", body),
  };
}

import { validateCanonicalAlias } from "./index.js";
import { createHostedClaims, daemonClient } from "./hosted.js";
import { cloudflareClaimRoutes, createCloudflareTxtPublisher } from "./cloudflare.js";

export function createManagedClaimHandler({
  domains, authenticate, registry, callAccountDaemon, cloudflareDns, publishAndReadProfile, now,
}) {
  if (typeof authenticate !== "function" || typeof registry?.withAliasLease !== "function" ||
      typeof callAccountDaemon !== "function" || !Object.keys(domains ?? {}).length) {
    throw new TypeError("Managed claims require domains, authentication, a registry and daemon transport");
  }
  if (cloudflareDns && typeof publishAndReadProfile !== "function") {
    throw new TypeError("DNS requires a public profile publisher and reader");
  }
  const dns = cloudflareDns && {
    readPublishedProfile: publishAndReadProfile,
    publishTxt: createCloudflareTxtPublisher(cloudflareDns),
  };
  const policies = Object.entries(domains);
  for (const [domain, policy] of policies) {
    validateCanonicalAlias(`probe@${domain}`);
    if (typeof policy?.mayClaim !== "function" || typeof policy.publisher?.serve !== "function") {
      throw new TypeError(`Managed claim policy for ${domain} requires authorization and a challenge handler`);
    }
  }
  const publishers = new Map(policies.map(([domain, policy]) => [domain, policy.publisher]));
  const claim = createHostedClaims({
    domains: Object.fromEntries(policies.map(([domain, policy]) => [domain, {
      ...policy, dns: policy.dns === undefined ? dns : policy.dns,
    }])),
    authenticate,
    withAliasLease: registry.withAliasLease.bind(registry),
    daemon: daemonClient(callAccountDaemon),
    now,
  });
  return cloudflareClaimRoutes({ publishers, claim });
}

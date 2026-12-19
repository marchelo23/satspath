# Managed alias claims

Use this server-side SDK with SatsPath Core's alias-only onboarding. The PWA
can call its own claim endpoint with the chosen name and the domain.

| Host | Suggested eligibility |
| --- | --- |
| daemon.satspath.com | Authenticated accounts |
| satspath.com | Authenticated accounts with an explicit entitlement |

Create a private R2 bucket and bind it to the existing Worker on each host
that can claim aliases. Mount the SDK routes before the site's fallback.
Custom deployments can use any controlled HTTPS domain and provide their own
publisher with the same interface. Set the publisher and the daemon network
in server configuration.

```js
const publishers = new Map([
  ["satspath.com", createR2AuthorizationPublisher(env.ALIAS_CHALLENGES, "satspath.com")],
  ["daemon.satspath.com", createR2AuthorizationPublisher(env.ALIAS_CHALLENGES, "daemon.satspath.com")],
]);

const claim = createHostedClaims({
  domains: {
    "satspath.com": {
      publisher: publishers.get("satspath.com"),
      mayClaim: (account, alias) => account.reservedAliases.includes(alias),
    },
    "daemon.satspath.com": {
      publisher: publishers.get("daemon.satspath.com"),
      mayClaim: () => true,
    },
  },
  authenticate,
  withAliasLease,
  daemon: daemonClient(callAccountDaemon),
});
const route = cloudflareClaimRoutes({ publishers, claim });
```

Import the factory functions from the package root, `./hosted` and
`./cloudflare`. Call `await route(request)` from the Worker fetch handler and
continue to the regular application when it returns undefined. The browser
imports `claimAlias` from `./client` and uses
`claimAlias("/api/aliases/claim", {name, domain: location.hostname})`.

The host supplies three integration functions:

- `authenticate(request)` validates the application session and returns a server-owned account.
- `withAliasLease({alias, accountId}, run)` enforces allocation and serializes concurrent claims by alias, across Worker instances and across retries. Keep the authoritative ownership record and restrict retries to the original account. Apply allocation and rate limits here before running the callback.
- `callAccountDaemon(account, path, body)` calls the account's isolated daemon identity over an authenticated private transport and rejects unsuccessful responses. Keep daemon credentials server side. A single daemon identity cannot register aliases for multiple accounts.

The Worker temporarily serves the exact authorization bytes with a maximum
lifetime of ten minutes. Disable edge caching for that route. Set a bucket
lifecycle rule to clean up expired objects left behind after interrupted
requests. HTTPS registration can also invoke an optional DNS publisher.
Configure the PWA hostname and the route on each managed alias domain during
deployment.

Run `npm test` here for the local rehearsal. It exercises the SDK with an
in-memory R2 substitute and a daemon protocol fixture. Core's registration and
signature verification are exercised separately by the daemon HTTPS tests.

## Core and SDK rehearsal

Run the SDK suite on Node 22.13 or later. The `./sqlite` export supplies
`createSqliteClaimRegistry(path)` for a trusted Node backend. Place the
database in a private directory and share one database across processes of
that operator. SQLite serializes each alias and persists its owner across
restarts. The first authorized attempt reserves the name for that account.
A failed attempt preserves its ownership so an ambiguous daemon commit cannot
transfer the name. If the process dies while a claim is running, reconcile
against the daemon before clearing its operation lock. Hosted Workers should
use a shared backend with equivalent semantics.

The authenticated account record must include its stable ID and pinned
`identityPubkey`. The daemon adapter checks that key before releasing any
challenge and again on registration. The host supplies sessions, enrollment
and daemon provisioning.

From the workspace root, run the SDK against the real daemon handlers and a
local TLS server using a temporary home and certificate:

```sh
SATSPATH_MANAGED_CLAIM_NODE="$(command -v node)" \
  cargo test --locked -p satspathd --bin satspathd chello_alias_only
```

## DNS discovery after claim

Set `domains[domain].dns` with `readPublishedProfile(url, signedProfile, account)`
and `publishTxt(record)`. The first callback must serve or confirm the exact Core
profile at the public HTTPS URL and return the parsed profile. Apply the site's
profile publication policy before serving it. If the profile is unavailable,
return null. Never return the input profile without checking public availability.

Use `createCloudflareTxtPublisher({ zoneId, token, zone: "satspath.com" })`
from `./cloudflare` as `publishTxt`. Configure the token as a server secret.
The DNS record contains a stable SatsPath profile pointer. Compatible clients
can discover an alias before it has payment methods. A pointer alone does not
provide a payment destination to wallets that only implement standard BIP353.
Both hosts can use the same Cloudflare zone unless the subdomain is delegated.

The claim response includes `dns.status` when enabled. A pending status leaves
the alias registered. Hosts can retry publication under the same authenticated
alias lease with the currently registered profile and `publishClaimDns` from the
package root. The publisher leaves existing conflicting DNS records intact.

The `./managed-handler` export composes these pieces for a server or Worker.
Pass the per-domain policies, a session verifier as `authenticate`, the shared
registry, and the private account-scoped transport as `callAccountDaemon`.
Pass `cloudflareDns` and `publishAndReadProfile` to enable publication. Mount
the returned Fetch API handler before the normal site routes. The server
must map authenticated accounts to persistent, independent daemon identities.

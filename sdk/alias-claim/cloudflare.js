/** Mount before the PWA fallback. Only the claim endpoint and challenge path are handled. */
export { createCloudflareTxtPublisher } from "./cloudflare-dns.js";

export function cloudflareClaimRoutes({ publishers, claim }) {
  const json = (value, status) => Response.json(value, {
    status, headers: { "cache-control": "no-store" },
  });
  return async request => {
    const url = new URL(request.url);
    const publisher = publishers.get(url.hostname);
    if (!publisher) return undefined;
    if (url.pathname.startsWith("/.well-known/satspath/authorization/")) {
      return publisher.serve(request);
    }
    if (url.pathname !== "/api/aliases/claim") return undefined;
    if (request.method !== "POST") return json({ error: "Method not allowed" }, 405);
    if (request.headers.get("origin") !== url.origin) {
      return json({ error: "Origin not allowed" }, 403);
    }
    if (request.headers.get("content-type")?.split(";")[0].trim() !== "application/json") {
      return json({ error: "Expected JSON" }, 415);
    }
    try {
      const reader = request.body?.getReader();
      if (!reader) return json({ error: "Missing request body" }, 400);
      const buffer = new Uint8Array(1024);
      let size = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (size + value.length > buffer.length) {
          await reader.cancel();
          return json({ error: "Request too large" }, 413);
        }
        buffer.set(value, size);
        size += value.length;
      }
      const { name, domain } = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(0, size)));
      if (domain !== url.hostname) return json({ error: "Alias domain does not match request host" }, 400);
      const result = await claim({ name, domain, session: request });
      return json({ status: result.status, alias: result.signed_profile?.profile?.alias, dns: result.dns }, 200);
    } catch {
      return json({ error: "Could not claim alias" }, 400);
    }
  };
}

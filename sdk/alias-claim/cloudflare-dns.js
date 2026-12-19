export function createCloudflareTxtPublisher({ zoneId, token, zone, request = fetch }) {
  if (!/^[a-f0-9]{32}$/i.test(zoneId) || !token || !/^[a-z0-9.-]+$/.test(zone)) {
    throw new Error("Invalid Cloudflare DNS configuration");
  }
  const endpoint = `https://api.cloudflare.com/client/v4/zones/${zoneId}/dns_records`;
  const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
  async function call(url, options) {
    const response = await request(url, {
      ...options, headers, redirect: "error", signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) throw new Error("Cloudflare DNS request failed");
    const body = await response.json();
    if (body.success !== true) throw new Error("Cloudflare DNS request failed");
    return body;
  }

  return async record => {
    if (record.type !== "TXT" || !record.name.endsWith(`.${zone}`) ||
        !/^[a-z0-9-]+\.user\._bitcoin-payment\.[a-z0-9.-]+$/.test(record.name)) {
      throw new Error("Record outside the Cloudflare BIP353 namespace");
    }
    const url = new URL(endpoint);
    url.searchParams.set("name.exact", record.name);
    const { result, result_info: pagination } = await call(url, { method: "GET" });
    if (!Array.isArray(result) || (pagination && pagination.total_count !== result.length)) {
      throw new Error("Incomplete Cloudflare DNS record list");
    }
    if (result.length === 0) {
      await call(endpoint, { method: "POST", body: JSON.stringify({ ...record, content: JSON.stringify(record.content) }) });
      return;
    }
    const [existing] = result;
    if (result.length === 1 && existing.type === "TXT" && existing.name === record.name &&
        [record.content, `"${record.content}"`].includes(existing.content)) return;
    throw new Error("Conflicting DNS record");
  };
}

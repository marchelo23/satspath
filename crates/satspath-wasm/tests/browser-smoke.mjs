import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const packageDir = resolve(process.argv[2] ?? "pkg/satspath-wasm");
const chromium = process.env.CHROMIUM ?? "google-chrome";
const browserHome = await mkdtemp(join(tmpdir(), "satspath-browser-"));

const html = `<!doctype html><meta charset="utf-8"><script type="module">
  import init, {
    ChainResolver, derive_identity_keypair_from_seed, quote, sign_profile_json,
  } from "/satspath_wasm.js";

  const fetchLocal = window.fetch.bind(window);
  const check = (condition, description) => { if (!condition) throw new Error(description); };
  try {
    await init();
    const alias = "alice@example.com";
    const keys = derive_identity_keypair_from_seed(new Uint8Array(32).fill(42), 7);
    const address = "bc1qztwy6xen3zdtt7z0vrgapmjtfz8acjkfp5fp7l";
    const profile = {
      alias,
      identity_pubkey: keys.pubkey_hex,
      updated_at: 1700000000,
      sequence: 1,
      methods: [{type: "Onchain", label: "Bitcoin", network: "Mainnet", address}],
    };
    const signed = {profile, signature: sign_profile_json(JSON.stringify(profile), keys.secret_key_hex)};
    keys.free();

    let externalLookups = 0;
    let remote = signed;
    let previousSuffix = false;
    window.fetch = async (input, options) => {
      const url = new URL(input instanceof Request ? input.url : input, location.href);
      if (url.origin === location.origin) return fetchLocal(input, options);
      if (url.href === "https://example.com/.well-known/satspath/alice") {
        externalLookups++;
        return previousSuffix ? new Response(null, {status: 404}) : Response.json(remote);
      }
      if (url.href === "https://example.com/.well-known/satspath/alice.json" && previousSuffix) {
        externalLookups++;
        return Response.json(remote);
      }
      if (url.hostname === "mempool.space") {
        return Response.json({fastestFee: 5, halfHourFee: 4, hourFee: 3, economyFee: 2, minimumFee: 1});
      }
      throw new Error("unexpected network request " + url.href);
    };

    const chain = new ChainResolver();
    const registry = chain.local_registry;
    registry.add_profile(JSON.stringify(signed));
    const resolved = JSON.parse(await chain.resolve_alias("Alice@EXAMPLE.COM"));
    check(resolved.signature === signed.signature, "local profile serialization or alias lookup failed");

    const local = await chain.quote(alias, 1);
    check(local.status === "ok" && local.qr === "bitcoin:" + address + "?amount=0.00000001",
      "local quote did not preserve the one-satoshi amount");
    check(local.recipient.profile_signature_verified && !local.recipient.identifier_verified,
      "browser quote must distinguish profile signature from identifier verification");
    check(externalLookups === 0, "local registry caused an HTTPS profile lookup");

    const resolvedQuote = await quote(alias, 1);
    check(resolvedQuote.status === "ok" && resolvedQuote.qr === local.qr,
      "HTTPS quote did not match the local quote");
    remote = {...signed, profile: {...profile, sequence: 2}};
    check((await quote(alias, 1)).status === "invalid_signature",
      "modified profile should fail signature verification");
    check(externalLookups === 2, "invalid signatures must not try another endpoint");

    remote = signed;
    previousSuffix = true;
    check((await quote(alias, 1)).status === "ok" && externalLookups === 4,
      "legacy .json endpoint should only be used after HTTP 404");

    await fetchLocal("/result", {method: "POST", body: "ok"});
  } catch (error) {
    await fetchLocal("/result", {method: "POST", body: error.stack ?? String(error)});
  }
</script>`;

let report;
const result = new Promise((resolveResult) => { report = resolveResult; });
const server = createServer(async (request, response) => {
  try {
    if (request.url === "/result" && request.method === "POST") {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      report(Buffer.concat(chunks).toString());
      response.end();
      return;
    }
    if (request.url === "/") {
      response.setHeader("Content-Type", "text/html; charset=utf-8");
      response.end(html);
      return;
    }
    const file = request.url.slice(1);
    assert.match(file, /^satspath_wasm(?:_bg)?\.(?:js|wasm)$/);
    response.setHeader("Content-Type", file.endsWith(".wasm") ? "application/wasm" : "text/javascript");
    response.end(await readFile(join(packageDir, file)));
  } catch {
    response.writeHead(404).end();
  }
});

try {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const browser = spawn(chromium, [
    "--headless", "--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
    `--user-data-dir=${browserHome}`, `http://127.0.0.1:${server.address().port}/`,
  ], { stdio: "ignore" });
  const closed = once(browser, "exit");
  let timeout;
  try {
    const browserReport = await Promise.race([
      result,
      closed.then(([code]) => { throw new Error(`Chromium exited before reporting (${code})`); }),
      new Promise((_, reject) => {
        timeout = setTimeout(() => reject(new Error("browser SDK smoke test timed out")), 30_000);
      }),
    ]);
    assert.equal(browserReport, "ok");
    console.log("Compiled browser WASM resolved and quoted a signed profile through both transports.");
  } finally {
    clearTimeout(timeout);
    if (browser.exitCode === null && browser.signalCode === null && browser.pid) {
      browser.kill();
      await closed;
    }
  }
} finally {
  server.closeAllConnections();
  server.close();
  await rm(browserHome, { recursive: true, force: true });
}

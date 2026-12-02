import { execFileSync } from "node:child_process";
import { cp, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";

const crateDir = fileURLToPath(new URL("../", import.meta.url));
const repository = fileURLToPath(new URL("../../../", import.meta.url));
const destination = resolve(process.argv[2] ?? "pkg/release");
const staging = await mkdtemp(join(tmpdir(), "satspath-wasm-release-"));
const brotliBudget = 500_000;

try {
  const builds = {};
  for (const target of ["web", "bundler"]) {
    const directory = join(staging, target);
    execFileSync("wasm-pack", [
      "build", crateDir, "--target", target, "--release", "--out-dir", directory, "--", "--locked",
    ], { stdio: "inherit" });
    builds[target] = directory;
    const wasm = await readFile(join(directory, "satspath_wasm_bg.wasm"));
    const gzip = gzipSync(wasm, { level: 9 }).length;
    const brotli = brotliCompressSync(wasm, {
      params: { [constants.BROTLI_PARAM_QUALITY]: 11 },
    }).length;
    console.log(`${target}: ${wasm.length} bytes WASM, ${gzip} bytes gzip, ${brotli} bytes Brotli`);
    if (brotli >= brotliBudget) {
      throw new Error(`${target} exceeds the ${brotliBudget}-byte Brotli budget`);
    }
  }
  const web = JSON.parse(await readFile(join(builds.web, "package.json"), "utf8"));
  const bundler = JSON.parse(await readFile(join(builds.bundler, "package.json"), "utf8"));

  await mkdir(destination, { recursive: true });
  if ((await readdir(destination)).length !== 0) {
    throw new Error(`Package directory must be empty: ${destination}`);
  }
  const files = ["LICENSE", "README.md", "bundler/"];
  for (const target of ["web", "bundler"]) {
    const output = target === "web" ? destination : join(destination, "bundler");
    await mkdir(output, { recursive: true });
    for (const name of await readdir(builds[target])) {
      if (name.startsWith("satspath_wasm") || name === "snippets") {
        await cp(join(builds[target], name), join(output, name), { recursive: true });
        if (target === "web") files.push(name);
      }
    }
  }
  await cp(join(repository, "LICENSE"), join(destination, "LICENSE"));
  await cp(join(crateDir, "README.md"), join(destination, "README.md"));

  const metadata = {
    name: "@satspath/wasm",
    version: web.version,
    description: "SatsPath browser SDK for signed profiles, DNSSEC discovery, and on-chain quotes",
    license: "MIT",
    repository: { type: "git", url: "https://github.com/satspath/satspath.git" },
    type: "module",
    types: "./satspath_wasm.d.ts",
    module: "./satspath_wasm.js",
    exports: {
      ".": { types: "./satspath_wasm.d.ts", import: "./satspath_wasm.js" },
      "./bundler": {
        types: "./bundler/satspath_wasm.d.ts",
        import: "./bundler/satspath_wasm.js",
      },
    },
    sideEffects: [
      ...(web.sideEffects ?? []),
      ...((bundler.sideEffects ?? []).map((entry) => `./bundler/${entry.replace(/^\.\//, "")}`)),
      "./bundler/satspath_wasm.js",
      "./bundler/satspath_wasm_bg.js",
    ],
    files,
    publishConfig: { access: "public", registry: "https://registry.npmjs.org/" },
  };
  await writeFile(join(destination, "package.json"), JSON.stringify(metadata, null, 2) + "\n");
} finally {
  await rm(staging, { force: true, recursive: true });
}

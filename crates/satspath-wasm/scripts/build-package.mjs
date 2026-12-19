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

const builds = [
  { target: "web", subpath: "", extended: false },
  { target: "bundler", subpath: "bundler", extended: false },
  { target: "web", subpath: "signed-profile", extended: true },
  { target: "bundler", subpath: "signed-profile/bundler", extended: true },
];

try {
  for (const build of builds) {
    const { target, subpath, extended } = build;
    build.directory = join(staging, subpath || "web");
    const features = extended ? ["--features", "signed-profile-handoff"] : [];
    execFileSync("wasm-pack", [
      "build", crateDir, "--target", target, "--release", "--out-dir", build.directory,
      "--", "--locked", ...features,
    ], { stdio: "inherit" });
    const wasm = await readFile(join(build.directory, "satspath_wasm_bg.wasm"));
    const gzip = gzipSync(wasm, { level: 9 }).length;
    const brotli = brotliCompressSync(wasm, {
      params: { [constants.BROTLI_PARAM_QUALITY]: 11 },
    }).length;
    const label = subpath || "web";
    console.log(`${label}: ${wasm.length} bytes WASM, ${gzip} bytes gzip, ${brotli} bytes Brotli`);
    if (!extended && brotli >= brotliBudget) {
      throw new Error(`${label} exceeds the ${brotliBudget}-byte Brotli budget`);
    }
    build.manifest = JSON.parse(await readFile(join(build.directory, "package.json"), "utf8"));
  }
  const version = builds[0].manifest.version;
  if (builds.some(({ manifest }) => manifest.version !== version)) {
    throw new Error("WASM build versions do not match");
  }

  await mkdir(destination, { recursive: true });
  if ((await readdir(destination)).length !== 0) {
    throw new Error(`Package directory must be empty: ${destination}`);
  }
  const files = ["LICENSE", "README.md", "bundler/", "signed-profile/", "wallet/"];
  const exports = {};
  const sideEffects = new Set();
  for (const { subpath, target, directory, manifest } of builds) {
    const output = join(destination, subpath);
    const prefix = subpath ? `./${subpath}/` : "./";
    exports[subpath ? `./${subpath}` : "."] = {
      types: `${prefix}satspath_wasm.d.ts`, import: `${prefix}satspath_wasm.js`,
    };
    for (const entry of manifest.sideEffects ?? []) {
      sideEffects.add(prefix + entry.replace(/^\.\//, ""));
    }
    if (target === "bundler") {
      sideEffects.add(prefix + "satspath_wasm.js");
      sideEffects.add(prefix + "satspath_wasm_bg.js");
    }
    await mkdir(output, { recursive: true });
    for (const name of await readdir(directory)) {
      if (name.startsWith("satspath_wasm") || name === "snippets") {
        await cp(join(directory, name), join(output, name), { recursive: true });
        if (!subpath) files.push(name);
      }
    }
  }
  await cp(join(repository, "LICENSE"), join(destination, "LICENSE"));
  await cp(join(crateDir, "README.md"), join(destination, "README.md"));
  const walletOutput = join(destination, "wallet");
  await mkdir(walletOutput, { recursive: true });
  for (const name of ["index.js", "index.d.ts", "arkade-ownership.js", "arkade-ownership.d.ts"]) {
    await cp(join(repository, "sdk", "wallet-adapter", name), join(walletOutput, name));
  }
  exports["./wallet"] = {
    types: "./wallet/index.d.ts",
    import: "./wallet/index.js",
  };

  const metadata = {
    name: "@satspath/wasm",
    version,
    description: "SatsPath browser SDK for signed profiles, DNSSEC discovery, and on-chain quotes",
    license: "MIT",
    repository: { type: "git", url: "https://github.com/satspath/satspath.git" },
    type: "module",
    types: "./satspath_wasm.d.ts",
    module: "./satspath_wasm.js",
    exports,
    sideEffects: [...sideEffects],
    files,
    publishConfig: { access: "public", registry: "https://registry.npmjs.org/" },
  };
  await writeFile(join(destination, "package.json"), JSON.stringify(metadata, null, 2) + "\n");
} finally {
  await rm(staging, { force: true, recursive: true });
}

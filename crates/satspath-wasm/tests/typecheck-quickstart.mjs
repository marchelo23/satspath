import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const packageDir = resolve(process.argv[2] ?? "pkg/satspath-wasm");
const { name } = JSON.parse(await readFile(join(packageDir, "package.json"), "utf8"));
const source = await readFile(new URL("../../../docs/SDK_QUICKSTART.md", import.meta.url), "utf8");
const examples = [...source.matchAll(/^\x60\x60\x60typescript\n([\s\S]*?)^\x60\x60\x60/gm)];
assert.ok(examples.length >= 2, "Expected the browser SDK quickstart examples");
const project = await mkdtemp(join(tmpdir(), "satspath-quickstart-"));

try {
  await writeFile(join(project, "package.json"), JSON.stringify({ private: true, type: "module" }));
  const pack = JSON.parse(execFileSync("npm", ["pack", packageDir, "--json"], {
    cwd: project, encoding: "utf8",
  }))[0];
  execFileSync("npm", [
    "install", "--ignore-scripts", "--no-audit", "--no-fund", `./${pack.filename}`,
    "typescript@5.9.3", "bip39@3.1.0", "@types/node@24.10.1",
  ], { cwd: project, stdio: "inherit" });
  const files = await Promise.all(examples.map(async ([, code], index) => {
    const filename = `example-${index + 1}.ts`;
    const imports = code.replaceAll('"/satspath-wasm/satspath_wasm.js"', JSON.stringify(name));
    await writeFile(join(project, filename), imports);
    return filename;
  }));
  execFileSync(process.execPath, [
    "node_modules/typescript/bin/tsc", "--strict", "--noEmit",
    "--module", "ESNext", "--moduleResolution", "Bundler", "--target", "ES2022", ...files,
  ], { cwd: project, stdio: "inherit" });
  console.log("Installed the generated WASM tarball and compiled the TypeScript quickstart.");
} finally {
  await rm(project, { recursive: true, force: true });
}

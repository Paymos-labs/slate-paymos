import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { basename, dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import * as esmDefault from "../dist/esm/index.js";
import * as esmServer from "../dist/esm/server.js";

const require = createRequire(import.meta.url);
const cjsDefault = require("../dist/cjs/index.cjs");
const cjsServer = require("../dist/cjs/server.cjs");

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");
const distDir = resolve(rootDir, "dist");

function walk(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else out.push(full);
  }
  return out;
}

test("package.json enforces zero runtime dependencies and optional slate peerDependency", () => {
  const pkg = JSON.parse(readFileSync(resolve(rootDir, "package.json"), "utf8"));
  assert.equal(pkg.name, "slate-paymos");
  assert.equal(pkg.license, "MIT");
  assert.deepEqual(pkg.dependencies, {});
  assert.equal(typeof pkg.peerDependencies?.slate, "string");
  assert.equal(pkg.peerDependenciesMeta?.slate?.optional, true);
  assert.equal(pkg.sideEffects, false);
  assert.equal(pkg.exports["."].import.default, "./dist/esm/index.js");
  assert.equal(pkg.exports["."].require.default, "./dist/cjs/index.cjs");
  assert.equal(pkg.exports["./server"].import.default, "./dist/esm/server.js");
  assert.equal(pkg.exports["./server"].require.default, "./dist/cjs/server.cjs");
});

test(".gitattributes pins tests/fixtures/contract.json -text AFTER *.json text eol=lf", () => {
  const attrs = readFileSync(resolve(rootDir, ".gitattributes"), "utf8");
  const jsonIdx = attrs.indexOf("*.json text eol=lf");
  const pinIdx = attrs.indexOf("tests/fixtures/contract.json -text");
  assert.ok(jsonIdx >= 0, "Expected *.json text eol=lf in .gitattributes");
  assert.ok(pinIdx > jsonIdx, "Expected tests/fixtures/contract.json -text AFTER *.json text eol=lf");
});

test("Dual ESM and CJS entrypoints export identical APIs for both default and ./server", () => {
  const esmDefaultKeys = Object.keys(esmDefault).sort();
  const cjsDefaultKeys = Object.keys(cjsDefault).sort();
  assert.deepEqual(cjsDefaultKeys, esmDefaultKeys);

  const esmServerKeys = Object.keys(esmServer).sort();
  const cjsServerKeys = Object.keys(cjsServer).sort();
  assert.deepEqual(cjsServerKeys, esmServerKeys);

  // Browser default entrypoint must NOT expose server-only signing/client/webhook symbols
  assert.equal("PaymosMerchantSigner" in esmDefault, false);
  assert.equal("PaymosServerClient" in esmDefault, false);
  assert.equal("verifyPaymosWebhook" in esmDefault, false);
  assert.equal("createPaymosWebhookHandler" in esmDefault, false);

  // Server entrypoint exposes all server-only + shared symbols
  assert.equal(typeof esmServer.PaymosMerchantSigner, "function");
  assert.equal(typeof esmServer.PaymosServerClient, "function");
  assert.equal(typeof esmServer.verifyPaymosWebhook, "function");
  assert.equal(typeof esmServer.createPaymosWebhookHandler, "function");
  assert.equal(typeof esmDefault.withPaymos, "function");
  assert.equal(typeof cjsDefault.withPaymos, "function");
});

test("Emitted dist/ artifacts have ZERO slate imports and ZERO node:*/Buffer/process in browser modules", () => {
  const allDist = walk(distDir);
  assert.ok(allDist.length > 0);

  const SLATE_IMPORT_RE = /\b(?:require\s*\(|from\s+|import\s*\(?)\s*["']slate(?:\/|["'])/;
  for (const file of allDist) {
    if (file.endsWith(".map")) {
      assert.fail(`Unexpected map file in dist/: ${file}`);
    }
    if (
      file.endsWith(".js") ||
      file.endsWith(".cjs") ||
      file.endsWith(".d.ts") ||
      file.endsWith(".d.cts")
    ) {
      const content = readFileSync(file, "utf8");
      assert.equal(SLATE_IMPORT_RE.test(content), false, `Forbidden slate import in ${file}`);
    }
  }

  const BROWSER_FILES = new Set([
    "index.js",
    "index.cjs",
    "index.d.ts",
    "index.d.cts",
    "catalog.js",
    "catalog.d.ts",
    "checkoutUrl.js",
    "checkoutUrl.d.ts",
    "plugin.js",
    "plugin.d.ts",
    "problemDetails.js",
    "problemDetails.d.ts",
    "reconcile.js",
    "reconcile.d.ts",
    "redactor.js",
    "redactor.d.ts",
    "serialize.js",
    "serialize.d.ts",
    "slateTypes.js",
    "slateTypes.d.ts",
    "transforms.js",
    "transforms.d.ts",
    "types.js",
    "types.d.ts",
  ]);
  const NODE_BUILTIN_RE = /\b(?:require\s*\(|from\s+|import\s*\(?)\s*["']node:/;
  const NODE_GLOBAL_RE = /\b(?:Buffer|process)\b/;

  for (const file of allDist) {
    if (!BROWSER_FILES.has(basename(file))) continue;
    const raw = readFileSync(file, "utf8");
    const codeOnly = raw.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
    assert.equal(NODE_BUILTIN_RE.test(codeOnly), false, `Forbidden node:* import in ${file}`);
    assert.equal(NODE_GLOBAL_RE.test(codeOnly), false, `Forbidden Buffer/process in ${file}`);
  }
});

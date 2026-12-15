#!/usr/bin/env node
// JSON-lines driver over the *compiled* entry (wasm/js), the counterpart of
// driver.exe for differential.py:
//   node compiled_driver.mjs <typesec_wasm_js.bc.js | typesec_wasm_js.bc.wasm.js>
import { createInterface } from "node:readline";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const require = createRequire(import.meta.url);
require(resolve(process.argv[2]));
for (let i = 0; globalThis.typesecWasmCall === undefined; i++) {
  if (i > 2000) throw new Error("module did not initialise");
  await new Promise((r) => setTimeout(r, 5));
}
const out = [];
for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
  let op = "";
  try { const v = JSON.parse(line); if (typeof v.op === "string") op = v.op; } catch {}
  process.stdout.write(globalThis.typesecWasmCall(op, line) + "\n");
}

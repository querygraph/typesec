// Runs the Rust crate's smoke.mjs scenario through js/typesec_wasm.mjs.
// Given the compiled module (typesec_wasm_js.bc.js or .bc.wasm.js, built
// with TYPESEC_WASM=1), it goes through the shim's own load(). Given
// test/driver.exe, globalThis.typesecWasmCall is backed by the natively built
// dispatcher (the same Typesec_wasm.Dispatch code the wasm build exports): a
// worker thread talks to the driver and the main thread blocks on
// Atomics.wait, so calls are synchronous as they are against wasm.
//
//   node shim_test.mjs <path to driver.exe | compiled module>
import { Worker } from "node:worker_threads";
import { resolve } from "node:path";

const driver = resolve(process.argv[2]);
const compiled = driver.endsWith(".js");
let worker;
if (!compiled) {
  const shared = new SharedArrayBuffer(4 + 4 + (1 << 20));
  const flag = new Int32Array(shared, 0, 1);
  const len = new Int32Array(shared, 4, 1);
  const bytes = new Uint8Array(shared, 8);
  worker = new Worker(
    `const { workerData, parentPort } = require("node:worker_threads");
     const { spawn } = require("node:child_process");
     const { shared, driver } = workerData;
     const flag = new Int32Array(shared, 0, 1), len = new Int32Array(shared, 4, 1), bytes = new Uint8Array(shared, 8);
     const child = spawn(driver, [], { stdio: ["pipe", "pipe", "inherit"] });
     child.on("error", (e) => { console.error("driver failed to start:", e.message); process.exit(2); });
     let buf = "";
     child.stdout.on("data", (d) => {
       buf += d;
       const i = buf.indexOf("\\n");
       if (i < 0) return;
       const line = Buffer.from(buf.slice(0, i)); buf = buf.slice(i + 1);
       bytes.set(line); len[0] = line.length; Atomics.store(flag, 0, 1); Atomics.notify(flag, 0);
     });
     parentPort.on("message", (line) => child.stdin.write(line + "\\n"));`,
    { eval: true, workerData: { shared, driver } },
  );
  globalThis.typesecWasmCall = (op, request) => {
    Atomics.store(flag, 0, 0);
    worker.postMessage(JSON.stringify({ ...JSON.parse(request), op }));
    while (Atomics.wait(flag, 0, 0, 10000) === "timed-out") throw new Error("driver did not answer");
    return new TextDecoder().decode(bytes.slice(0, len[0]));
  };
}
const { load } = await import("../js/typesec_wasm.mjs");
const { WasmGate, WasmToolGate, WasmMemoryVault } = await load(compiled ? driver : "data:text/javascript,");

let failures = 0;
const check = (name, ok) => { if (!ok) { failures++; console.log("FAIL", name); } };

// ---- smoke.mjs ----
const policy = `
roles:
  - name: analyst
    permissions: [read]
    resources: ["reports/*"]
assignments:
  - subject: "agent:analyst"
    roles: [analyst]
`;
const gate = new WasmToolGate(policy, "rbac", JSON.stringify([
  { tool: "read_report", action: "read", resource: "reports/unspecified", resource_arg: "report" },
  { tool: "wipe_disk", action: "execute", resource: "infra/disk" },
]));
const completion = { tool_calls: [
  { id: "c1", function: { name: "read_report", arguments: '{"report":"reports/q1"}' } },
  { id: "c2", function: { name: "wipe_disk", arguments: "{}" } },
] };
const report = JSON.parse(gate.guard_json("agent:analyst", JSON.stringify(completion), "openai"));
check("guard allowed", JSON.stringify(report.filter((r) => r.allowed).map((r) => r.tool_name)) === '["read_report"]');
check("guard blocked", JSON.stringify(report.filter((r) => !r.allowed).map((r) => r.tool_name)) === '["wipe_disk"]');
const filtered = JSON.parse(gate.filter_tools("agent:analyst",
  JSON.stringify([{ name: "read_report" }, { name: "wipe_disk" }, { name: "ghost" }]), "anthropic"));
check("listing filtered", filtered.length === 1 && filtered[0].name === "read_report");
check("gate decision", JSON.parse(new WasmGate(policy, "rbac").check("agent:analyst", "read", "reports/q1")).allowed === true);

const memPolicy = `
roles:
  - name: keeper
    permissions: [read, write, delete]
    resources: ["memory/**"]
assignments:
  - subject: "agent:js"
    roles: [keeper]
`;
const vault = new WasmMemoryVault(memPolicy, "rbac");
const { id } = JSON.parse(vault.remember("agent:js", "memory/user:alice/profile", "likes wasm"));
const mem = JSON.parse(vault.recall("agent:js", "memory/user:alice/profile"));
const memPublic = JSON.parse(vault.recall("agent:js", "memory/user:alice/profile", null, "public"));
const gone = JSON.parse(vault.forget("agent:js", "memory/user:alice/profile", [id]));
check("memory roundtrip", mem.hits.length === 1 && memPublic.redacted.length === 1 && gone.forgotten.length === 1);

// ---- the JS-visible error and option conventions ----
const threw = (f) => { try { f(); return null; } catch (e) { return e instanceof Error ? e.message : "not an Error"; } };
check("graph refused with the Rust message",
  threw(() => new WasmGate(policy, "graph")) === "unknown policy format 'graph' (wasm supports rbac and odrl)");
check("bad arguments throw",
  threw(() => gate.check_tool("agent:analyst", "read_report", "[")) === "arguments are not valid JSON: EOF while parsing a list at line 1 column 1");
check("stranger denied by memory", threw(() => vault.recall("agent:stranger", "memory/user:alice/profile")) !== null);
check("undefined and null purpose agree",
  gate.check_tool("agent:analyst", "read_report", '{"report":"reports/q1"}') ===
  gate.check_tool("agent:analyst", "read_report", '{"report":"reports/q1"}', null));

worker?.terminate();
if (failures) { console.log(`${failures} shim failures`); process.exit(1); }
console.log("wasm JS shim tests passed");

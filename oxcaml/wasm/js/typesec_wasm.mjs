// The typesec-wasm JavaScript API (WasmGate, WasmToolGate, WasmMemoryVault),
// with the constructors, methods and thrown Errors of the Rust crate's
// wasm-bindgen classes, over the OxCaml build's single entry point
// globalThis.typesecWasmCall(op, requestJson) -> {"ok": text} | {"err": msg}.
//
//   import { load } from "./typesec_wasm.mjs";
//   const { WasmGate, WasmToolGate, WasmMemoryVault } =
//     await load("./typesec_wasm_js.bc.wasm.js");   // or the .bc.js build

let nextHandle = 1;
const registry = new FinalizationRegistry((h) => globalThis.typesecWasmCall("free", JSON.stringify({ h })));

function call(op, request) {
  const answer = JSON.parse(globalThis.typesecWasmCall(op, JSON.stringify(request)));
  if ("err" in answer) throw new Error(answer.err);
  return answer.ok;
}

// Rust's Option<String> parameters: undefined and null both mean None.
const opt = (v) => (v === undefined || v === null ? undefined : String(v));

class Handle {
  constructor(op, request) {
    this.h = `h${nextHandle++}`;
    call(op, { ...request, h: this.h });
    registry.register(this, this.h);
  }
}

export class WasmGate extends Handle {
  constructor(policyYaml, format) {
    super("gate_new", { policy: policyYaml, format });
  }
  check(subject, action, resource, purpose) {
    return call("gate_check", { h: this.h, subject, action, resource, purpose: opt(purpose) });
  }
}

export class WasmToolGate extends Handle {
  constructor(policyYaml, format, bindingsJson) {
    super("tool_new", { policy: policyYaml, format, bindings: bindingsJson });
  }
  check_tool(subject, toolName, argumentsJson, purpose) {
    return call("check_tool", { h: this.h, subject, tool: toolName, arguments: opt(argumentsJson), purpose: opt(purpose) });
  }
  guard_json(subject, payloadJson, dialect, purpose) {
    return call("guard_json", { h: this.h, subject, payload: payloadJson, dialect, purpose: opt(purpose) });
  }
  filter_tools(subject, toolsJson, dialect, purpose) {
    return call("filter_tools", { h: this.h, subject, tools: toolsJson, dialect, purpose: opt(purpose) });
  }
}

export class WasmMemoryVault extends Handle {
  constructor(policyYaml, format) {
    super("mem_new", { policy: policyYaml, format });
  }
  remember(subject, space, text, kind) {
    return call("remember", { h: this.h, subject, space, text, kind: opt(kind) });
  }
  recall(subject, space, query, clearance) {
    return call("recall", { h: this.h, subject, space, query: opt(query), clearance: opt(clearance) });
  }
  forget(subject, space, ids) {
    return call("forget", { h: this.h, subject, space, ids: Array.from(ids, String) });
  }
}

// Load the compiled module (js_of_ocaml output runs synchronously;
// wasm_of_ocaml output instantiates asynchronously), then return the classes.
// In a browser it is added as a classic <script>: the wasm loader finds its
// .assets directory through document.currentScript, which modules lack.
export async function load(path) {
  if (globalThis.typesecWasmCall === undefined) {
    if (typeof document !== "undefined") {
      await new Promise((resolve, reject) => {
        const script = document.createElement("script");
        script.src = new URL(path, document.baseURI).href;
        script.onload = resolve;
        script.onerror = () => reject(new Error(`could not load ${path}`));
        document.head.append(script);
      });
    } else {
      await import(path);
    }
  }
  for (let i = 0; globalThis.typesecWasmCall === undefined; i++) {
    if (i > 2000) throw new Error("typesec wasm module did not initialise");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  return { WasmGate, WasmToolGate, WasmMemoryVault };
}

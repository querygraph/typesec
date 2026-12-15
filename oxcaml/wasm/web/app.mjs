// The page's logic: compile the policy into a WasmGate, a WasmToolGate and a
// WasmMemoryVault (typesec_wasm.mjs over the wasm_of_ocaml build) and wire
// them to the three panels. Every answer is computed in the browser.
import { load } from "../js/typesec_wasm.mjs";

const $ = (id) => document.getElementById(id);

// ---- examples ---------------------------------------------------------------

const RBAC = `# Roles, inheritance and glob resources (policies/rbac-example.yaml),
# plus a memory keeper for the memory panel.
roles:
  - name: analyst
    permissions: [read, read_sensitive]
    resources: ["reports/*", "metrics/*", "dashboards/*"]
  - name: engineer
    permissions: [read, write, execute]
    resources: ["code/*", "infra/*", "builds/*"]
  - name: admin
    inherits: [analyst, engineer]
    permissions: [delete, delegate]
    resources: ["*"]
  - name: memory_keeper
    permissions: [read, write, delete]
    resources: ["memory/**"]

assignments:
  - subject: "agent:data-pipeline"
    roles: [analyst]
  - subject: "agent:deploy-bot"
    roles: [engineer]
  - subject: "agent:root"
    roles: [admin]
  - subject: "agent:js"
    roles: [memory_keeper]
`;

const ODRL = `# Purpose-constrained permissions and an absolute prohibition
# (policies/odrl-example.yaml). Prohibitions take precedence.
policies:
  - uid: "policy:ai-agent-analytics"
    type: Set
    rules:
      - type: permission
        assignee: "agent:summarizer"
        action: read
        target: "asset:customer-data"
        constraints:
          - leftOperand: purpose
            operator: eq
            rightOperand: "analytics"
      - type: permission
        assignee: "agent:summarizer"
        action: "ai:infer"
        target: "asset:customer-data"
        constraints:
          - leftOperand: purpose
            operator: isPartOf
            rightOperand: "analytics, audit, reporting"
      - type: prohibition
        assignee: "agent:summarizer"
        action: exfiltrate
        target: "asset:customer-data"
`;

const BINDINGS = {
  rbac: [
    { tool: "read_report", action: "read", resource: "reports/unspecified", resource_arg: "report" },
    { tool: "deploy_service", action: "execute", resource: "infra/prod" },
  ],
  odrl: [
    { tool: "read_customers", action: "read", resource: "asset:customer-data" },
    { tool: "export_customers", action: "ai:exfiltrate", resource: "asset:customer-data" },
  ],
};

const DEFAULTS = {
  rbac: { gate: ["agent:data-pipeline", "read", "reports/q1", ""], agent: "agent:data-pipeline", purpose: "" },
  odrl: { gate: ["agent:summarizer", "read", "asset:customer-data", "analytics"], agent: "agent:summarizer", purpose: "analytics" },
};

// One model turn with two tool calls, written in each dialect.
function samplePayload(dialect, calls) {
  const [a, b] = calls;
  switch (dialect) {
    case "openai":
      return { tool_calls: [
        { id: "call_1", type: "function", function: { name: a.name, arguments: JSON.stringify(a.args) } },
        { id: "call_2", type: "function", function: { name: b.name, arguments: JSON.stringify(b.args) } } ] };
    case "anthropic":
      return { role: "assistant", content: [
        { type: "text", text: "Let me do that." },
        { type: "tool_use", id: "toolu_1", name: a.name, input: a.args },
        { type: "tool_use", id: "toolu_2", name: b.name, input: b.args } ] };
    case "langchain":
      return { tool_calls: [{ id: "lc_1", name: a.name, args: a.args }, { id: "lc_2", name: b.name, args: b.args }] };
    case "pydantic-ai":
      return { parts: [
        { part_kind: "tool-call", tool_call_id: "pyd_1", tool_name: a.name, args: a.args },
        { part_kind: "tool-call", tool_call_id: "pyd_2", tool_name: b.name, args: b.args } ] };
    case "mcp":
      return [
        { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: a.name, arguments: a.args } },
        { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: b.name, arguments: b.args } } ];
  }
}

const SAMPLE_CALLS = {
  rbac: [{ name: "read_report", args: { report: "reports/q1" } }, { name: "deploy_service", args: {} }],
  odrl: [{ name: "read_customers", args: {} }, { name: "export_customers", args: { to: "s3://elsewhere" } }],
};

// ---- rendering --------------------------------------------------------------

const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

function verdict(allowed, title, meta, raw) {
  const v = el("div", `verdict ${allowed ? "allow" : "deny"}`);
  const head = el("div");
  head.append(el("b", "", allowed ? "ALLOW" : "DENY"), document.createTextNode(` ${title}`));
  v.append(head);
  for (const m of meta.filter(Boolean)) v.append(el("div", "meta", m));
  if (raw !== undefined) {
    const d = el("details");
    d.append(el("summary", "", "JSON"), el("pre", "", JSON.stringify(raw, null, 2)));
    v.append(d);
  }
  return v;
}

const show = (id, ...nodes) => $(id).replaceChildren(...nodes);
const fail = (id, e) => show(id, el("div", "error", e instanceof Error ? e.message : String(e)));
const opt = (v) => (v.trim() === "" ? undefined : v.trim());

// ---- state ------------------------------------------------------------------

let api, gate, tools, vault;

// A panel works only if its own object compiled (bad bindings break only
// the tool gate).
function enablePanels() {
  $("g-check").disabled = gate === undefined;
  $("t-guard").disabled = tools === undefined;
  $("m-remember").disabled = $("m-recall").disabled = vault === undefined;
}

function compile() {
  const policy = $("policy").value, format = $("format").value;
  gate = tools = vault = undefined;
  try {
    gate = new api.WasmGate(policy, format);
    vault = new api.WasmMemoryVault(policy, format);
    show("policy-out", el("div", "meta", `Compiled as ${format}.`));
    try {
      tools = new api.WasmToolGate(policy, format, $("t-bindings").value);
      show("t-out");
    } catch (e) {
      fail("t-out", e);
    }
  } catch (e) {
    gate = vault = undefined;
    fail("policy-out", e);
  }
  enablePanels();
}

function loadPreset() {
  const p = $("preset").value;
  $("policy").value = p === "rbac" ? RBAC : ODRL;
  $("format").value = p;
  $("t-bindings").value = JSON.stringify(BINDINGS[p], null, 2);
  const d = DEFAULTS[p];
  [$("g-subject").value, $("g-action").value, $("g-resource").value, $("g-purpose").value] = d.gate;
  $("t-subject").value = d.agent;
  $("t-purpose").value = d.purpose;
  $("t-payload").value = JSON.stringify(samplePayload($("t-dialect").value, SAMPLE_CALLS[p]), null, 2);
  for (const o of ["g-out", "t-out", "m-out"]) show(o);
  compile();
}

// ---- panels -----------------------------------------------------------------

function check() {
  try {
    const d = JSON.parse(gate.check($("g-subject").value, $("g-action").value, $("g-resource").value, opt($("g-purpose").value)));
    show("g-out", verdict(d.allowed, `${d.subject} → ${d.action} on ${d.resource}`, [d.reason], d));
  } catch (e) { fail("g-out", e); }
}

function guard() {
  try {
    const report = JSON.parse(tools.guard_json($("t-subject").value, $("t-payload").value, $("t-dialect").value, opt($("t-purpose").value)));
    if (report.length === 0) return show("t-out", el("div", "meta", "No tool calls in this payload."));
    show("t-out", ...report.map((r) => verdict(r.allowed, r.tool_name,
      [r.action ? `${r.action} on ${r.resource}` : "", r.reason, r.denial ? "A denial message is ready to send back to the model (see JSON)." : ""], r)));
  } catch (e) { fail("t-out", e); }
}

function remember() {
  try {
    const { id } = JSON.parse(vault.remember($("m-subject").value, $("m-space").value, $("m-text").value, $("m-kind").value));
    show("m-out", el("div", "meta", `Remembered as ${id}.`));
  } catch (e) { fail("m-out", e); }
}

function recall() {
  try {
    const subject = $("m-subject").value, space = $("m-space").value;
    const r = JSON.parse(vault.recall(subject, space, opt($("m-query").value), opt($("m-clearance").value)));
    const rows = [];
    for (const h of r.hits) {
      const row = el("div", "verdict allow mem-item");
      const text = el("div");
      text.append(el("b", "", h.text), document.createTextNode(" "), el("span", "tag", `${h.kind} · ${h.label}`));
      const forget = el("button", "secondary", "Forget");
      forget.onclick = () => {
        try { vault.forget(subject, space, [h.id]); recall(); } catch (e) { fail("m-out", e); }
      };
      row.append(text, forget);
      rows.push(row);
    }
    for (const h of r.redacted) {
      const row = el("div", "verdict deny");
      row.append(el("b", "", "REDACTED"), document.createTextNode(` ${/^[aeiou]/.test(h.label) ? "an" : "a"} ${h.label} memory is above this clearance`));
      rows.push(row);
    }
    show("m-out", ...(rows.length ? rows : [el("div", "meta", "Nothing remembered in this space.")]));
  } catch (e) { fail("m-out", e); }
}

// ---- start ------------------------------------------------------------------

try {
  api = await load("../js/typesec_wasm_js.bc.wasm.js");
  $("status").textContent = "WebAssembly module loaded.";
  $("status").className = "ready";
} catch (e) {
  $("status").textContent = `Could not load the WebAssembly module: ${e.message}`;
  $("status").className = "failed";
  throw e;
}

$("preset").onchange = loadPreset;
$("format").onchange = compile;
let timer;
for (const id of ["policy", "t-bindings"]) $(id).oninput = () => { clearTimeout(timer); timer = setTimeout(compile, 300); };
$("t-dialect").onchange = () => {
  $("t-payload").value = JSON.stringify(samplePayload($("t-dialect").value, SAMPLE_CALLS[$("preset").value]), null, 2);
};
$("g-check").onclick = check;
$("t-guard").onclick = guard;
$("m-remember").onclick = remember;
$("m-recall").onclick = recall;
loadPreset();

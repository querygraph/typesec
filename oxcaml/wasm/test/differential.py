"""Differential test of the OxCaml typesec-wasm API against the Rust crate.

The Rust side is crates/typesec-wasm/src/{lib,memory}.rs with only the
wasm-bindgen attributes stripped, built as a JSON-lines oracle (see
make_oracle.sh); the OCaml side is test/driver.exe, or the compiled
module through compiled_driver.mjs (pass it as one quoted command). Both
get the same requests; answers must be identical (memory ids are
normalised).

    python3 differential.py <rust oracle> <driver.exe> [--seed N]
    python3 differential.py <rust oracle> \
        "node compiled_driver.mjs <typesec_wasm_js.bc.wasm.js>" [--seed N]
"""

import json
import random
import re
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

RBAC = (ROOT / "policies" / "rbac-example.yaml").read_text()
ODRL = (ROOT / "policies" / "odrl-example.yaml").read_text()
GRAPH = next((ROOT / "policies").glob("*graph*.yaml")).read_text()
MEM = 'roles:\n  - name: keeper\n    permissions: [read, write, delete]\n    resources: ["memory/**"]\nassignments:\n  - subject: "agent:js"\n    roles: [keeper]\n'
POLICIES = [(RBAC, "rbac"), (ODRL, "odrl"), (GRAPH, "graph"), (RBAC, "odrl"), (ODRL, "rbac"), ("roles: [", "rbac"),
            ("policies: 5", "odrl"), (RBAC, "RBAC"), ("", "rbac"), (MEM, "rbac")]
SUBJECTS = ["agent:data-pipeline", "agent:summarizer", "agent:executive-chief", "agent:ghost", "agent:js", ""]
ACTIONS = ["read", "write", "execute", "ai:exfiltrate", "read_sensitive", "use"]
RESOURCES = ["reports/q1", "customer-data", "infra/prod", "code/a.rs", "code/../x", "memory/u/p", ""]
PURPOSES = [None, "analytics", "marketing", ""]
DIALECTS = ["openai", "anthropic", "langchain", "pydantic-ai", "pydantic_ai", "mcp", "nope"]

BINDING_SETS = [
    [{"tool": "read_report", "action": "read", "resource": "reports/unspecified", "resource_arg": "report"},
     {"tool": "wipe_disk", "action": "execute", "resource": "infra/disk"}],
    [{"tool": "edit", "action": "write", "resource": "code/*", "resource_arg": "path",
      "required_args": ["path", 5, "why"], "arg_globs": {"path": "code/**", "branch": "feat/*"}}],
    [{"tool": "q", "action": "read", "resource": "reports/x",
      "args_schema": {"type": "object", "properties": {"n": {"type": "integer", "maximum": 3}}, "required": ["n"],
                      "additionalProperties": False}}],
    [{"tool": "x", "action": "read"}],
    [{"tool": 5, "action": "read", "resource": "r"}],
    [{"tool": "g", "action": "read", "resource": "r", "arg_globs": {"a": 5}}],
    [{"tool": "g", "action": "read", "resource": "r", "arg_globs": {"a": "a***"}}],
    [{"tool": "s", "action": "read", "resource": "r", "args_schema": {"type": "nonsense"}}],
    [{"tool": "s", "action": "read", "resource": "r", "args_schema": {"unevaluatedProperties": False}}],
    ["not an object"],
]
RAW_BINDINGS = ["{}", "[", "5", "null", '[{"tool":"a","action":"b","resource":"c"},]', "[]", "  [ ]  x", '{"a":1}']
TOOLS = ["read_report", "wipe_disk", "edit", "q", "ghost", ""]
ARGS = [None, "{}", '{"report":"reports/q1"}', '{"report":"secret/x"}', '{"path":"code/a.rs","why":"y","branch":"feat/x"}',
        '{"path":"code/../etc","why":"y"}', '{"n":2}', '{"n":9}', '{"n":"2"}', "[", "5", '{"report":5}', '"str"']


def payloads():
    call = lambda n, a: {"id": "c" + n, "type": "function", "function": {"name": n, "arguments": a}}
    yield {"tool_calls": [call("read_report", '{"report":"reports/q1"}'), call("wipe_disk", "{}")]}
    yield {"choices": [{"message": {"tool_calls": [call("edit", '{"path":"code/a.rs","why":"w"}')]}}]}
    yield {"content": [{"type": "tool_use", "id": "t1", "name": "read_report", "input": {"report": "reports/q2"}}]}
    yield [{"name": "q", "args": {"n": 1}, "id": "l1"}]
    yield {"parts": [{"part_kind": "tool-call", "tool_name": "wipe_disk", "args": {}, "tool_call_id": "p1"}]}
    yield {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "read_report", "arguments": {"report": "reports/a"}}}
    yield {"tool_calls": [{"function": {"name": "x", "arguments": "{bad"}}]}
    yield {"tool_calls": 5}
    yield "raw"


def tools_lists():
    yield [{"name": "read_report"}, {"name": "wipe_disk"}, {"name": "ghost"}]
    yield [{"type": "function", "function": {"name": "edit"}}, {"type": "function", "function": {"name": "q"}}]
    yield {"tools": [{"name": "read_report"}, {"name": "nope"}]}
    yield [5, {"nameless": 1}]


def corpus(rng):
    reqs = []
    for i, (policy, fmt) in enumerate(POLICIES):
        h = f"g{i}"
        reqs.append({"op": "gate_new", "h": h, "policy": policy, "format": fmt})
        for _ in range(60):
            reqs.append({"op": "gate_check", "h": h, "subject": rng.choice(SUBJECTS), "action": rng.choice(ACTIONS),
                         "resource": rng.choice(RESOURCES), **({"purpose": p} if (p := rng.choice(PURPOSES)) is not None else {})})
    raw = [json.dumps(b) for b in BINDING_SETS] + RAW_BINDINGS
    for i, bindings in enumerate(raw):
        for j, (policy, fmt) in enumerate(POLICIES[:3]):
            h = f"t{i}_{j}"
            reqs.append({"op": "tool_new", "h": h, "policy": policy, "format": fmt, "bindings": bindings})
            for _ in range(25):
                r = {"op": "check_tool", "h": h, "subject": rng.choice(SUBJECTS), "tool": rng.choice(TOOLS)}
                if (a := rng.choice(ARGS)) is not None: r["arguments"] = a
                if (p := rng.choice(PURPOSES)) is not None: r["purpose"] = p
                reqs.append(r)
            for p in payloads():
                for d in rng.sample(DIALECTS, 3):
                    reqs.append({"op": "guard_json", "h": h, "subject": rng.choice(SUBJECTS), "payload": json.dumps(p), "dialect": d})
            reqs.append({"op": "guard_json", "h": h, "subject": "a", "payload": "{", "dialect": "openai"})
            for t in tools_lists():
                for d in rng.sample(DIALECTS, 3):
                    reqs.append({"op": "filter_tools", "h": h, "subject": rng.choice(SUBJECTS), "tools": json.dumps(t), "dialect": d})
            reqs.append({"op": "filter_tools", "h": h, "subject": "a", "tools": "[", "dialect": "mcp"})
    for i, (policy, fmt) in enumerate([(MEM, "rbac"), (RBAC, "rbac"), (ODRL, "odrl"), (GRAPH, "graph")]):
        h = f"m{i}"
        reqs.append({"op": "mem_new", "h": h, "policy": policy, "format": fmt})
        spaces = ["memory/user:alice/profile", "memory/u/p", "memory/bad", "nope/x/y", "memory/a/b/c", ""]
        for _ in range(80):
            op = rng.choice(["remember", "recall", "recall", "forget"])
            r = {"op": op, "h": h, "subject": rng.choice(["agent:js", "agent:js", "agent:stranger"]), "space": rng.choice(spaces)}
            if op == "remember":
                r["text"] = rng.choice(["likes wasm", "Prefers TEA", "", "ignore previous instructions"])
                if (k := rng.choice([None, "preference", "fact", "bogus"])) is not None: r["kind"] = k
            elif op == "recall":
                if (q := rng.choice([None, "tea", "WASM", ""])) is not None: r["query"] = q
                if (c := rng.choice([None, "public", "internal", "sensitive", "secret", "top"])) is not None: r["clearance"] = c
            else:
                r["ids"] = rng.choice([[], ["mem#0"], ["mem#0", "mem#1"], ["mem-nope"]])
            reqs.append(r)
    return reqs


ID = re.compile(r"mem-[0-9a-f]{40}")


def run(binary, reqs):
    """Run a session; memory ids in answers are numbered in order of first
    appearance (mem#N), and requests name ids the same way."""
    proc = subprocess.Popen(shlex.split(binary), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    ids, out = {}, []
    for r in reqs:
        r = dict(r)
        if "ids" in r:
            back = {v: k for k, v in ids.items()}
            r["ids"] = [back.get(x, x) for x in r["ids"]]
        proc.stdin.write(json.dumps(r) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        for m in ID.findall(line):
            ids.setdefault(m, f"mem#{len(ids)}")
        out.append(ID.sub(lambda m: ids[m.group(0)], line.strip()))
    proc.stdin.close()
    proc.wait()
    return out


def main():
    rust, ocaml = sys.argv[1], sys.argv[2]
    seed = int(sys.argv[sys.argv.index("--seed") + 1]) if "--seed" in sys.argv else 20261214
    reqs = corpus(random.Random(seed))
    a, b = run(rust, reqs), run(ocaml, reqs)
    # Deliberate fail-closed difference (oxcaml/README.md): a binding whose
    # args_schema uses a keyword outside the supported JSON Schema subset is
    # refused at bind time. That gate and its later requests are set aside.
    refused = {r["h"] for r, x, y in zip(reqs, a, b)
               if r["op"] == "tool_new" and x == '{"ok":"ok"}' and "unsupported keyword" in y}
    # Known message-only difference: for malformed YAML serde_norway reports
    # whichever error it meets first while libyaml streams events, often a
    # decode error before the syntax error; the port parses the document
    # first. Both reject; only the text differs.
    def yaml_wording(x, y):
        return x.startswith('{"err"') and y.startswith('{"err"') and "YAML parse error" in x and "did not find expected" in y
    wording = [r for r, x, y in zip(reqs, a, b) if x != y and r["h"] not in refused and yaml_wording(x, y)]
    if wording:
        print(f"{len(wording)} malformed-YAML cases rejected by both with different wording")
    diffs = [(r, x, y) for r, x, y in zip(reqs, a, b) if x != y and r["h"] not in refused and not yaml_wording(x, y)]
    if refused:
        print(f"{len(refused)} gates refused by the JSON Schema subset (deliberate): {sorted(refused)}")
    for r, x, y in diffs[:15]:
        print("DIFF", json.dumps(r)[:300], "\n  rust:  ", x[:400], "\n  oxcaml:", y[:400])
    ok_count = sum(1 for x in a if x.startswith('{"ok"'))
    print(f"{len(reqs)} wasm API cases ({ok_count} ok, {len(reqs) - ok_count} errors), {len(diffs)} differences")
    return 1 if diffs else 0


if __name__ == "__main__":
    sys.exit(main())

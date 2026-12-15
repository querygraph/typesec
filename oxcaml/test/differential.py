"""Differential test: run one case corpus through a `typesec` backend and
print one JSON line per case. Run it once with the Rust (PyO3) extension and
once with the OxCaml backend on PYTHONPATH, then diff the outputs:

    PYTHONPATH=<rust build>  python3 differential.py > rust.jsonl
    PYTHONPATH=<this repo>/crates/typesec-python/python python3 differential.py > ox.jsonl
    python3 differential.py --compare rust.jsonl ox.jsonl

Memory ids are random by design, so they are replaced by their ordinal.
Exception messages are compared exactly; the comparison reports a message
difference separately from a behavior (type / outcome) difference.
"""

import itertools
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
POLICIES = {p: (ROOT / "policies" / f"{p}.yaml").read_text() for p in
            ("rbac-example", "odrl-example", "graph-corporate-example")}

OUT = []
IDS = {}


def norm(value):
    if isinstance(value, str):
        def sub(m):
            return IDS.setdefault(m.group(0), f"mem#{len(IDS)}")
        return re.sub(r"mem-[0-9a-f]{40}", sub, value)
    if isinstance(value, list):
        return [norm(v) for v in value]
    if isinstance(value, dict):
        return {k: norm(v) for k, v in value.items()}
    return value


def run(name, fn):
    try:
        result = fn()
        if result is not None and type(result).__name__ == "Decision":
            result = {"repr": repr(result), "allowed": result.allowed, "reason": result.reason}
        OUT.append({"case": name, "ok": norm(result)})
    except Exception as err:  # noqa: BLE001 - the exception class is the datum
        OUT.append({"case": name, "err": type(err).__name__, "msg": norm(str(err))})


def rbac(roles, assignments):
    lines = ["roles:"]
    for name, perms, res, inh in roles:
        lines += [f"  - name: {name}", f"    permissions: {json.dumps(perms)}", f"    resources: {json.dumps(res)}"]
        if inh:
            lines.append(f"    inherits: {json.dumps(inh)}")
    lines.append("assignments:")
    for subj, rs in assignments:
        lines += [f"  - subject: {json.dumps(subj)}", f"    roles: {json.dumps(rs)}"]
    return "\n".join(lines) + "\n"


def main(t):
    # -- example policies -----------------------------------------------------
    subjects = ["agent:data-pipeline", "agent:deploy-bot", "agent:superadmin", "agent:summarizer", "agent:trainer",
                "agent:executive-chief", "agent:hr-onboarding", "agent:employee-nia", "agent:ghost", "human:alice"]
    actions = ["read", "write", "delete", "execute", "ai:infer", "ai:train", "exfiltrate", "ai:exfiltrate",
               "read_sensitive", "read_secret", "delegate"]
    resources = ["reports/q1", "reports/q1/x", "metrics/cpu", "code/main.rs", "infra/deploy", "customer-data",
                 "asset:customer-data", "model-artifacts", "company/acme/org-graph", "network/x",
                 "employee/executive/employee:evelyn", "employee/executive/employee:nia",
                 "employee/private/employee:nia", "employee/private/employee:evelyn",
                 "employee/public/employee:nia", "relationship/reports_to/employee:nia/employee:omar",
                 "relationship/reports_to/employee:evelyn/employee:nia", "relationship/reports_to/employee:nia/employee:ghost",
                 "", "*", "reports/../secret"]
    purposes = [None, "analytics", "audit", "marketing"]
    for (pname, yaml), s, a, r in itertools.product(POLICIES.items(), subjects, actions, resources):
        for p in purposes if pname == "odrl-example" else [None]:
            run(f"check {pname} {s} {a} {r} {p}", lambda: t.check(yaml, s, a, r, purpose=p))
    for pname, yaml in POLICIES.items():
        run(f"validate {pname}", lambda: t.validate(yaml))
        gate = t.TypesecGate(yaml)
        run(f"gate {pname}", lambda: gate.check(subjects[0], "read", "reports/q1"))
        run(f"require {pname}", lambda: gate.require("agent:ghost", "read", "x"))

    # -- globs --------------------------------------------------------------
    patterns = ["*", "**", "a/*", "a/**", "a/**/b", "**/b", "a?c", "[abc]x", "[!abc]x", "[a-c]*", "a/*/c", "*.rs",
                "a**", "**a", "a/**b", "***", "[", "[]", "[!]", "a[", "[]]", "[!]]", "x/[a-]", "é*", "a/*", ".*", "*/"]
    values = ["a", "a/b", "a/b/c", "a/x/b", "b", "x/b", "abc", "ax", "dx", "]x", "a/c", "a//c", "main.rs", "src/main.rs",
              "", "é", "éé", "-", "x/-", ".hidden", "a/", "/a"]
    for pat in patterns:
        policy = rbac([("r", ["read"], [pat], [])], [("s", ["r"])])
        for v in values:
            run(f"glob {pat!r} {v!r}", lambda: t.check(policy, "s", "read", v, format="rbac"))
        subj_policy = rbac([("r", ["read"], ["*"], [])], [(pat, ["r"])])
        run(f"subject-glob {pat!r}", lambda: [t.check(subj_policy, v, "read", "x", format="rbac").allowed for v in values])

    # -- RBAC structure -----------------------------------------------------
    run("inherit", lambda: t.check(rbac([("a", ["read"], ["x/*"], ["b"]), ("b", ["write"], ["y/*"], [])], [("s", ["a"])]), "s", "write", "y/1"))
    run("inherit-own", lambda: t.check(rbac([("a", ["read"], ["x/*"], ["b"]), ("b", ["write"], ["y/*"], [])], [("s", ["a"])]), "s", "write", "x/1"))
    run("cycle", lambda: t.validate(rbac([("a", [], [], ["b"]), ("b", [], [], ["a"])], [])))
    run("unknown-parent", lambda: t.validate(rbac([("a", [], [], ["zz"])], [])))
    run("bad-glob", lambda: t.validate(rbac([("a", ["read"], ["a***"], [])], [("s", ["a"])])))
    run("bad-subject-glob", lambda: t.validate(rbac([("a", ["read"], ["x"], [])], [("[", ["a"])])))
    run("empty-grants", lambda: t.check(rbac([("a", [], [], [])], [("s", ["a"])]), "s", "read", "x"))
    run("merge", lambda: t.check(rbac([("a", ["read"], ["x"], []), ("b", ["read"], ["y"], [])], [("s", ["a"]), ("s", ["b"])]), "s", "read", "y"))
    run("wild+exact", lambda: t.check(rbac([("a", ["read"], ["x"], []), ("b", ["write"], ["y"], [])], [("s", ["a"]), ("s*", ["b"])]), "s", "write", "y"))
    for bad in ["", "roles: 5", "roles:\n  - permissions: [read]\n", "policies: x", "graph_policy: 1", "roles: [\n",
                "roles:\n  - name: r\n    permissions: read\n", "x: 1", "roles:\n  - name: r\nassignments:\n  - subject: s\n"]:
        run(f"bad-yaml {bad!r}", lambda: t.validate(bad))
    run("format", lambda: t.check("roles: []", "s", "read", "x", format="xml"))
    run("format-none", lambda: t.check("x: 1", "s", "read", "x"))

    # -- ODRL constraints ---------------------------------------------------
    def odrl(rules):
        out = ["policies:", "  - uid: p1", "    type: Set", "    rules:"]
        for rt, act, tgt, cons in rules:
            out += [f"      - type: {rt}", "        assignee: a", f"        action: {json.dumps(act)}", f"        target: {json.dumps(tgt)}"]
            if cons:
                out.append("        constraints:")
                for l, o, r in cons:
                    out += [f"          - leftOperand: {l}", f"            operator: {o}", f"            rightOperand: {json.dumps(r)}"]
        return "\n".join(out) + "\n"
    ops = ["eq", "neq", "lt", "lteq", "gt", "gteq", "isPartOf"]
    rhs = ["5", "10", "abc", "5.0", "a, b ,c", "inf", "1e1", ".5", "2027-01-01T00:00:00Z", "2020-01-01T00:00:00+01:00", "bad-date"]
    actuals = [None, "5", "10", "abc", "b", "05", "NaN", "+5", "1_0", "0x10"]
    for left in ["count", "purpose", "region", "dateTime"]:
        for op, r in itertools.product(ops, rhs):
            for rt in ["permission", "prohibition"]:
                pol = odrl([(rt, "read", "x/*", [(left, op, r)]), ("permission", "use", "x/*", [])]) if rt == "prohibition" else odrl([(rt, "read", "x/*", [(left, op, r)])])
                for act in actuals if left != "dateTime" else [None]:
                    ctx = {} if act is None or left == "purpose" else {left: act}
                    purpose = act if left == "purpose" else None
                    run(f"odrl {rt} {left} {op} {r} {act}", lambda: t.check(pol, "a", "read", "x/1", format="odrl", purpose=purpose, context=ctx))
    for act in ["read", "use", "exfiltrate", "ai:infer", "read_secret", "duty", "bogus"]:
        run(f"odrl-action {act}", lambda: t.check(odrl([("permission", act, "x", [])]), "a", "ai:exfiltrate" if act == "exfiltrate" else act, "x"))
    run("odrl-duty", lambda: t.check(odrl([("duty", "read", "x", [])]), "a", "read", "x"))
    run("odrl-bad-target", lambda: t.validate(odrl([("permission", "read", "a***", [])])))
    run("odrl-asset", lambda: [t.check(odrl([("permission", "read", "asset:x/*", [])]), "a", "read", r).allowed for r in ["x/1", "asset:x/1", "asset:x/*"]])
    run("odrl-missing", lambda: t.validate("policies:\n  - uid: p\n    type: Set\n"))

    # -- graph policy errors ------------------------------------------------
    g = POLICIES["graph-corporate-example"]
    for old, new in [("label: Agent", "label: Robot"), ("compensation_band: exec-1", "compensation_band: ''"),
                     ("to: role:executive_graph_admin", "to: employee:evelyn"), ("level: VP", "level: 3"),
                     ("resource: network/*", "resource: network/***"), ("from: employee:omar", "from: employee:ghost")]:
        run(f"graph-mutation {new}", lambda: t.validate(g.replace(old, new, 1)))
    run("graph-no-rules", lambda: t.validate(g[: g.index("  rules:")]))

    tool_cases(t)
    memory_cases(t)
    repr_cases(t)
    glob_fuzz(t)
    yaml_cases(t)


def tool_cases(t):
    policy = POLICIES["rbac-example"]
    tools = [
        {"tool": "read_report", "action": "read", "resource": "reports/default", "resource_arg": "report"},
        {"tool": "deploy", "action": "execute", "resource": "infra/deploy"},
        {"tool": "edit", "action": "write", "resource": "code/x", "required_args": " path , ,mode",
         "arg_glob:path": "code/**"},
        {"tool": "query", "action": "read", "resource": "metrics/cpu", "args_schema": json.dumps({
            "type": "object", "properties": {"q": {"type": "string", "minLength": 2}, "n": {"type": "integer", "maximum": 5}},
            "required": ["q"], "additionalProperties": False})},
    ]
    gate = t.ToolGate(policy, tools)
    subjects = ["agent:data-pipeline", "agent:deploy-bot", "agent:superadmin", "agent:ghost"]
    args = [None, "{}", '{"report": "reports/q1"}', '{"report": "reports/../x"}', '{"report": "a//b"}', '{"report": 5}',
            '{"report": "reports/q1\\u0000"}', '{"report": "https://h/x"}', '{"path": "code/a.rs"}', '{"path": "code/a.rs", "mode": 1}',
            '{"path": "infra/a", "mode": 1}', '{"path": "code/./a", "mode": 1}', '{"q": "ab"}', '{"q": "a"}', '{"q": "ab", "n": 9}',
            '{"q": "ab", "z": 1}', "[1]", "nope", '{"report": "C:\\\\x"}']
    for s, tool, a in itertools.product(subjects, ["read_report", "deploy", "edit", "query", "rm"], args):
        run(f"check_tool {s} {tool} {a}", lambda: gate.check_tool(s, tool, a))
    payloads = {
        "openai": ['{"tool_calls": [{"id": "c1", "type": "function", "function": {"name": "read_report", "arguments": "{\\"report\\": \\"reports/q1\\"}"}}, {"id": "c2", "function": {"name": "deploy", "arguments": ""}}]}',
                   '{"choices": [{"message": {"tool_calls": [{"id": "c3", "function": {"name": "rm", "arguments": {}}}]}}, {"message": {}}]}',
                   '[{"function": {"name": "deploy", "arguments": "{bad"}}]', '{"x": 1}', '[{"id": 1}]', '[{"function": {"name": "deploy", "arguments": 5}}]'],
        "anthropic": ['{"content": [{"type": "text", "text": "hi"}, {"type": "tool_use", "id": "t1", "name": "deploy", "input": {}}]}', '[{"type": "tool_use"}]'],
        "langchain": ['[{"name": "read_report", "args": {"report": "reports/q2"}, "id": "l1"}]'],
        "pydantic-ai": ['{"parts": [{"part_kind": "tool-call", "tool_name": "edit", "args": "{\\"path\\": \\"code/a\\"}", "tool_call_id": "p1"}]}'],
        "pydantic_ai": ['[{"part_kind": "tool-call", "tool_name": "deploy"}]'],
        "mcp": ['{"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "deploy", "arguments": {}}}',
                '[{"id": "x9", "method": "tools/call", "params": {"name": "rm"}}, {"id": null, "method": "tools/call", "params": {"name": "rm"}}, {"method": "tools/list"}]',
                '{"id": "-0", "method": "tools/call", "params": {"name": "rm"}}', '{"id": 1.5, "method": "tools/call", "params": {"name": "rm"}}', '5', '{"method": "tools/call"}'],
        "cobol": ["[]"],
    }
    for s in subjects:
        for dialect, items in payloads.items():
            for p in items:
                run(f"guard_json {s} {dialect} {p}", lambda: json.loads(gate.guard_json(s, p, dialect)))
        listings = {
            "openai": '[{"type": "function", "function": {"name": "deploy", "x": 1.0}}, {"name": "edit"}, {"function": {"name": 5}, "name": "deploy"}, {"name": "read_report"}, {}]',
            "anthropic": '[{"name": "deploy"}, {"name": "query"}, {"name": "rm"}]',
            "mcp": '{"tools": [{"name": "deploy"}, {"name": "rm"}], "nextCursor": "c"}',
            "langchain": '{"name": "deploy"}',
        }
        for dialect, tl in listings.items():
            run(f"filter_tools {s} {dialect}", lambda: gate.filter_tools(s, tl, dialect))
    run("payload-bad-json", lambda: gate.guard_json("s", "{", "openai"))
    for bad in [[{"tool": "x"}], [{"tool": "x", "action": "read", "resource": "r", "arg_glob:p": "a***"}],
                [{"tool": "x", "action": "read", "resource": "r", "args_schema": "{"}],
                [{"tool": "x", "action": "read", "resource": "r", "args_schema": '{"type": "nope"}'}]]:
        run(f"bad-binding {bad}", lambda: t.ToolGate(policy, bad))
    odrl_gate = t.ToolGate(POLICIES["odrl-example"], [{"tool": "summarize", "action": "read", "resource": "customer-data"}])
    for p in [None, "analytics", "marketing"]:
        run(f"tool-purpose {p}", lambda: odrl_gate.check_tool("agent:summarizer", "summarize", None, p))
        run(f"tool-listing {p}", lambda: odrl_gate.filter_tools("agent:summarizer", '[{"name": "summarize"}]', "anthropic", p))


def memory_cases(t):
    policy = """
roles:
  - name: keeper
    permissions: [read, write, delete]
    resources: ["memory/**"]
  - name: reader
    permissions: [read]
    resources: ["memory/user:alice/**"]
assignments:
  - subject: "agent:keeper"
    roles: [keeper]
  - subject: "agent:reader"
    roles: [reader]
"""
    gate = t.MemoryGate(policy, "rbac")
    space = "memory/user:alice/profile"
    ids = []
    for text, kind in [("likes espresso", None), ("Prefers TEA in the morning", "episodic"), ("Café au lait", "profile"), ("x", "bogus")]:
        run(f"remember {text}", lambda: ids.append(gate.remember("agent:keeper", space, text, kind)) or ids[-1])
    for who, q, c in itertools.product(["agent:keeper", "agent:reader", "agent:ghost"], [None, "", "tea", "CAFÉ", "zzz"],
                                       [None, "public", "internal", "secret", "bogus"]):
        run(f"recall {who} {q} {c}", lambda: json.loads(gate.recall(who, space, q, c)))
    for sp in ["memory/user:alice", "memory//x", "memory/a/../x", "user:alice", "memory/a/b/c", "memory/user:bob/profile"]:
        run(f"space {sp}", lambda: gate.remember("agent:keeper", sp, "t"))
    run("remember-denied", lambda: gate.remember("agent:reader", space, "x"))
    run("forget-denied", lambda: gate.forget("agent:reader", space, ids[:1]))
    run("forget", lambda: gate.forget("agent:keeper", space, ids[:2] + ids[:1] + ["mem-nope"]))
    run("forget-other-space", lambda: gate.forget("agent:keeper", "memory/user:bob/profile", ids[2:]))
    run("recall-after", lambda: json.loads(gate.recall("agent:keeper", space)))
    run("forget-str", lambda: gate.forget("agent:keeper", space, "abc"))


def repr_cases(t):
    policy = POLICIES["rbac-example"]
    for s in ["plain", 'quote"d', "tab\tnl\n", "nul\0", "é😀", "\u200b\u0301", "back\\slash", "\x7f\x85"]:
        run(f"repr {s!r}", lambda: t.check(policy, s, "read", s))
    run("typeerror", lambda: t.check(policy, 5, "read", "x"))
    run("from_file-missing", lambda: t.TypesecGate.from_file("/nonexistent/p.yaml"))
    run("decision-frozen", lambda: setattr(t.check(policy, "s", "read", "x"), "allowed", True))


def glob_fuzz(t, n=3000):
    """Seeded random patterns and values over a glob-heavy alphabet."""
    import random
    rng = random.Random(20261214)
    pat_alpha = ["a", "b", "/", "*", "**", "?", "[ab]", "[!a]", "[a-b]", ".", "-", "é", "[", "]"]
    val_alpha = ["a", "b", "/", ".", "-", "é", "c"]
    batch = {}
    for _ in range(n):
        pat = "".join(rng.choice(pat_alpha) for _ in range(rng.randint(1, 6)))
        vals = ["".join(rng.choice(val_alpha) for _ in range(rng.randint(0, 6))) for _ in range(8)]
        batch.setdefault(pat, []).extend(vals)
    for pat, vals in sorted(batch.items()):
        policy = rbac([("r", ["read"], [pat], [])], [("s", ["r"])])
        def go():
            gate = t.TypesecGate(policy, "rbac")
            return [gate.check("s", "read", v).allowed for v in vals]
        run(f"fuzz {pat!r}", go)


def yaml_cases(t):
    docs = [
        "---\nroles:\n- name: r\n  permissions: [read]\n  resources: [\"x/*\"]\nassignments:\n- subject: s\n  roles: [r]\n",
        "roles:\r\n  - name: r   # trailing comment\r\n    permissions:\r\n      - read\r\n    resources: ['x/*', \"y\"]\r\nassignments:\r\n  - {subject: s, roles: [r]}\r\n",
        "roles: [{name: r, permissions: [read], resources: [\"x/*\"]}]\nassignments: [{subject: \"s\", roles: [r]}]\n",
        "roles:\n  - name: 'it''s'\n    permissions: [read]\n    resources:\n    - \"x/*\"\nassignments:\n  - subject: s\n    roles:\n    - \"it's\"\n",
        "roles:\n  - name: r\n    permissions: [\n      read,\n      write\n    ]\n    resources: [\"x/*\"]\nassignments:\n  - subject: s\n    roles: [r]\n",
        "\"roles\":\n  - \"name\": r\n    permissions: [read]\n    resources: [\"x/#\"]\nassignments:\n  - subject: \"s#1\"\n    roles: [r]\n",
        "roles:\n  - name: r\n    permissions: [read]\n    resources: [\"x/\\u00e9\"]\nassignments:\n  - subject: s\n    roles: [r]\n",
        "roles:\n  - name: r\n    permissions: [read]\n    resources: [x/*]\nassignments:\n  - subject: s\n    roles: [r]\n    extra: {a: [1, 2]}\nunknown: 5\n",
        "roles:\n  - name: r\n    permissions: [read]\n    resources: [&a \"x/*\"]\nassignments: []\n",
        "roles:\n  - name: r\n    permissions: [read]\n    resources:\n      - |\n        x\nassignments: []\n",
        "roles:\n  - name: r\n    permissions: [read]\n    resources: [\"x\"]\nassignments: []\n---\nroles: []\n",
        "roles:\n\t- name: r\n",
        "roles:\n  - name: r\n    permissions: [read]\n    resources: [\"x\"]\n    name: r2\nassignments: []\n",
        "roles:\n  -   name: r\n      permissions: [read]\n      resources: [\"x/*\"]\nassignments:\n  -   subject: s\n      roles: [r]\n",
        "roles:\n- name: r\n  permissions: [read]\n  resources: [\"x/*\"]\n  inherits: []\nassignments:\n- subject: s\n  roles:\n  - r\n",
        "roles: []\nassignments:\n",
        "roles:\n  - name: null\n",
        "roles:\n  - name: ~\n",
        "roles:\n  - name: \"\"\n    permissions: [read]\n    resources: [\"*\"]\nassignments:\n  - subject: s\n    roles: [\"\"]\n",
        "roles:\n  - name: 1.0\n    permissions: [read]\n    resources: [\"*\"]\nassignments:\n  - subject: s\n    roles: [1.0]\n",
    ]
    for i, doc in enumerate(docs):
        run(f"yaml {i} validate", lambda: t.validate(doc))
        run(f"yaml {i} check", lambda: [t.check(doc, "s", a, r).allowed for a in ("read", "write") for r in ("x/1", "y", "x/#", "x/é", "z")])


def compare(a_path, b_path):
    a = [json.loads(line) for line in open(a_path)]
    b = [json.loads(line) for line in open(b_path)]
    assert len(a) == len(b), (len(a), len(b))
    behavior = messages = fail_closed = 0
    for x, y in zip(a, b):
        assert x["case"] == y["case"]
        if x == y:
            continue
        if "ok" in x and y.get("err") == "ValueError" and "unsupported YAML feature" in y["msg"]:
            # deliberate: the YAML subset refuses anchors, tags and block
            # scalars instead of guessing at them
            fail_closed += 1
            continue
        if "err" in x and "err" in y and x["err"] == y["err"]:
            messages += 1
            print(f"MESSAGE  {x['case']}\n  rust:   {x['msg']}\n  oxcaml: {y['msg']}")
        else:
            behavior += 1
            print(f"BEHAVIOR {x['case']}\n  rust:   {x}\n  oxcaml: {y}")
    print(f"{len(a)} cases: {behavior} behavior differences, {messages} message-only differences, "
          f"{fail_closed} refused YAML constructs")
    return behavior


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--compare":
        sys.exit(1 if compare(sys.argv[2], sys.argv[3]) else 0)
    import typesec
    main(typesec)
    for row in OUT:
        print(json.dumps(row, ensure_ascii=False))

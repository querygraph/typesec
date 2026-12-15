"""Differential test of the `typesec` CLI: every case runs through the Rust
binary (crates/typesec-cli) and the OxCaml one (oxcaml/bin) and the results
are compared.

    python3 cli_differential.py <rust typesec> <oxcaml typesec.exe>

Compared, per subcommand:
- one-shot commands (check, validate, run, generate, replay, usage errors):
  exit code, stdout, and the first stderr line that starts with "Error:"
  or "error:" (the Rust side also logs to stderr);
- check --audit-log: the JSONL records, with the timestamp masked;
- mcp-gate: scripted JSON-RPC sessions through both gates in front of a fake
  MCP server (cli_fakes.py) that echoes what it receives;
- memory-serve: scripted sessions, memory ids masked;
- proxy: HTTP requests through both proxies in front of a fake upstream
  (cli_fakes.py) serving JSON, SSE and encoded bodies.
"""

import http.client
import itertools
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cli_fakes import CANNED

ROOT = Path(__file__).resolve().parents[2]
FAKES = Path(__file__).resolve().parent / "cli_fakes.py"
ENV = {"RUST_LOG": "off", "PATH": "/usr/bin:/bin"}
TMP = Path(tempfile.mkdtemp(prefix="typesec-cli-diff-"))
TS = re.compile(r'"ts":"[^"]*"')
MEM_ID = re.compile(r"mem-[0-9A-Za-z_-]+")


def first_error(stderr):
    errors = [l for l in stderr.splitlines() if l.startswith(("Error:", "error:"))]
    return errors[:1]


def run(binary, args, cwd=None, stdin=None):
    p = subprocess.run([binary, *args], capture_output=True, text=True, env=ENV, cwd=cwd, input=stdin, timeout=60)
    return p.returncode, p.stdout, first_error(p.stderr)


class Diff:
    def __init__(self, rust, ox):
        self.rust, self.ox, self.cases, self.diffs = rust, ox, 0, 0

    def same(self, label, a, b):
        self.cases += 1
        if a != b:
            self.diffs += 1
            print("DIFF", label, "\n  rust:  ", repr(a)[:2000], "\n  oxcaml:", repr(b)[:2000])

    def both(self, args, **kw):
        self.same(args, run(self.rust, args, **kw), run(self.ox, args, **kw))


def write(name, body):
    path = TMP / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    return str(path)


# ---- policies ---------------------------------------------------------------

ANALYST = """
roles:
  - name: analyst
    permissions: [read, write]
    resources: ["reports/*"]
  - name: files
    permissions: [read]
    resources: ["docs/**"]
  - name: keeper
    permissions: [read, write, delete]
    resources: ["memory/**"]
  - name: reader
    permissions: [read]
    resources: ["memory/user:alice/**"]
assignments:
  - subject: "agent:analyst"
    roles: [analyst, files]
  - subject: "agent:keeper"
    roles: [keeper]
  - subject: "agent:reader"
    roles: [reader]
"""
ANALYST_EDITED = ANALYST.replace("permissions: [read, write]", "permissions: [read]")

BINDINGS = """
tools:
  - tool: read_file
    action: read
    resource: docs/unspecified
    resource_arg: path
  - tool: search
    action: read
    resource: docs/index
    arg_globs:
      query: "*"
  - tool: read_report
    action: read
    resource: reports/unspecified
    resource_arg: report
  - tool: admin_reset
    action: write
    resource: secrets/master
  - tool: wipe_disk
    action: execute
    resource: infra/disk
  - tool: typed
    action: read
    resource: docs/typed
    required_args: [n]
    args_schema:
      type: object
      properties:
        n: {type: integer, maximum: 5}
"""


# ---- one-shot commands -------------------------------------------------------

USAGE = [
    [], ["-v"], ["foo"], ["--version"], ["-V"], ["-V", "check"], ["check", "-V"], ["check"], ["check", "--policy"],
    ["check", "--policy", "x", "--policy", "y", "--subject", "s", "--action", "a", "--resource", "r"],
    ["check", "--json=true", "--policy", "x"], ["check", "--polcy", "x"], ["check", "--policy", "x", "--subject", "-s"],
    ["check", "-x"], ["check", "-vv"], ["check", "--policy="], ["help"], ["help", "check"], ["help", "foo"],
    ["help", "help"], ["check", "extra"], ["mcp-gate", "--policy", "p", "--subject", "s", "--bindings", "b"],
    ["memory-serve", "--policy", "p", "--subject", "s", "--max-clearance", "top"],
    ["check", "--subject", "--action", "a"], ["check", "--subject", "-"], ["check", "--subject", "-5"],
    ["check", "--subject", "--"], ["check", "--subject", "-v"], ["-v", "-v", "check"], ["check", "-vh"],
    ["check", "--verbose=true"], ["mcp-gate", "--policy", "p", "--subject", "s", "--bindings", "b", "srv"],
    ["help", "check", "extra"], ["check", "--help=x"], ["-x"], ["--policy", "x", "check"], ["--", "check"],
    ["run", "--task"], ["replay"], ["proxy", "--policy", "p"], ["generate", "--out"], ["-hV"], ["-Vh"],
] + [[c, "--help"] for c in ["validate", "check", "generate", "run", "mcp-gate", "memory-serve", "replay", "proxy"]]


def one_shot(d):
    for args in USAGE:
        d.both(args)

    policies = sorted((ROOT / "policies").glob("*.yaml"))
    extra = {
        "bad.yaml": "roles: 5\n",
        "unknown.yaml": "x: 1\n",
        "cycle.yaml": "roles:\n  - name: a\n    inherits: [a]\nassignments: []\n",
        "badglob.yaml": "roles:\n  - name: a\n    permissions: [read]\n    resources: ['a***']\nassignments:\n  - subject: s\n    roles: [a]\n",
        "analyst.yaml": ANALYST,
    }
    files = [str(p) for p in policies] + [write(n, b) for n, b in extra.items()] + [str(TMP / "missing.yaml"), str(TMP)]
    for f in files:
        d.both(["validate", "--policy", f])
        d.both(["validate", "--policy", f, "--format", "rbac"])
    subjects = ["agent:data-pipeline", "agent:summarizer", "agent:executive-chief", "agent:ghost", "agent:analyst"]
    actions = ["read", "write", "ai:exfiltrate", "read_sensitive"]
    resources = ["reports/q1", "customer-data", "company/acme/org-graph", "employee/private/employee:nia"]
    for f, s, a, r in itertools.product(files, subjects, actions, resources):
        for extra_args in ([], ["--json"], ["--purpose", "analytics", "--json"], ["--format", "odrl"]):
            d.both(["check", "--policy", f, "--subject", s, "--action", a, "--resource", r, *extra_args])

    # run: every task, agent and purpose, with and without --input.
    for f, agent, task in itertools.product(files[:4], subjects + [""], ["summarize", "read", "write", "infer", "exfiltrate", "dance"]):
        for extra_args in ([], ["--purpose", "analytics"], ["--input", "data/in.json"]):
            d.both(["run", "--policy", f, "--agent", agent, "--task", task, *extra_args])
    d.both(["run"])
    d.both(["run", "--policy", files[0]])
    d.both(["run", "--policy", files[0], "--agent", "agent:x"])
    scenarios = {
        "scen/ok.yaml": "scenario:\n  name: demo\n  policy: ../analyst.yaml\n  steps:\n"
        "    - agent: agent:analyst\n      action: read\n      resource: reports/q1\n      expect: ALLOW\n"
        "    - agent: agent:analyst\n      action: delete\n      resource: reports/q1\n      expect: deny\n",
        "scen/fail.yaml": "scenario:\n  policy: " + str(policies[1]) + "\n  purpose: analytics\n  steps:\n"
        "    - agent: agent:summarizer\n      action: read\n      resource: customer-data\n      expect: deny\n"
        "    - agent: agent:summarizer\n      action: read\n      resource: customer-data\n      purpose: marketing\n"
        "    - agent: ''\n      action: read\n      resource: x\n",
        "scen/missing.yaml": "scenario:\n  name: x\n  steps: []\n",
        "scen/nopolicy.yaml": "scenario:\n  policy: nowhere.yaml\n  steps: []\n",
        "scen/notmap.yaml": "- 1\n",
    }
    for name, body in scenarios.items():
        d.both(["run", "--scenario", write(name, body)])
    d.both(["run", "--scenario", "scen/ok.yaml"], cwd=str(TMP))

    # generate, in two directories so the printed relative path is the same.
    for f in files:
        outs = []
        for binary, sub in ((d.rust, "gen_rust"), (d.ox, "gen_ox")):
            (TMP / sub).mkdir(exist_ok=True)
            res = run(binary, ["generate", "--policy", f, "--out", "out.rs"], cwd=str(TMP / sub))
            out = TMP / sub / "out.rs"
            outs.append((res, out.read_text() if out.exists() else None))
            if out.exists():
                out.unlink()
        d.same(["generate", f], outs[0], outs[1])
    d.both(["generate", "--policy", files[0], "--out", str(TMP / "no/such/dir/out.rs")])


def audit_and_replay(d):
    old, new = write("replay/old.yaml", ANALYST), write("replay/new.yaml", ANALYST_EDITED)
    logs = {}
    for binary, tag in ((d.rust, "rust"), (d.ox, "ox")):
        log = TMP / f"replay/{tag}.jsonl"
        for action, resource, purpose in itertools.product(["read", "write", "delete"], ["reports/q1", "docs/a"], [None, "analytics"]):
            args = ["check", "--policy", old, "--subject", "agent:analyst", "--action", action, "--resource", resource,
                    "--audit-log", str(log)] + (["--purpose", purpose] if purpose else [])
            run(binary, args)
        logs[tag] = log
    d.same("audit-log", TS.sub('"ts":"<ts>"', logs["rust"].read_text()), TS.sub('"ts":"<ts>"', logs["ox"].read_text()))
    d.both(["check", "--policy", old, "--subject", "s", "--action", "a", "--resource", "r", "--audit-log", str(TMP / "no/dir/x.jsonl")])
    odrl = str(ROOT / "policies/odrl-example.yaml")
    for policy in (old, new, odrl):
        for extra_args in ([], ["--json"]):
            # Both binaries replay the same (Rust-written) log.
            d.both(["replay", "--policy", policy, "--log", str(logs["rust"]), *extra_args])
    bad = write("replay/bad.jsonl", '{"ts":"t","subject":"s"}\n')
    d.both(["replay", "--policy", new, "--log", bad])
    d.both(["replay", "--policy", new, "--log", str(TMP / "replay/none.jsonl")])
    d.both(["replay", "--policy", new, "--log", write("replay/empty.jsonl", "\n  \n")])


# ---- mcp-gate ----------------------------------------------------------------

def call(i, name, args):
    return json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}})


MCP_SESSION = [
    '{"jsonrpc":"2.0",  "id":1, "method":"initialize"}',
    call(2, "read_file", {"path": "docs/guide.md"}),
    call(3, "read_file", {"path": "secrets/key.pem"}),
    call(4, "read_file", {"path": "docs/../secrets"}),
    call(5, "delete_everything", {}),
    '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{}}',
    '{"jsonrpc":"2.0","id":"s7","method":"tools/call","params":{"name":"admin_reset"}}',
    "not json at all",
    '{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"admin_reset","arguments":{"pad":"\\ud800"}}}',
    "[" * 200 + "]" * 200,
    "[]", "[1]", "5",
    "[" + call(9, "read_file", {"path": "docs/a.md"}) + "," + call(10, "admin_reset", {}) + "]",
    "[" + call(11, "read_file", {"path": "docs/a.md"}) + ',{"jsonrpc":"2.0","method":"notifications/initialized"}]',
    '{"jsonrpc":"2.0","id":12,"method":"tools/list"}',
    '[{"jsonrpc":"2.0","id":13,"method":"tools/list"}]',
    call(14, "typed", {"n": 9}), call(15, "typed", {"n": 3}), call(16, "typed", {}),
    call(17, "search", {"query": "x"}), call(18, "search", {"query": 5}),
    '{"jsonrpc":"2.0","id":1.5e3,"method":"tools/call","params":{"name":"nope","arguments":"{\\"a\\":1}"}}',
    '{"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"read_file","arguments":"not json"}}',
    '{"b":1,"a":[1.0,2e5,-0,1e400],"z":"\\u00e9\\n"}',
    '{"id":20,"b":1,"a":[1.0,2e5,-0,0.1,1e-7,-12,18446744073709551615],"z":"\\u00e9\\n\\u0001/"}',
    '{"id":21,"method":"tools/list"}', '{"id":[1],"method":"x"}', '{"method":"tools/call","params":{"name":"read_file","arguments":{"path":"docs/x"}}}',
]


def gate_session(binary, extra, lines, code=0, server=None):
    bindings = write("gate/bindings.yaml", BINDINGS)
    policy = write("gate/policy.yaml", ANALYST)
    server = server or [sys.executable, str(FAKES), "--mcp", str(code)]
    args = ["mcp-gate", "--policy", policy, "--subject", "agent:analyst", "--bindings", bindings, *extra, "--", *server]
    p = subprocess.run([binary, *args], input="\n".join(lines) + "\n", capture_output=True, text=True, env=ENV, timeout=60)
    # Gate answers and server output are concurrent: compare as multisets.
    return p.returncode, sorted(p.stdout.splitlines()), first_error(p.stderr)


def mcp_gate(d):
    for extra in ([], ["--filter-list"], ["--purpose", "analytics"]):
        d.same(["mcp-gate", *extra], gate_session(d.rust, extra, MCP_SESSION), gate_session(d.ox, extra, MCP_SESSION))
    d.same(["mcp-gate", "exit 3"], gate_session(d.rust, [], MCP_SESSION[:2], code=3), gate_session(d.ox, [], MCP_SESSION[:2], code=3))
    d.same(["mcp-gate", "no server"], gate_session(d.rust, [], [], server=["/nonexistent/server"]),
           gate_session(d.ox, [], [], server=["/nonexistent/server"]))
    bad = write("gate/bad_bindings.yaml", "tools:\n  - tool: x\n    action: read\n")
    badglob = write("gate/badglob.yaml", "tools:\n  - tool: x\n    action: read\n    resource: r\n    arg_globs:\n      q: 'a***'\n")
    for b in (bad, badglob, str(TMP / "gate/none.yaml")):
        d.both(["mcp-gate", "--policy", write("gate/policy.yaml", ANALYST), "--subject", "s", "--bindings", b, "--", "true"])
    d.both(["mcp-gate", "--policy", str(TMP / "gate/none.yaml"), "--subject", "s", "--bindings", bad, "--", "true"])


# ---- memory-serve ------------------------------------------------------------

def memory_session(binary, subject, lines, extra=()):
    policy = write("memory/policy.yaml", ANALYST)
    p = subprocess.run([binary, "memory-serve", "--policy", policy, "--subject", subject, *extra],
                       input="\n".join(lines) + "\n", capture_output=True, text=True, env=ENV, timeout=60)
    return p.returncode, MEM_ID.sub("mem-<id>", p.stdout), first_error(p.stderr)


def memory_serve(d):
    remember = lambda i, space, text: call(i, "memory.remember", {"space": space, "text": text})
    session = [
        '{"jsonrpc":"2.0","id":1,"method":"initialize"}', '{"jsonrpc":"2.0","method":"notifications/initialized"}',
        '{"jsonrpc":"2.0","id":2,"method":"tools/list"}', '{"jsonrpc":"2.0","id":3,"method":"ping"}',
        remember(4, "memory/user:alice/profile", "prefers dark mode"),
        call(5, "memory.recall", {"space": "memory/user:alice/profile"}),
        call(6, "memory.recall", {"space": "memory/user:alice/profile", "clearance": "secret"}),
        call(7, "memory.recall", {"space": "memory/user:bob/profile"}),
        call(8, "memory.forget", {"space": "memory/user:alice/profile", "ids": ["mem-nope"]}),
        '{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{}}',
        '{"jsonrpc":"2.0","id":10,"method":"resources/list"}', "garbage", "", "   ",
        call(11, "memory.remember", {"space": "memory/../x", "text": "t"}),
    ]
    for subject in ("agent:keeper", "agent:reader", "agent:ghost"):
        for extra in ((), ("--max-clearance", "secret"), ("--purpose", "support")):
            d.same(["memory-serve", subject, *extra], memory_session(d.rust, subject, session, extra),
                   memory_session(d.ox, subject, session, extra))


# ---- proxy -------------------------------------------------------------------

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, proc):
    for _ in range(200):
        if proc.poll() is not None:
            return False
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def send(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        conn.request(method, path, body=body, headers=headers or {}, encode_chunked=isinstance(body, list))
        r = conn.getresponse()
        data = r.read()
        return r.status, r.getheader("Content-Type"), r.getheader("Content-Encoding"), r.getheader("X-Upstream"), data.decode("utf-8", "replace")
    except (http.client.HTTPException, OSError) as e:
        return "connection error", type(e).__name__


PROXY_REQUESTS = [
    ("GET", "/v1/models", None, {"X-Custom": "yes"}),
    ("POST", "/v1/chat/completions", json.dumps({"model": "m", "tools": [{"type": "function", "function": {"name": n}} for n in ("read_report", "wipe_disk", "ghost", "read_file")]}), {"Accept-Encoding": "gzip, br"}),
    ("POST", "/v1/messages", json.dumps({"tools": [{"name": "read_report"}, {"name": "admin_reset"}], "b": [1.0, 2]}), {}),
    ("POST", "/v1/chat/completions", "{not json", {}),
    ("POST", "/v1/models", "{not json", {"Accept-Encoding": "gzip"}),
    ("POST", "/v1/responses", "{}", {}),
    ("GET", "/v1/messages/batches/b/results", None, {}),
    ("GET", "/v1/chat/completions?stream=true", None, {}),
] + [("POST", "/v1/chat/completions" if not c.startswith("anthropic") else "/v1/messages", "{}", {"X-Case": c}) for c in CANNED] + [
    ("POST", "/v1/models", "{}", {"X-Case": "gzip"}),
    ("POST", "/v1/messages", "{}", {"X-Case": "openai_tools"}),
    ("POST", "/v1/models", "x" * (2 * 1024 * 1024 + 1), {}),
    ("POST", "/v1/chat/completions", [b'{"tools":', b'[{"function":{"name":"wipe_disk"}}]}'], {}),
    ("HEAD", "/v1/models", None, {}),
    ("DELETE", "/v1/files/f1", None, {"Accept-Encoding": "br"}),
]


def proxy_session(binary, upstream_port, extra):
    port = free_port()
    args = ["proxy", "--policy", write("proxy/policy.yaml", ANALYST), "--subject", "agent:analyst", "--bindings",
            write("proxy/bindings.yaml", BINDINGS), "--upstream", f"http://127.0.0.1:{upstream_port}/",
            "--listen", f"127.0.0.1:{port}", *extra]
    proc = subprocess.Popen([binary, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV)
    try:
        if not wait_port(port, proc):
            return ["proxy did not start", proc.stderr.read().decode()[:500] if proc.poll() is not None else ""]
        return [send(port, m, p, b, h) for m, p, b, h in PROXY_REQUESTS]
    finally:
        proc.kill()
        proc.wait()


def proxy(d):
    up_port = free_port()
    upstream = subprocess.Popen([sys.executable, str(FAKES), "--upstream", str(up_port)])
    try:
        if not wait_port(up_port, upstream):
            d.same("fake upstream", "started", "failed")
            return
        for extra in ([], ["--filter-tools"], ["--purpose", "analytics", "--filter-tools"]):
            a, b = proxy_session(d.rust, up_port, extra), proxy_session(d.ox, up_port, extra)
            for req, x, y in zip(PROXY_REQUESTS, a, b):
                d.same(["proxy", *extra, req[0], req[1], req[3].get("X-Case", "")], x, y)
            if len(a) != len(b):
                d.same(["proxy", *extra], a, b)
    finally:
        upstream.kill()
    d.both(["proxy", "--policy", write("proxy/policy.yaml", ANALYST), "--subject", "s", "--bindings",
            write("proxy/bindings.yaml", BINDINGS), "--upstream", "http://x", "--listen", "nonsense"])


def main(rust, ox):
    d = Diff(rust, ox)
    for name, part in [("one-shot", one_shot), ("audit+replay", audit_and_replay), ("mcp-gate", mcp_gate),
                       ("memory-serve", memory_serve), ("proxy", proxy)]:
        before = (d.cases, d.diffs)
        part(d)
        print(f"{name}: {d.cases - before[0]} cases, {d.diffs - before[1]} differences", flush=True)
    print(f"{d.cases} CLI cases, {d.diffs} differences")
    return d.diffs


if __name__ == "__main__":
    sys.exit(1 if main(os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])) else 0)

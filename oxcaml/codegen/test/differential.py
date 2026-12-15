#!/usr/bin/env python3
"""Differential check of the OxCaml code generator against the Rust one.

Compares, byte for byte:
  * `typesec generate` (Rust CLI) vs `gen_cli generate` on every
    policies/*.yaml, on random policies and on error paths: exit code,
    stdout, stderr and the written file;
  * `generate_rust` without validation (scratch Rust oracle `gen` mode) vs
    `gen_cli raw` on random policies, including cyclic and dangling
    inheritance, and on policies whose role names together cover every
    Unicode scalar value (Debug escaping and to_uppercase tables);
  * the company graph schema, Cypher DDL script and DDL application
    (oracle `ddl` mode) vs `gen_cli ddl`.

Also, when OCAMLC and TYPESEC_CMI (the typesec library's byte .cmi dir)
are set, every random policy the OCaml target accepts is generated with
`--ocaml` and must type-check.

usage: differential.py RUST_TYPESEC ORACLE GEN_CLI POLICIES_DIR WORKDIR [SEED]
"""
import os, random, subprocess, sys

rust_cli, oracle, gen_cli, policies, work = sys.argv[1:6]
rng = random.Random(int(sys.argv[6]) if len(sys.argv) > 6 else 7)
os.makedirs(work, exist_ok=True)
stats = {"cases": 0, "diffs": 0, "both_refused": 0}

def run(cmd, stdin=None):
    p = subprocess.run(cmd, input=stdin, capture_output=True)
    return p.returncode, p.stdout, p.stderr

def report(what, a, b):
    stats["cases"] += 1
    if a != b:
        stats["diffs"] += 1
        if stats["diffs"] <= 10:
            print(f"DIFF {what}:\n  rust:  {repr(a)[:600]}\n  ocaml: {repr(b)[:600]}")

def cli_case(name, policy_path, out_name=None):
    outs = []
    for tag, exe in (("rust", rust_cli), ("ocaml", gen_cli)):
        out = os.path.join(work, out_name or f"{name}.{tag}.rs")
        if out_name is None and os.path.exists(out):
            os.remove(out)
        rc, so, se = run([exe, "generate", "--policy", policy_path, "--out", out])
        body = open(out, "rb").read() if rc == 0 else b""
        outs.append((rc, so.replace(out.encode(), b"OUT"), se, body))
    report(f"cli {name}", outs[0], outs[1])

def raw_case(name, yaml):
    a = run([oracle, "gen"], yaml.encode())
    b = run([gen_cli, "raw"], yaml.encode())
    if a[1].startswith(b"ERR ") and b[1].startswith(b"ERR "):
        stats["cases"] += 1  # both refuse; YAML error wording is the YAML port's concern
        stats["both_refused"] += 1
        print(f"both refused {name}: {a[1][:120]!r} / {b[1][:120]!r}")
        return
    report(f"raw {name}", a[1], b[1])

def q(s):
    """A YAML double-quoted scalar with every non-ASCII / special char escaped."""
    out = []
    for ch in s:
        c = ord(ch)
        if ch == '"': out.append('\\"')
        elif ch == '\\': out.append('\\\\')
        elif 0x20 <= c < 0x7f: out.append(ch)
        elif c <= 0xffff: out.append(f"\\u{c:04x}")
        else: out.append(f"\\U{c:08x}")
    return '"' + "".join(out) + '"'

def policy_yaml(roles):
    lines = ["roles:"]
    for r in roles:
        lines.append(f"  - name: {q(r['name'])}")
        for k in ("permissions", "resources", "inherits"):
            if k in r:
                lines.append(f"    {k}: [{', '.join(q(x) for x in r[k])}]")
    lines.append("assignments: []")
    return "\n".join(lines) + "\n"

SPECIAL = ["ß", "é", "́", "σ", "ǅ", "ŉ", "­", "​", "\U0001F600",
           "", "\U0010ffff", "\x07", "\t", "\n", "'", '"', "\\", "İ", "ﬀ", "ẞ", " "]
PERMS = ["read", "write", "delete", "execute", "delegate", "read_internal", "read_sensitive", "read_secret",
         "write_sensitive", "declassify", "ai:infer", "ai:train", "ai:exfiltrate", "custom", "Read"]

def rand_word():
    parts = []
    for _ in range(rng.randint(0, 4)):
        k = rng.random()
        if k < 0.5: parts.append("".join(rng.choice("abcdefghijklmnopqrstuvwxyzAZ0123") for _ in range(rng.randint(1, 6))))
        elif k < 0.75: parts.append(rng.choice(["_", "-", "__", "-_"]))
        else: parts.append(rng.choice(SPECIAL))
    return "".join(parts)

def rand_policy(valid):
    n = rng.randint(0, 7)
    names = []
    while len(names) < n:
        w = rand_word() if rng.random() < 0.6 else rng.choice(["analyst", "data_analyst", "deploy-bot", "a"]) + str(len(names))
        if valid and w in names:
            continue
        names.append(w)
    roles = []
    for i, nm in enumerate(names):
        r = {"name": nm}
        if rng.random() < 0.8: r["permissions"] = rng.sample(PERMS, rng.randint(0, 4)) + ([rand_word()] if rng.random() < 0.1 else [])
        if rng.random() < 0.8: r["resources"] = [rng.choice(["docs/*", "code/**", "*", "x/y", rand_word()]) for _ in range(rng.randint(0, 3))]
        if rng.random() < 0.6:
            if valid:
                cands = names[:i]  # parents declared earlier: acyclic
            else:
                cands = names + ["ghost"]
            if cands: r["inherits"] = rng.sample(cands, min(len(cands), rng.randint(1, 3)))
        roles.append(r)
    return policy_yaml(roles)

# 1. shipped policies (only rbac-example.yaml is RBAC; the others exercise the parse error)
for f in sorted(os.listdir(policies)):
    if f.endswith(".yaml"):
        cli_case(f"policies/{f}", os.path.join(policies, f))

# 2. random policies through the CLI, valid and invalid
for i in range(300):
    path = os.path.join(work, f"rand{i}.yaml")
    open(path, "w").write(rand_policy(valid=(i % 3 != 0)))
    cli_case(f"rand{i}", path)

# 3. error paths
cli_case("missing-policy", os.path.join(work, "does-not-exist.yaml"))
cli_case("unwritable-out", os.path.join(policies, "rbac-example.yaml"), out_name="no-such-dir/x.rs")
cli_case("out-is-dir", os.path.join(policies, "rbac-example.yaml"), out_name=".")

# 4. generate_rust without validation (cycles, dangling parents)
for i in range(300):
    raw_case(f"raw{i}", rand_policy(valid=False))

# 5. every Unicode scalar as the first char of a name segment and inside a quoted name
scalars = [c for c in range(0x80, 0x110000) if not (0xD800 <= c <= 0xDFFF)]
chunk = 20000
for start in range(0, len(scalars), chunk):
    part = scalars[start:start + chunk]
    roles = [{"name": "_".join(chr(c) for c in part[j:j + 100])} for j in range(0, len(part), 100)]
    raw_case(f"unicode@{part[0]:x}", policy_yaml(roles))

# 6. the OCaml target type-checks whenever it accepts a policy
ocamlc, cmi = os.environ.get("OCAMLC"), os.environ.get("TYPESEC_CMI")
if ocamlc and cmi:
    accepted = 0
    for i in range(300):
        path = os.path.join(work, f"rand{i}.yaml")
        out = os.path.join(work, f"gen{i}.ml")
        rc, so, se = run([gen_cli, "generate", "--policy", path, "--out", out, "--ocaml"])
        if rc != 0:
            continue
        accepted += 1
        rc, so, se = run([ocamlc, "-i", "-I", cmi, out])
        stats["cases"] += 1
        if rc != 0:
            stats["diffs"] += 1
            print(f"OCaml target does not compile for {path}:\n{se.decode()[:800]}")
    print(f"OCaml target: {accepted} random policies generated and type-checked")

# 7. Cypher DDL helpers
report("ddl", run([oracle, "ddl"])[1], run([gen_cli, "ddl"])[1])

print(f"{stats['cases']} cases, {stats['diffs']} differences, {stats['both_refused']} refused by both YAML parsers")
sys.exit(1 if stats["diffs"] else 0)

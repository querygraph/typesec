#!/usr/bin/env python3
"""Differential check of typesec_ppx against the Rust typesec-macro crate.

1. Every compile-fail case in fail/ (except the OCaml-only ones) is spelled
   in Rust, compiled with `cargo check`, and rustc's first error message is
   compared with the last line of fail/<case>.expected.
2. pascal_to_snake: random Rust identifiers get `#[derive(TypesecRole)]`;
   the printed `name()` values are compared with Typesec_ppx.pascal_to_snake
   (through names_exe, which prints one converted name per input line).

usage: macro_differential.py REPO SCRATCH_CRATE_DIR FAIL_DIR NAMES_EXE
Run with the workspace toolchain (PATH with ~/.cargo/bin, CARGO_TARGET_DIR set).
"""
import os, random, re, subprocess, sys

repo, crate, fail_dir, names_exe = sys.argv[1:5]
os.makedirs(os.path.join(crate, "src"), exist_ok=True)
open(os.path.join(crate, "Cargo.toml"), "w").write(f"""[package]
name = "macro_oracle"
version = "0.1.0"
edition = "2024"
[workspace]
[dependencies]
typesec-macro = {{ path = "{repo}/crates/typesec-macro" }}
typesec-core = {{ path = "{repo}/crates/typesec-core" }}
typesec-agent = {{ path = "{repo}/crates/typesec-agent" }}
serde_json = "1"
""")
for f in ("rust-toolchain.toml", "Cargo.lock"):
    open(os.path.join(crate, f), "w").write(open(os.path.join(repo, f)).read())

def cargo(cmd, body):
    open(os.path.join(crate, "src/main.rs"), "w").write(body)
    return subprocess.run(["cargo", cmd, "-q", "--message-format=short"], cwd=crate, capture_output=True, text=True)

P = "use typesec_macro::*;\n#[allow(dead_code)]\nfn main() {}\n"
FN = "fn read_report(_a: &serde_json::Value) -> &'static str { \"r\" }"
cases = {
    "derive_unknown_permission": '#[derive(TypesecRole)] #[role(permissions = "read, raed", resources = "docs/*")] struct Reader;',
    "derive_unknown_key": '#[derive(TypesecRole)] #[role(permissions = "read", scope = "docs/*")] struct Reader;',
    "derive_non_string": '#[derive(TypesecRole)] #[role(permissions = read)] struct Reader;',
    "derive_bare_key": '#[derive(TypesecRole)] #[role(permissions)] struct Reader;',
    "tool_missing_action": '#[typesec_tool(resource = "reports/q1")] ' + FN,
    "tool_missing_resource": '#[typesec_tool(action = "read")] ' + FN,
    "tool_unknown_key": '#[typesec_tool(action = "read", resource = "r", scope = "x")] ' + FN,
    "tool_non_string": '#[typesec_tool(action = read, resource = "r")] ' + FN,
}
# OCaml-only cases: lowercase role (module names), non-string payload, and
# the derive's missing-attribute message (names the OCaml attribute syntax).
skip = {"policy_lowercase_role", "policy_not_a_string", "derive_missing_attr", "tool_not_a_function"}
for f in sorted(os.listdir(fail_dir)):
    name = f[:-3]
    if f.startswith("policy_") and f.endswith(".ml") and name not in skip:
        m = re.search(r"\{\|(.*)\|\}", open(os.path.join(fail_dir, f)).read(), re.S)
        cases[name] = "policy! {" + m.group(1) + "}"

diffs = 0
for name, body in sorted(cases.items()):
    p = cargo("check", P + body + "\n")
    errs = [l.split("error: ", 1)[1] for l in p.stderr.splitlines() if "error: " in l and "could not compile" not in l]
    rust = errs[0] if errs else "NO ERROR"
    ocaml = open(os.path.join(fail_dir, name + ".expected")).read().rstrip("\n").splitlines()[-1].removeprefix("Error: ")
    if rust != ocaml:
        diffs += 1
        print(f"DIFF {name}\n  rust:  {rust}\n  ocaml: {ocaml}")

rng = random.Random(11)
KW = {"as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in",
      "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super",
      "trait", "true", "type", "unsafe", "use", "where", "while", "async", "await", "dyn", "abstract", "become", "box",
      "do", "final", "macro", "override", "priv", "typeof", "unsized", "virtual", "yield", "try", "gen", "union"}
names = set(["AnalystReadOnly", "AITrainer", "HTTPAuditLog", "Reader"])
while len(names) < 400:
    s = rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_") + "".join(
        rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_AAIIXX__aa") for _ in range(rng.randint(0, 9)))
    if s not in KW and s != "_" and not s.startswith("__") and s.strip("_"):
        names.add(s)
names = sorted(names)
body = "#![allow(non_camel_case_types, dead_code)]\nuse typesec_core::Role;\nuse typesec_macro::TypesecRole;\n"
body += "".join(f'#[derive(TypesecRole)] #[role(permissions = "read")] struct {n};\n' for n in names)
body += "fn main() {\n" + "".join(f'    println!("{{}}", {n}::name());\n' for n in names) + "}\n"
p = cargo("run", body)
rust = p.stdout.splitlines()
ocaml = subprocess.run([names_exe], input="\n".join(names) + "\n", capture_output=True, text=True).stdout.splitlines()
for n, a, b in zip(names, rust, ocaml):
    if a != b:
        diffs += 1
        print(f"DIFF pascal_to_snake {n}: rust={a} ocaml={b}")
if len(rust) != len(names) or len(ocaml) != len(names):
    diffs += 1
    print("DIFF name count", len(names), len(rust), len(ocaml), p.stderr[-2000:])
print(f"{len(cases)} error cases + {len(names)} names, {diffs} differences")
sys.exit(1 if diffs else 0)

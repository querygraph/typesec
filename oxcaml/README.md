# TypeSec in OxCaml

This directory is the OxCaml port of the TypeSec authorization core, and the
native layer behind the Python package. `typesec` on Python (`TypesecGate`,
`ToolGate`, `MemoryGate`, `Decision`, `check`, `validate`, plus the pure-Python
`report` and `adapters`) keeps its API and behavior. Only `typesec._native`
changed: it is now a `ctypes` binding to `typesec_native.so` built here,
replacing the PyO3 extension.

Everything here builds on the **OxCaml** switch `5.4.0+ox` (OxCaml 5.4.0).
Stock OCaml is not targeted. The code uses no OxCaml-only syntax, but the
build, the tests and the measurements below were all done on OxCaml.

```bash
opam exec --switch 5.4.0+ox -- dune build   # library, typesec CLI, typesec_native.so
opam exec --switch 5.4.0+ox -- dune test    # unit tests, Lean goldens, compile-fail guards
pip install crates/typesec-python            # wheel with the .so (from the repo root)
```

## Layout

| Path | What it is | Rust counterpart |
|---|---|---|
| `lib/perm.mli` | sealed permissions (phantom types) and the implication lattice as abstract witnesses | `permissions.rs`, `lattice.rs` |
| `lib/capability.mli` | unforgeable `('p, 'r) Capability.t`; `mint` is the only constructor and is audited | `capability.rs`, `policy/mint.rs` |
| `lib/secure_value.mli` | label-indexed values; `reveal` needs a `('p, 'l) reveals` witness; secrets need `read_secret`, and declassifying one needs two capabilities | `secure_value/` |
| `lib/policy.ml`, `combinator.ml`, `audit.ml` | the engine contract, the four combining strategies, audit sinks | `policy/`, `combinator.rs` |
| `lib/glob.ml` | a line-for-line port of the `glob` 0.3.4 crate with TypeSec's match options | `glob.rs` + `glob` crate |
| `lib/rbac.ml`, `odrl.ml`, `graph_policy.ml` | the three policy engines | `typesec-rbac`, `typesec-odrl` |
| `lib/tool_guard.ml`, `dialects.ml`, `json_schema.ml` | deny-by-default tool-call guarding, the five dialect codecs, `args_schema` validation | `typesec-agent::interop` |
| `lib/memory.ml` | the Marciana vault and tool router behind `MemoryGate` | `typesec-memory` (vault, router, in-memory store) |
| `lib/json.ml`, `yaml.ml`, `yaml_decode.ml`, `rfc3339.ml` | serde_json-compatible JSON, a YAML subset, serde-style decoding, chrono-style timestamps | serde_json, serde_norway, chrono |
| `native/` | `typesec_call(op, json)` / `typesec_free` C ABI and the dispatcher | `typesec-python` (PyO3) |
| `bin/typesec.ml` | `typesec check` / `typesec validate` | `typesec-cli` |

## The type-level guarantees

In Rust, sealed traits and private constructors carry the security
invariants. Here, abstract types in `.mli` files carry them. You cannot write
a capability literal, invent a permission or a lattice edge, or reveal a
`secret` value with anything but `read_secret`. `test/negative/` holds the
compile-fail guards, the counterpart of the Rust trybuild tests: each case
must be rejected by the type checker, and a control file shows the
legitimate counterpart type-checks.

## How the port is verified

- **Lean goldens** (`test/unit.ml`). The permission lattice and all 1,364
  combinator cases in `proofs/lean/golden/` are replayed against the OxCaml
  code, the same contract the Rust conformance test enforces.
- **Python differential** (`test/differential.py`). 22,079 cases are run
  through the Rust PyO3 extension and through the OxCaml backend, and the
  results are diffed. The cases cover:
  - the three example policies across subjects, actions, resources and purposes;
  - glob edge cases plus 3,000 seeded random patterns;
  - ODRL operators against present and missing context;
  - graph-policy validation;
  - `ToolGate` argument checks and all five dialects;
  - `MemoryGate` flows;
  - YAML syntax variants;
  - error types and messages.

  Result: **0 behavior differences**. One message-only difference remains
  (libyaml's wording for a flow collection cut off at end of input). Four
  cases are the deliberate refusals listed below.
- **CLI differential** (`test/cli_differential.py`). 2,064 `check` /
  `validate` invocations are compared with the Rust `typesec` binary on exit
  code, stdout and error line. Result: **0 differences**.
- **Examples.** `agent_interop_demo.py` and the company-graph examples print
  byte-identical output on both backends.

## Deliberate differences

These all fail closed: the OxCaml side refuses input it does not
understand, and never gives it a different meaning.

- **YAML subset.** Anchors and aliases, tags, block scalars (`|`, `>`) and
  multi-document streams are load errors. The Rust side accepts them. No
  shipped policy uses them.
- **JSON Schema subset.** `args_schema` supports the validation keywords
  that tool schemas use: types, enums, bounds, string and array and object
  constraints, combinators, conditionals, and local `$ref`. A schema with
  any of the following is refused at bind time instead of being half-checked:
  - `unevaluated*`;
  - `dependentSchemas`;
  - `min/maxContains`;
  - dynamic references;
  - remote references.

  `pattern` uses the `re` library's Perl syntax. Lookaround and backreferences
  are refused.
- **Case-insensitive memory search** folds ASCII, Latin-1, Latin
  Extended-A, Greek and Cyrillic. Rust folds all of Unicode.

## Not ported

The Rust workspace stays the reference implementation and the differential
oracle. These parts of it have no OxCaml counterpart yet:

- DID/TypeDID envelopes and their crypto;
- signed decision receipts and `--audit-log` / `replay`;
- the `mcp-gate`, `proxy` and `memory-serve` servers;
- JWT/OIDC, WorkOS and Arcade providers;
- Marciana cognition, governed sources and persistent stores;
- codegen and the `policy!` macro;
- the wasm binding;
- the CLI's `run` and `generate` subcommands.

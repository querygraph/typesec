# TypeSec in OxCaml

This directory ports the whole Rust TypeSec workspace to OxCaml. It is also
the native layer behind the Python package:
- The `typesec` package keeps its API and behavior: `TypesecGate`,
  `ToolGate`, `MemoryGate`, `Decision`, `check`, `validate`, and the
  pure-Python `report` and `adapters`.
- Only `typesec._native` changed. It is now a `ctypes` binding to
  `typesec_native.so` built here, in place of the PyO3 extension.

## Install Cannaregio

In an OxCaml switch with the OxCaml overlay enabled, run

```sh
opam repository add typesec-releases git+https://github.com/querygraph/typesec.git#opam
opam install typesec.1.1.0
typesec --version
```

Dune consumers can use `(libraries typesec typesec.memory)`. The opam
package installs a `typesec` command, which shares its name with the Rust CLI.

## Build from source

Everything here is built and tested on the **OxCaml** switch `5.4.0+ox`
(OxCaml 5.4.0). Stock OCaml is not targeted, and none of the results below
were measured on it.

```bash
opam exec --switch 5.4.0+ox -- dune build   # every library, the typesec CLI, typesec_native.so
opam exec --switch 5.4.0+ox -- dune test    # all suites, golden replays, compile-fail guards
pip install crates/typesec-python            # wheel carrying the .so (from the repo root)
```

The base libraries use the switch's stdlib, `unix`, `threads`, `re`,
`zarith` and `ppxlib`, plus the system libcurl. Crypto, JSON, YAML and
HTTP serving are implemented here.

## A parallel memory search with Vox

Install `aurox` 0.3.0 in the same switch following
[the Vox Guide](https://firstpair.org/read/vox/). The optional
`typesec.vox` library is available when Dune finds `aurox` at build
time. Install the latter first. For an existing opam installation
run `opam reinstall typesec.1.1.0` after installing `aurox`.
From this directory run

```sh
TYPESEC_VOX=1 dune exec examples/vox_memory/vox_memory.exe
TYPESEC_VOX=1 dune runtest examples/vox_memory vox/test
```

The [agent](examples/vox_memory/vox_memory.ml) asks the real vault
for a listing, then for the first matching item. A listing can
report one redaction. A text query must hide even the existence
of that match. To use the same path when creating a vault, write

```ocaml
let vault =
  Typesec_vox.create_vault ~jobs:4 ~grain:512 store
  |> Typesec_memory.Vault.with_policy engine
```

Call `Vault.recall` as usual. After authorization, the vault hands
the text or entity ranking to [Typesec_vox](vox/typesec_vox.mli).
The workers select IDs using frozen metadata. The vault checks each
occurrence again before releasing any contents and auditing the read.
A listing still follows the redaction rules. The example compares
every response with a vault that selects records sequentially.
No prover, container or language model is needed to run the example.

## Crate map

| Rust crate | OxCaml | Notes |
|---|---|---|
| `typesec-core` | `lib/` (library `typesec`) | permissions, lattice, capabilities with revocation and mint options, labeled values, policy, combinators and builder, audit, agent typestate |
| `typesec-rbac` | `lib/rbac.ml`, `lib/graph_policy.ml`, `codegen/` | RBAC and graph engines; the code generator (Rust output byte-identical, plus an OCaml target); Cypher DDL helpers |
| `typesec-odrl` | `lib/odrl.ml` | three-valued constraints, prohibitions, duties |
| `typesec-agent` | `agent/` (`typesec_agent`), `lib/tool_guard.ml`, `lib/dialects.ml`, `lib/json_schema.ml` | SecureAgent, ProtectedTool, registry, conversation typestate, the deny-by-default guard and five dialect codecs |
| `typesec-macro` | `ppx/` (`typesec_ppx`) | `[@@deriving typesec_role]`, `[%%typesec_policy]`, `let%typesec_tool` |
| `typesec-memory` | `memory/` (`typesec_memory`), `integrations/ollama/`, `receipt/memory/` | Marciana: vault, stores, index, governed sources, cognition, router; Ollama extractor; the `receipts` feature |
| `typesec-integrations` | `did/`, `receipt/`, `integrations/`, `http/` | DID/TypeDID envelopes and gateway, signed receipts, JWT/OIDC, WorkOS, Arcade, Pydantic AI, OTel sink, `HttpClient` |
| (crypto crates) | `crypto/` (`typesec_crypto`) | SHA-2, HMAC, base64, Ed25519, X25519, ChaCha20-Poly1305, RSA/ECDSA verification |
| `typesec-cli` | `bin/`, `server/` | every subcommand: check (with `--audit-log`), validate, run, generate, mcp-gate, proxy, memory-serve, replay |
| `typesec-python` | `native/` + `crates/typesec-python/python/typesec/_native.py` | C ABI `typesec_call(op, json)` and the ctypes shim |
| `typesec` (umbrella) | `umbrella/` (`typesec_umbrella`, `typesec_umbrella_full`) | default features, and `full` with integrations |
| `typesec-wasm` | `wasm/` (`typesec_wasm`), `wasm/js/` | the `WasmGate` / `WasmToolGate` / `WasmMemoryVault` API, compiled by wasm_of_ocaml (and js_of_ocaml); the JS classes in `wasm/js/typesec_wasm.mjs` over one exported entry point; see "The wasm build" |

## Type-level guarantees

In Rust, sealed traits and private constructors carry the security
invariants. Here, abstract types, phantom types and GADTs in `.mli` files
carry them. Every Rust trybuild compile-fail case has a dune rule that
requires the type checker to reject it with the expected error text. These
guards live in:
- `coretest/negative/`
- `agent/test/negative/`
- `memory/test/negative/`
- `receipt/test/negative/`
- `ppx/test/fail/`

Each set has a control file that must compile.

## How the port is verified

From the repository root, `python3 scripts/verify_lean.py --oxcaml` runs
`proofs/surface.exe` and checks the permission and label tables against
the same Lean model as Rust. It exercises all sixteen typed joins through
`Secure_value.zip`. This optional check needs Lean and the LeanOx checker.
See [formal verification](../docs/formal-verification.md) for setup and scope.

Each part is checked against the Rust implementation itself, not only
against its own tests:

| Area | Check | Result |
|---|---|---|
| Lean model | `test/unit.ml`, `coretest/`: lattice and 1,364 combinator goldens | all agree |
| Python package | `test/differential.py`: 22,079 cases through the PyO3 extension and through OxCaml | 0 behavior differences (see the deviations below) |
| CLI | `test/cli_differential.py`: 3,846 cases (one-shot commands, audit/replay, MCP sessions, memory-serve, proxy sessions with SSE scrubbing) | 0 differences |
| Core/agent | `coretest/differential/run.sh` | 51/51 observable strings identical |
| Codegen and macros | `codegen/test/differential.py`, `ppx/test/macro_differential.py` | 0 differences over about 2,250 cases |
| Crypto | RFC/FIPS vectors, plus a Rust-crate corpus (2,470 replayed in `dune test`, about 24,000 run) | 0 mismatches |
| JWT/providers | Rust oracle corpus (1,011 replayed in `dune test`, about 36,000 run) | 0 differences |
| DID/receipts | Rust oracle (about 30,000 requests; both sides open each other's envelopes; re-sealed envelopes, tokens and documents byte-identical) | 0 differences |
| Memory | all crate tests, plus byte-identical record/proposal/digest JSON | pass |
| wasm API | `wasm/test/differential.py` against the crate's own `lib.rs`/`memory.rs` with the wasm-bindgen layer stripped (`make_oracle.sh`), natively (5 seeds) and on the compiled `.wasm`/`.js` (3 seeds), 4,552 cases per seed; `shim_test.mjs` (the crate's `smoke.mjs` through the JS classes); the `wasm/js/portable` native/js/wasm probe | 0 differences; shim passes; outputs identical |

All the Rust tests of each crate are ported as OCaml tests.

## Deliberate differences

These fail closed: the OxCaml side refuses input it does not support. It
never gives such input a different meaning.

- **YAML subset.** These are load errors:
  - anchors and aliases;
  - tags;
  - block scalars (`|`, `>`);
  - multi-document streams.
- **JSON Schema subset** for `args_schema`. A schema using any of these is
  refused when the tool is bound:
  - `unevaluated*`;
  - `dependentSchemas`;
  - `min/maxContains`;
  - dynamic references;
  - remote references.

  `pattern` uses the `re` library's Perl syntax; lookaround is refused.
- **Timestamps** in DID envelopes and receipts accept a strict RFC 3339
  subset. Chrono's relaxed forms and leap second 60 are refused.
- **Cypher DDL** parses only `CREATE/DROP CONSTRAINT`.

Other differences, listed in each directory's tests and commit history:
- **Case-insensitive memory search** folds Latin, Greek and Cyrillic,
  where Rust folds all of Unicode.
- **No async API.** There is none in OCaml; the sync functions give the
  same decisions as Rust's default async methods.
- **No tracing logs.** Only audit sink events are emitted.
- **Capabilities can be copied.** They are not linear values here.
- **Error message wording.** Some serde decode error messages differ in
  wording, but not in decision.

## Security caveats

- **Not constant time.** `crypto/` does bignum arithmetic with zarith, so
  Ed25519 signing, X25519 and Poly1305 have timing side channels that the
  Rust dalek/RustCrypto crates avoid. Secrets are not zeroized. See
  `crypto/README.md`.
- **HTTP over libcurl.** HTTP goes through the system libcurl, with a 30 s
  timeout and only http/https.

## The wasm build

`typesec-wasm` is ported as two parts:
- **The API.** `wasm/` holds the semantics and a dispatcher, both plain
  OCaml, built and tested natively against the Rust crate.
- **The JS entry.** `wasm/js/` holds the entry, which exports that
  dispatcher to JavaScript, and `typesec_wasm.mjs`, which rebuilds the
  wasm-bindgen classes on top of it.

Compiling the entry needs `js_of_ocaml` and `wasm_of_ocaml`, which are not
part of a plain OxCaml switch, so the entry and its tests are gated behind
`TYPESEC_WASM=1`. On this machine the `5.4.0+ox` switch now has:
- `js_of_ocaml` and `wasm_of_ocaml-compiler` 6.4.1+ox;
- cmdliner 2.1.2 (they need ≥ 2.0).

binaryen comes from its upstream release in
`~/.local/opt/binaryen-version_134.a`. Homebrew cannot install it on this
Intel Mac, because it builds from source and `/usr/local/libexec` is
root-owned. So `wasm-opt` has to be on the PATH, and opam has to be told
the dependency is present:

```bash
export PATH=$HOME/.local/opt/binaryen-version_134.a/bin:$PATH
# once: opam install --switch 5.4.0+ox --assume-depexts wasm_of_ocaml-compiler js_of_ocaml
TYPESEC_WASM=1 opam exec --switch 5.4.0+ox -- dune build @wasm/js/all   # .bc.js and .bc.wasm.js
TYPESEC_WASM=1 opam exec --switch 5.4.0+ox -- dune test                 # adds the compiled-module tests
```

What is checked against the compiled modules (`.bc.wasm.js` and `.bc.js`):
- **Rust differential.** `wasm/test/differential.py` runs through
  `compiled_driver.mjs`:
  `python3 wasm/test/differential.py <oracle> "node wasm/test/compiled_driver.mjs _build/default/wasm/js/typesec_wasm_js.bc.wasm.js"`.
  0 differences over 3 seeds of 4,552 cases, for both modules.
- **Smoke scenario.** `shim_test.mjs` runs the crate's `smoke.mjs` scenario
  through `typesec_wasm.mjs`'s own `load()`.
- **Portability probe.** `wasm/js/portable/` is built native, js and wasm,
  run on one generated corpus, and the three outputs must be identical. The
  corpus covers JSON numbers, RFC 3339 times, memory drafts with their
  SHA-256 digests, and fresh record ids.

An `int` has 32 bits under js_of_ocaml and 31 under wasm_of_ocaml, so
code that relies on 63-bit ints breaks there. The probe found four places
that did, and all four are fixed:
- SHA-256 words;
- `Time` seconds (now `int64`);
- the JSON exponent;
- JS's half-up `toExponential` on exact float ties.

The crypto, DID and JWT libraries are not linked into the wasm build, and
they still assume 63-bit ints.

## Examples

`examples/` ports every Rust example in `../examples/`, one directory each.
They use only the public OxCaml libraries:
- `core_capability`
- `rbac_agent`
- `odrl_agent`
- `provider_integrations`
- `did_messaging`
- `typedid_agent_communications`
- `memory_agent`
- `memory_consolidation`
- `graph_policy_schema`
- `company_graph_grust_sail`

Run one with
`opam exec --switch 5.4.0+ox -- dune exec examples/rbac_agent/rbac_agent.exe`.

Each example's output must equal the Rust example's stdout with the tracing
lines removed. `examples/expected/` stores those outputs, and `dune test`
diffs them (`examples/check.sh`). Only per-run random values are masked:
memory ids, the DID ciphertext and the reply DID.

The port has no Grust or Sail. The two company-graph examples therefore run
their graph-store steps on a small in-memory stand-in,
`examples/company_graph_grust_sail/graph_store.ml`:
- typed-graph storage;
- schema validation;
- one Cypher mutation shape.

The typesec parts of those examples, the policy, the engine, the schema DDL
and the typed capabilities, are the real port. If a Sail server is
listening, the example says the write is skipped instead of pretending to
perform it.

`odrl_agent` uses a policy window that ends on 2027-01-01, as the Rust
example does. From that date its first scenario is denied, so both examples
need a new date.

## The browser demo

`wasm/web/` is a single page over the compiled `.wasm`. It loads a policy
(RBAC or ODRL) and then offers:
- **Decisions:** a subject, action and resource check (`WasmGate`).
- **Tool calls:** guarding in all five dialects (`WasmToolGate`).
- **Memory:** an in-memory vault with remember, recall at a chosen
  clearance and forget (`WasmMemoryVault`).

Everything runs locally:

```bash
export PATH=$HOME/.local/opt/binaryen-version_134.a/bin:$PATH
TYPESEC_WASM=1 opam exec --switch 5.4.0+ox -- dune build @wasm/web/site
python3 -m http.server -b 127.0.0.1 -d _build/default/wasm 8000   # open http://127.0.0.1:8000/web/
```

In a browser there is no `/dev/urandom`, so memory record ids come from a
generator seeded by `crypto.getRandomValues`, through the js/wasm runtime's
`Random.self_init`.

The Rust workspace stays in the repository as the reference implementation,
which the differential harnesses compare against.

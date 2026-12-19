# Changelog

All notable changes to this repository are recorded here. Keep entries grouped
by release version, then by the date the logical change landed.

## Unreleased

## 1.1.0 — Cannaregio

### 2026-12-19

- Have the Vox agent request the hidden note by ID. Check its redacted
  stub against the listing, suppress it from text matches and require
  the right audit event on each path.

- Use the same single author name in the book metadata, title page
  and Kindle entry.

- Put the publisher, version and full source commit immediately after
  the cover in the EPUB as well as the PDF. Check both pages in the
  shared book build and preserve the versioned Kindle title.

- Include the 1.1.0 manual in PDF, EPUB, MOBI and web editions with
  a chapter on the hidden espresso match, the by-ID lookup and the Vox
  vault. The publication pages identify source revision `49c2258b`.

- Keep the OxCaml build and the opam test step on the same release
  profile. A client linking the installed vault and core libraries
  after `--with-test` now gets matching native objects.

- Release the Rust workspace, OxCaml package and Python bindings as
  1.1.0. The manual walks through a real vault read and both proof
  routes. The book build checks the search source and demo transcript.
- Keep the TypeSec-only release independent of the existing stale
  dependency pins in Marciana, LakeCat, Pinax and QueryGraph. See
  [the release record](RELEASES.md#cannaregio-dependency-check).

- Add `Typesec_vox.create_vault` for live text and entity queries.
  The vault checks authority before reading the ranking and rechecks
  each selected occurrence before releasing any content. Compare
  the complete reply with sequential selection and reject malformed
  results from a test selector.

- Check the same 52 memory decisions with Vermod’s slean and LeanOx
  pair, its new Rattle and Vox pair, or both. The AnTT path checks the
  real search caller and never invokes Lean.

- Add the optional `typesec.vox` OxCaml library for ordered content
  search and a memory-agent demo. Freeze the same five eligibility
  facts used by the vault. Check the visible prefix with and without
  a higher-ranked internal match.

### 2026-12-16

- Compare TypeSec 1.0.0 with WorkOS and Arcade.dev in `POSITION.md`,
  including provider composition tests and integration priorities.

- Publish checksum-verified Python distributions from stable GitHub
  releases through PyPI Trusted Publishing. Allow manual dispatch from
  main for an existing release.

## 1.0.0 — Spinoza

### 2026-12-16

- Release the workspace and Python package as 1.0.0 with Grust 0.24.1.
  Package the OxCaml CLI and libraries for opam and include the native
  runtime sources in the Python source distribution.

- Generate Rust and OxCaml memory label and vault visibility decisions
  from two shared Vermod Verified Modules. CI checks both backends, the
  axiom-free laws and the checked-in decisions.

- Upgrade the workspace, OxCaml comparison probe and slean build to Rust
  1.100.1. Refresh the compile-fail diagnostics and regenerate the OxCaml
  escaping and uppercase tables to match Rust's Unicode 18 behavior.

### 2026-12-15

- Check Rust permission implications, read authorities, label joins and
  reveal grants against Lean on every pull request and push to main.
  Replay the proofs with slean, including secret access and the intersection
  of readers after a join. Add an optional OxCaml and LeanOx check using the
  same proofs. Document coverage and the proposed rollout in
  `docs/formal-verification.md`.

### 2026-12-14

- Add a browser demo over the OxCaml `.wasm` (`oxcaml/wasm/web/`, built
  with `dune build @wasm/web/site`).
  - What it offers: policy decisions, tool-call guarding in all five
    dialects, and a capability-secured memory vault, all computed in the
    page.
  - Supporting changes: `typesec_wasm.mjs`'s `load()` adds the module as a
    classic `<script>` in a browser. In a browser, memory record ids come
    from a generator seeded by `crypto.getRandomValues`, because there is
    no `/dev/urandom`.

- Port every Rust example to OxCaml (`oxcaml/examples/`).
  - Each example's output equals the Rust example's stdout with tracing
    lines removed. `dune test` checks this against `examples/expected/`,
    masking only per-run random ids and ciphertext.
  - The two company-graph examples run their Grust/Sail graph-store steps on
    a small in-memory stand-in, because the port has no Grust.
  - Add `Graph_policy.document_of_json` and `document_of_json_value`, the
    missing counterparts of Rust's `GraphPolicyDocument::from_json` and
    `from_json_value`. The YAML loader now shares their decode.

- Fix `examples/odrl_agent.rs`. Scenarios 1 and 3 printed "Unexpected
  denial" because the purpose was set with `OdrlEngine::with_context`, which
  only the plain `check` reads; minting evaluates the request's own context.
  Each scenario now passes its purpose with the request
  (`request_capability_with` and `MintOptions::context`). The bug predates
  this release.

- Fix `examples/provider_integrations.rs`, which panicked once the WorkOS
  engine began percent-encoding the subject in its URL. Its mock HTTP
  response is now keyed on the encoded URL (`user%40example.com`). CI
  compiles the examples but does not run them.

- Add a Lean 4 formalization of the authorization core (`proofs/lean`):
  combinators, permission lattice, capability minting/coercion/expiry/
  revocation, labeled values, agent typestate, RBAC, ODRL, graph policy, and
  the tool-call guard, with an end-to-end theorem for a guarded
  `DenyOverrides[RBAC, ODRL]` deployment. No `sorry`; standard axioms only.
- Add `typesec-core/tests/lean_conformance.rs`, which replays the model's
  1,364 combinator cases and the lattice table against the Rust code, and a
  `lean` CI job that checks the proofs and that the goldens are current.
- Document the theorem map, trust boundary, and proof-surfaced findings in
  `docs/formal-verification.md`.
- Port the TypeSec authorization core to OxCaml (`oxcaml/`, built on the
  `5.4.0+ox` switch). The port covers:
  - sealed permissions, the implication lattice, unforgeable capabilities and
    labeled values as abstract types;
  - the combinators;
  - the RBAC, ODRL and graph-policy engines;
  - the deny-by-default tool guard with its five dialect codecs and an
    `args_schema` subset;
  - the Marciana memory vault and router;
  - serde-compatible JSON/YAML decoding;
  - `typesec check`/`validate`;
  - a C ABI (`typesec_native.so`).

  `dune test` replays the Lean goldens and runs compile-fail guards.
  `test/differential.py` (22,079 cases against the PyO3 extension) and
  `test/cli_differential.py` (2,064 cases against the Rust CLI) report no
  behavior differences. The OxCaml YAML subset refuses anchors, tags and
  block scalars (fail closed). The scope and what is not ported are listed in
  `oxcaml/README.md`.
- Back the Python package with the OxCaml port. `typesec._native` is now a
  `ctypes` shim over `typesec_native.so`. It keeps the classes, signatures,
  exception types and messages, and `Decision` reprs of the PyO3 module. The
  package builds with setuptools: `setup.py` runs dune on the OxCaml switch
  and ships one `py3-none-<platform>` wheel. Build instructions in the
  READMEs, examples and tests now use dune or pip instead of maturin. The
  PyO3 crate stays in the workspace as the reference oracle.
- Complete the OxCaml port of `typesec-core` and `typesec-agent`. New in
  OxCaml:
  - core: revocation epochs and lists, mint options, the full `reveals`
    table with `join`/`zip`, fallback engines, the combinator builder, the
    lattice engine and agent typestate;
  - agent: `oxcaml/agent/` with SecureAgent, ProtectedTool and its registry,
    conversation typestate and interop helpers;
  - `oxcaml/http/`: a libcurl client with the `HttpClient` contract and
    reqwest's error texts.

  Tests: every trybuild compile-fail case becomes a dune rule that requires
  the expected type error, and the crates' tests are ported (158 OCaml
  tests). A Rust/OCaml probe agrees on all 51 observable strings. A fix
  that came out of the port: `reveal`/`declassify` now refuse expired
  capabilities first, as Rust does.
- Port `typesec-macro` and the RBAC code generator to OxCaml.
  - `oxcaml/ppx/` provides `[@@deriving typesec_role]`, `[%%typesec_policy]`
    (the Rust DSL grammar, with syn's error messages) and
    `let%typesec_tool`. It has 21 compile-fail cases.
  - `oxcaml/codegen/` has two generators:
    - a Rust generator byte-identical to `typesec generate` (0 differences
      over about 2,250 differential cases);
    - an OCaml target whose generated modules type-check against
      `Typesec.Perm`.

    It also ports the company-graph Cypher DDL helpers.
- Port `typesec-memory` (Marciana) to OxCaml (`oxcaml/memory/`). The port
  covers labels, spaces, records, the vault, the in-memory and typed-graph
  stores, the index, governed sources, the whole cognition pipeline,
  extraction, conformance and the router.
  - Tests: all 137 Rust tests and the compile-fail guards are ported, and
    proposal, digest and record JSON are byte-identical to the Rust crate.
  - `MemoryGate` now runs on this library, and the Python differential is
    unchanged.
  - Two fail-closed fixes came out of the port: an overflow check on
    lineage/budget arithmetic, and the redacted proposal `Debug` text.
- Add `oxcaml/crypto/`, pure-OCaml cryptography on zarith for the
  integrations port. It provides:
  - hashing: SHA-256/384/512, HMAC and MGF1;
  - base64;
  - Curve25519 and AEAD: Ed25519 (dalek `verify` semantics), X25519,
    ChaCha20-Poly1305;
  - JWT verification: RSA PKCS#1 v1.5/PSS (ring's key rules) and ECDSA
    P-256/P-384.

  Tests: 868 checks against official vectors and a replayed corpus of
  answers from the Rust crates themselves. Not constant time: Ed25519
  signing, X25519 and Poly1305 have timing side channels (see
  `oxcaml/crypto/README.md`).
- Port the rest of `typesec-cli` to OxCaml.
  - Commands: `check --audit-log`, `replay`, `run`, `generate`, `mcp-gate`,
    `proxy` and `memory-serve`, plus clap-compatible help and usage
    errors.
  - Support: an HTTP/1.1 server and a libcurl upstream leg for the proxy
    (`oxcaml/server/`).
  - Tests: `test/cli_differential.py` covers 3,846 cases against the Rust
    binary with 0 differences, including scripted MCP sessions and proxy
    sessions with SSE scrubbing; 44 Rust CLI unit tests are ported.
  - The fail-closed transport behaviour matches Rust.
- Fix: OxCaml JSON numbers now parse with serde_json's default algorithm
  (u64 significand, then one power-of-ten scaling) instead of correctly
  rounded `strtod`. Long integers and long mantissas could re-serialize
  differently from Rust before, e.g. `123456789012345678901234`. Checked
  against serde_json 1.0.157 on 20,012 numbers.
- Port the JWT/OIDC and provider parts of `typesec-integrations` to OxCaml
  (`oxcaml/integrations/`):
  - JWT: the authenticator with its throttled JWKS refetch, and the engine,
    on a port of jsonwebtoken 9.3.1 validation with serde-exact error
    texts;
  - providers: the shared provider engine, WorkOS, Arcade, Pydantic AI, and
    the OTel sink interface;
  - a libcurl-backed Ollama extractor for Marciana
    (`typesec_memory_ollama`).

  A differential against the Rust crate covers about 36,000 generated cases
  (all JWT algorithms, validation corners, tampering, malformed JWKS, and
  the providers' recorded HTTP requests) with 0 differences. 1,011 of them
  are replayed in `dune test`.
- Port DID/TypeDID messaging and signed receipts to OxCaml:
  - `oxcaml/did/`: identifiers, documents, the Ed25519 and demo keystores,
    envelopes, auth, replay protection, the gateway with receive-side
    profile checks, TypeDID negotiation, and Ollama over DID;
  - `oxcaml/receipt/`: decision, semantic and cognition receipts, with a
    serde-shaped decoder/encoder;
  - Marciana's `receipts` feature, as the bridge library
    `typesec_memory_receipts`.

  Tests: every Rust test and both trybuild guards are ported. A Rust oracle
  checked:
  - about 30,000 cross-implementation requests, with 0 differences;
  - envelopes and receipts open and verify on both sides;
  - the same rejections and error texts on the mutated inputs;
  - byte-identical re-sealed envelopes, receipt tokens and DID documents.

  The security fixes from the review hold: kid/nonce in the signing input,
  AEAD-bound headers, signature-normalised replay keys, the lifetime cap,
  future-date rejection and the payload limit.
- Add the OxCaml umbrella libraries `typesec_umbrella` (the default features
  of the `typesec` crate) and `typesec_umbrella_full` (with integrations).
  Rewrite `oxcaml/README.md` as the crate map and verification record of
  the full port. `typesec-wasm` is the one crate not ported: it needs
  `wasm_of_ocaml`, which is not installed on the OxCaml switch.
- Fix two OxCaml parser messages found by the wasm differential:
  - JSON input that ends right after `[` now reports "EOF while parsing a
    list", and input that ends after a comma in an object reports "EOF
    while parsing a value", as serde_json does.
  - A YAML document with no content (empty, comments only, or a bare
    `---`) is read as an empty mapping, as serde_norway reads it. It now
    fails with "missing field `roles`" or "missing field `policies`" at
    the end of the input.
- Port `typesec-wasm` to OxCaml (`oxcaml/wasm/`).
  - What it contains: the `WasmGate` / `WasmToolGate` / `WasmMemoryVault`
    semantics and a dispatcher in plain OCaml, a one-function
    js_of_ocaml/wasm_of_ocaml entry, and `typesec_wasm.mjs`, which rebuilds
    the wasm-bindgen classes, thrown errors included.
  - Checks: `wasm/test/differential.py` compares the API with the crate's
    own sources, with the wasm-bindgen layer stripped (`make_oracle.sh`): 0
    differences over 5 seeds of 4,552 cases. `shim_test.mjs` runs the
    crate's `smoke.mjs` scenario through the JS classes on node.
  - Not yet built: compiling to `.wasm` needs `wasm_of_ocaml`, which is not
    installed on the shared switch, so the entry is gated behind
    `TYPESEC_WASM=1`.
- Fix 63-bit `int` assumptions in the OxCaml code linked into the wasm
  build. An `int` has 32 bits under js_of_ocaml and 31 under wasm_of_ocaml,
  and the compiled module was wrong in four places:
  - Memory SHA-256 computed wrong digests. It now uses `Int32` words.
  - `Time` seconds overflowed, and record ids lost their timestamp. `Time.t`
    seconds are now `int64`, which changes the public type to
    `{ sec : int64; nsec : int }`.
  - The explicit JSON exponent bound used `Int32.max_int`, which is -1 as a
    31-bit `int`. It now uses `Int64`, with Rust's i32 saturation.
  - Exact float ties printed half up, from JS `toExponential`. They now
    print half to even, as C and Rust do; float printing moved to
    `serde_float.ml`.

  Native behavior is unchanged: `dune test`, the CLI and Python
  differentials, and the 20,012-number serde_json corpus all show 0
  differences.
- Build the OxCaml `typesec-wasm` port to `.wasm` and `.js` with
  wasm_of_ocaml and js_of_ocaml 6.4.1+ox (`TYPESEC_WASM=1`). The compiled
  modules match the Rust crate with 0 differences over 3 seeds of 4,552
  cases (`compiled_driver.mjs`), pass the smoke scenario through
  `typesec_wasm.mjs`, and agree with the native build on the
  `wasm/js/portable` corpus.
- **Security (breaking): `Secret` is now strictly stronger than
  `Sensitive`.**
  - New permission `CanReadSecret` (`read_secret`). It implies
    `CanReadSensitive`, and nothing implies it.
  - `SecureValue::reveal` takes any capability whose permission reveals the
    label, via the sealed `Reveals<L>` relation. A unit test checks that
    relation against the lattice. Revealing a `Secret` with
    `CanReadSensitive` is now a compile error (new trybuild tests).
  - `declassify` is limited to labels up to `Sensitive`. The new
    `declassify_secret` needs both `CanDeclassify` and `CanReadSecret`.
  - DID/TypeDID payloads and prompts are now labeled `Sensitive`
    (confidential messages, not credentials), so existing `CanReadSensitive`
    callers keep working.
  - Marciana gains `MemoryVault::reveal_secret`, and ODRL gains the
    `read_secret` action.
  - In Lean, `secret_eq_sensitive` is replaced by `secret_strictly_above`,
    `reveal_secret_needs_readSecret` and `declassifySecret_authorized`, and
    the lattice goldens gain the new edges.
- **Fix:** `SemanticDecisionReceipt` accepts `sha256:` digests only in
  lowercase hex, matching cognition receipts, so a digest has one spelling.
- **Fix (graph policy, T3):** in an allow rule, a `path_exists` condition
  whose `from` and `to` are the same id holds only if that id is a node in
  the graph. Deny rules keep the old behavior so they never fire less
  often. The Lean model gains `pathMatches` with
  `pathMatches_granting_sound`, `pathMatches_ghost` and `pathMatches_deny_eq`.
- **Security:** `ToolCallGuard` refuses argument-derived resources and
  glob-constrained argument values that contain `.`, `..` or empty path
  segments, backslashes, or control characters. For example,
  `code/../secrets` used to match `code/*` as a string. A URL's `scheme://`
  is still accepted. Values are refused rather than normalized, because the
  tool, not the guard, interprets them.
- **Security:** conversation consent now asks the policy engine about every
  requested scope, not just `delegate`, so `Conversation::covers` never
  vouches for a scope the policy did not approve. The declared purpose is
  passed into each check. New `grant_via_with(engine, subject, &MintOptions)`
  for a custom lease; `grant_via` uses the defaults.
- **Security:** `WorkOsFgaEngine` percent-encodes the subject as one URL
  path segment, so a subject containing `/`, `..`, `?` or `#` can no longer
  send the authorization check to a different WorkOS endpoint.
- **Security:** `JwtAuthenticator` lets an unknown `kid` force a JWKS
  refetch only when the cache is older than the new `MIN_FORCED_REFRESH`
  (30 s). Before this, every forged token caused an outbound fetch.
- **Fix (Marciana):** `MemoryToolRouter` accepts a `space` argument only
  in the exact form `memory/<owner>/<name>` (no empty, `.` or `..`
  segments). It no longer rewrites other shapes into a different resource
  id than the one the guard checked.
- **Fix (Marciana):** `MemoryId::next` mints `mem-<time><counter><random>`
  ids (40 hex digits) instead of a per-process `mem-<n>` counter, which
  restarted processes reused against persistent stores.
- **Security (Marciana):** `MemoryVault::consolidate` no longer launders
  restrictions. A summary inherits quarantine from any source, is limited to
  the purposes all restricted sources permit (`DisjointSourcePurposes` when
  they share none), and expires no later than its earliest source. Supersede
  and invalidate steps reject already-invalidated records
  (`AlreadyInvalidated`), and both built-in stores keep the first
  `invalid_at` instead of rewriting it. `forget` now reports store failures
  instead of counting them as "not in this space".
- **Security (Marciana):** recall is no longer a content oracle. Records
  above the clearance ceiling are reported as redacted hits only for
  content-free selections (space scans, explicit ids); text, entity,
  semantic and graph-neighborhood recall omit them, and they no longer use up
  result slots. The `memory.recall` tool's model-chosen `clearance` can only
  lower `MemoryToolRouter::with_max_clearance` (default `internal`; an
  unknown name narrows to `public`), and `typesec memory-serve` gains
  `--max-clearance`. New `Label::parse`. The Python and wasm gates keep the
  full range because their host program, not a model, picks the clearance.
- **Security:** `TypeDidGateway::with_profiles` enforces the offered TypeDID
  profile on receipt — known profile id, mode and transport, policy action,
  required claims, and `max_payload_bytes` — so a peer that skips
  `SecureEnvelopeAdapter::wrap` is no longer exempt. New
  `DidError::ProfileNotOffered`.
- **Security:** the DID/TypeDID gateway rejects non-canonical (uppercase)
  hex in `signature`, `nonce`, and `ciphertext`; a re-cased signature used to
  verify under a fresh replay key, so an envelope could be replayed. It also
  rejects envelopes whose sender-chosen lifetime exceeds the new public
  `ENVELOPE_LIFETIME_SECS` (300 s) with `DidError::LifetimeTooLong`.
- **Security:** ODRL prohibitions no longer fail open on missing context.
  Constraints are three-valued (`constraint::evaluate_known`): an operand the
  context cannot decide (missing purpose or custom key, unparseable date)
  counts as satisfied for a prohibition and unsatisfied for a permission, so
  omitting `purpose` cannot escape a purpose-conditioned prohibition.
  `ConstraintEval` gains an `unknown` field. `OdrlEngine::from_yaml` rejects
  rule targets that are not valid globs; an invalid prohibition target given
  to `OdrlEngine::new` covers every resource. The Lean model now proves the
  engine never allows more when context is withheld.
- **Security:** `typesec proxy` no longer passes tool calls through
  unscrubbed. On enforced paths it requests `Accept-Encoding: identity` and
  rejects (502) encoded or non-JSON success bodies instead of forwarding them;
  streamed OpenAI chunks that carry `tool_calls` next to `content` forward
  only the text; unparseable SSE chunks and legacy `function_call` deltas are
  dropped (and force a rebuilt stream); Anthropic stream events are classified
  by their payload `type`, not the optional `event:` line; legacy
  `function_call` messages are scrubbed; and the Responses and batch APIs,
  which return tool calls no codec enforces, are refused with 501.
- **Security:** `typesec mcp-gate` now fails closed. Lines it cannot parse
  (lone surrogates, nesting past serde_json's limit, `NaN`) are answered with
  a JSON-RPC parse error instead of being forwarded, every element of a
  JSON-RPC batch is checked (a batch holding a denied call is not forwarded),
  and the server receives the gate's re-serialization of the checked message
  rather than the raw client bytes.

## 0.14.0 — Dorsoduro

### 2026-09-04

- Aligned the graph substrate with Grust **0.13.0 (Prawn)**: `grust-graph`,
  `grust-cypher`, and `grust-sail` now resolve from crates.io only; the
  sibling-checkout `path` dependencies were removed so a Typesec build can
  never pick up an in-progress Grust working tree.
- Bumped every workspace crate and intra-workspace requirement to `0.14.0`
  and prepared the registry release.

- Add a closed semantic decision vocabulary and signed, immutable-model-bound
  receipts for publication, consumption, field access, metric execution,
  semantic queries, and AI-context access.

- Align the Python graph-gate smoke test with the least-privilege
  `company/*/org-graph` persistence grant used by the company policy.
- Correct the company-graph example's aggregate persistence grant to the
  least-privilege `company/*/org-graph` shape. Regression tests now prove that
  a graph administrator can persist a tenant org graph without gaining an
  unrelated `company/<tenant>/payroll` write.
- Pass the company-graph live gate against QueryGraph's exact optimized
  graph-enabled Sail `c5309365` artifact: both expected authorization denials
  remain enforced and the permitted typed write persists 5 nodes and 4 edges.
  The gate also drove regression coverage for Grust's schema-declared node
  identity mapping without introducing a second Typesec-owned Sail pin.
- Pin the CI sibling checkout to the reviewed Grust 0.12.1 revision, matching
  TypeSec's path-dependency contract instead of resolving against the older
  0.12.0 package versions on Grust's moving `main` branch.
- Receipt issuance now writes both base64url segments into one exactly sized
  token allocation, verification decodes fixed-size signatures on the stack,
  and sealed cognition receipt values avoid redundant semantic rescans after
  their validating constructor or deserializer. With 256 affected IDs,
  cognition receipt issue improves from about 49.7 to 43.4 microseconds and
  verification from 77.4 to 72.3 microseconds, with byte-identical tokens.
- TypeDID canonical transcripts now share one sink-agnostic encoder for byte
  vectors, exact length counting, and direct SHA-256 hashing. Envelope seal and
  open reuse the authenticated header, while signed references no longer build
  and copy nested ciphertext-sized vectors. A 64 KiB reference improves from
  about 138.5 to 72.4 microseconds; after accelerated hex decoding, complete
  open time improves further from about 632 to 576 microseconds (1.023
  milliseconds before both changes).
- DID hexadecimal decoding now uses one validated lookup per nibble while
  retaining mixed-case input compatibility and canonical lowercase output. A
  64 KiB X25519/ChaCha20-Poly1305 envelope decrypt improves from about 684 to
  297 microseconds, reducing complete TypeDID open time from about 1.023
  milliseconds to 632 microseconds.
- In-memory DID replay protection now prunes claims through an expiry-ordered
  queue instead of scanning every active claim while holding its mutex. At
  10,000 active claims, replay hits improve from about 14.1 microseconds to
  25.9 nanoseconds, while an eight-thread burst improves from about 60,300 to
  3.86 million claims per second; the one-entry path rises from 24.2 to 25.9
  nanoseconds.
- Added production Criterion coverage for TypeDID replay protection, Ed25519
  signing, X25519/ChaCha20-Poly1305 encryption, complete envelope seal/open and
  references, and decision and cognition receipt issue/verification, including
  replay-cache scaling and concurrent bursts.
- SHA-256 now enables its accelerated backend on supported targets. Production
  benchmarks reduce a 64 KiB governed-draft digest from about 245 to 61
  microseconds and a 256-draft cognition-proposal digest from 1.421
  milliseconds to 593 microseconds, while retaining the portable fallback.
- Cognition identities now stream borrowed canonical binding and proposal
  views instead of cloning protected draft payloads and digest strings. A
  256-field binding digest improves from about 28.4 to 11.1 microseconds and a
  256-draft proposal digest from 593 to 499 microseconds after SHA acceleration.
- Proposal validation now enforces the exact raw-wire byte ceiling while
  streaming the canonical identity through one bounded buffered pass, then
  carries that digest into commit preparation instead of serializing again. A
  256-draft digest improves further from about 499 to 372 microseconds.
- Keyword search now uses compact inverted postings for selective queries and
  an adaptive document scan for dense queries, with stable internal document
  keys and idempotent reindexing. Against 10,000 records, sparse top-10 search
  improves from about 449 to 66 microseconds, dense search from 543 to 478
  microseconds, and a no-hit search from 497 microseconds to 216 nanoseconds.
  Building the richer index rises from about 3.8 to 9.6 milliseconds and an
  update that changes tokens from 271 to 624 nanoseconds.
- Memory stores and the keyword index now partition bounded top-k results in
  linear time and sort only the retained results, while preserving deterministic
  recency, score, and id ordering. Against 10,000 records, latest-10 queries
  improve from about 1.277 milliseconds to 219 microseconds (82.8%),
  case-insensitive filtered queries from 470 to 416 microseconds (11.4%), and
  keyword top-10 search from 505 to 458 microseconds (9.3%).
- Added per-operation Criterion coverage for core policy composition, RBAC
  grant scaling, indexed ODRL decisions, in-memory record queries, and keyword
  search so authorization and memory-path regressions are measured at realistic
  policy and record counts.
- Indexed RBAC resource grants by permission, removed per-decision ODRL lookup
  key and candidate-vector allocations, and made in-memory query/search result
  selection borrow records until after sorting and limiting. ASCII text filters
  now perform case-insensitive matching without lowercase allocations while
  retaining the prior Unicode lowercase behavior.
- Prepare the `0.13.1` registry release so the current cognition and
  capability-memory APIs are consumable by released Marciana crates.
- Align the release metadata with Grust `0.12.1`, the published graph,
  cognition, and Turso backends required by the memory features.
- Add the standalone Marciana project handoff covering ownership boundaries,
  verified implementation, Ossie integration, publication assets, and next
  work in ~/src/marciana.
### 2026-08-05

- Added capability-gated candidate-ID recall for Marciana and other ranking
  layers. The vault now deduplicates ranked IDs and applies its normal space,
  purpose, validity, retention, quarantine, and label visibility checks before
  returning any content.

- Updated the Marciana project handoff with the reachable reviewed dependency
  pins and passing fresh-clone candidate, while retaining the canonical Sail
  upstream requirement for a release baseline.

- Recorded completion of the history-preserving `querygraph-memory` transplant
  into standalone `~/src/marciana`; the remaining work is reachable dependency
  pinning and the clean-clone release gate.
- Recorded the local qg-rust cutover to standalone Marciana (`f25863b`) and its
  green 100-test cognition/application suite; reachable pins remain pending.
- Recorded the public `querygraph/marciana` upstream and its initial preserved
  history; cross-stack reachable dependency pins remain a separate gate.

- Added a shared typed cognition effect and first-class durable no-change
  decisions. Bound proposal schema v4, audit schema v3, receipt schema v3, and
  prepared-commit digest profile v5 now distinguish `Mutated` from `NoChange`;
  no-change still performs fresh authority and source preparation before one
  atomic job/audit/outcome commit with unchanged memory version, no affected
  IDs, no record operations, and no index outbox rows. This is the first
  supported executable proposal epoch: every serialized proposal must carry
  `effect`, transient unbound v1 builders are rejected at JSON ingress, and
  bound v1/v2/v3 proposals fail closed.
- Added exact versioned cognition audit and receipt evidence with independent
  governed grant and immutable snapshot digests, authority-revalidation,
  preparation, and authoritative commit times, complete validated receipt
  construction, and prepared-commit-bound recovery checks. Receipt expiry
  remains anchored to `prepared_at`, independently of `committed_at`.
- Sealed cognition receipt schema v3 behind read-only accessors and strict,
  validated decoding, rejecting unknown, unversioned, legacy, and semantically
  invalid claim bytes. TypeSec now timestamps completed authority revalidation
  instead of trusting an adapter timestamp. Receipts bind a separately
  persisted first `issued_at`, enforce the complete phase ordering, and check
  issuance and verification against `[issued_at, prepared_at + TTL)` without
  embedding the caller's clock, so the same persisted claims re-sign
  byte-identically after response loss.
- Corrected governed proposal input identity to use the immutable snapshot
  digest, retained schema v1 only as an in-memory unbound construction state,
  and made prior bound schemas fail closed instead of reinterpreting persisted
  jobs.
- Replaced plaintext-bearing `CognitionProposal` debug output with redacted
  counts and documented `MemoryStore`, raw backend handles, and record serde as
  trusted persistence seams. Production governed Marciana ingestion is
  required to use `remember_governed` with its exact-draft verifier.

- Added a vault-owned governed-source binding for Marciana ingestion and
  cognition: exact staged-draft verification, bounded nonpersistent evidence,
  distinct local/governed reads, authoritative scope rechecks, derived-record
  propagation, bound-schema-v3 downgrade protection, and scope-bound audits and
  signed receipts.

- Added allocation-free borrowed access to gateway-verified TypeDID claims so
  downstream boundaries can enforce budgets and allowlists before cloning an
  audit attestation.
- Bounded aggregate cognition source-ID bytes before authority or store access,
  including invalidation-only proposals with no derived outputs.
- Clarified exact current-audit validation for newly applied cognition versus
  immutable historical evidence on idempotent recovery, and documented the
  versioned migration required by recursive strict cognition decoding.
- Documented the enforced cognition trust boundary in the TypeSec book,
  including bounded raw proposal ingress, strict nested schemas, fresh native
  intent and authority binding, opaque idempotency scope, fixed expansion
  budgets, and exact authoritative commit outcomes.
- Hardened cognition application with authority-scoped opaque idempotency,
  strict digest and algorithm binding, bounded inputs, lineage expansion, and
  affected IDs, pre-parse bounded JSON ingress, sanitized authority failures,
  recursive unknown-field rejection, and exact validation of authoritative
  preflight and post-commit outcomes.
- Hardened signed cognition commit receipts with checked validity-window
  construction, bounded canonical identities and affected-ID sets, strict
  lowercase SHA-256 evidence, and distinct opaque backend versions.
- Recast the Marciana design, comparative review, and book roadmap as the
  TypeSec security contract and standalone-project handoff, and documented
  policy-gated proposal-free cognition recovery without duplicating the active
  Marciana product roadmap. The handoff now distinguishes implemented TypeSec
  and LakeCat contracts, the Grust substrate being finalized, and the
  not-yet-transplanted Marciana and qg-rust integration.
- Added policy-authorized, proposal-free recovery of completed cognition
  outcomes after response loss, with fixed-error anti-oracle behavior and
  fail-closed validation of committed identity, authority, versions, times,
  affected records, and audit integrity before receipt evidence is disclosed.
- Made `PreparedCognitionCommit` a vault-issued, externally nonconstructible
  provenance token without debug or serde escape hatches; trusted transaction
  backends now receive narrow borrow-only field accessors and a TypeSec-owned,
  domain-separated canonical commit digest. Derived record timestamps now use
  the authoritative preparation time, keeping identical vault preparation
  deterministic.
- Replaced ambiguous TypeDID envelope authentication with an explicit,
  fail-closed v2 protocol whose domain-separated length-framed transcripts
  cover every policy claim and envelope field, made gateway-verified prompt and
  message types externally nonconstructible, exposed authenticated request
  metadata and effective expiry through read-only context accessors, and made
  envelope references canonical `sha256:` digests with a cross-language golden
  fixture. Gateways now also reject signed cross-protocol message types after
  signature verification but before decryption or replay consumption.
- Established `MARCIANA-PROJECT.md` as TypeSec's handoff for the accepted
  standalone Marciana extraction, with native four-verb semantics, explicit
  TypeSec, Grust, Sail, LakeCat, and QueryGraph ownership, dependency and
  migration rules, and no Cognee compatibility requirement.
- Added fail-closed Marciana proposal application with serializable governed
  bindings, fresh policy and authority revalidation, source-manifest and label
  checks, deterministic derived lineage, and a mandatory atomic store contract
  for idempotency, memory mutations, ID-only index outbox work, and audit
  evidence. Commit outcomes retain the authoritative commit time and exact
  committed audit evidence so response recovery can reproduce the same receipt;
  public canonical digest helpers keep proposal and binding identity consistent
  across durable backends, including worker retries whose observational
  proposal creation timestamps differ.
- Added a non-constructible, non-serializable authorized cognition-input
  snapshot that derives revealed memories and their source manifest from the
  same record revisions, closing the recall-to-manifest planning race while
  reusing one record-to-recall conversion path.
- Unified ordinary, graph, semantic, direct-reveal, and cognition reads behind
  one fail-closed record-visibility gate for space, temporal validity,
  retention, quarantine, and purpose; result limits now apply only after those
  authoritative checks, ranked-record backend failures remain visible, and
  graph-read audits no longer log raw entity values.
- Clarified cognition evidence semantics: bindings, durable audits, and signed
  receipts retain the original LakeCat grant-receipt digest, while a separate
  application-time decision identity represents freshly revalidated
  authorization and policy evidence.
- Added a borrow-scoped, non-constructible `VerifiedTypeDidContext` so
  downstream cognition can require identity, purpose, and request digests
  directly from a gateway-verified message while persisting only safe evidence.
- Added signed Marciana cognition commit receipts binding the verified TypeDID
  request, governed snapshot and authorization evidence, proposal and policy
  digests, affected IDs, backend versions, and durable Grust commit identity;
  retry-delivery status stays outside signed claims so response recovery
  reproduces the identical receipt token.
- Preserved negotiated policy-visible TypeDID claims in audit-safe verified
  attestations, allowing governed cognition to bind purpose and agent context
  to signed envelope state without retaining payload or signature material.
- Closed Marciana's alternate-read policy gap by requiring request context on
  graph recall, semantic recall, and sensitive reveal, so purpose and other
  use-time constraints apply consistently to every content path.
- Strengthened TypeDID negotiation with effective peer obligations, strictest
  payload limits, required-claim and action enforcement, and an injectable
  replay authority shared across gateways; replay claims now occur only after
  authenticated decryption succeeds.
- Added inert, versioned cognition proposals and an injectable semantic-index
  repair outbox. Failed post-commit index operations queue memory IDs rather
  than plaintext and can be rehydrated and retried through an authorized vault
  operation.
- Added `MARCIANA.md`, recording the Cognee Rust and Akka/Fluree review, the
  resulting Marciana and TypeDID architecture, delivered corrections,
  remaining cross-repository work, and acceptance criteria.
- Recorded the first QueryGraph-native Marciana cognition implementation:
  Grust proposal planning, LakeCat governed Sail-scan proofs, and qg-rust
  TypeDID identity/purpose composition, with no Cognee dependency.
- Reconciled the Marciana roadmap with that delivery and defined the remaining
  production goal: live Sail cognition, durable governed proposal application,
  atomic Grust mutation/outbox delivery, receipts, and failure-mode tests.
- Added the reviewed standalone-project factoring plan for `~/src/marciana`,
  including ownership and dependency boundaries, behavior-preserving migration
  sequencing, clean-clone compatibility pins, cross-stack definitions of done,
  and production-path amendments for retry and authorization evidence.

### 2026-07-16

- Refreshed the Marciana announcement post for the shipped TypeSec 0.13.0
  Lido release and the July 2026 QueryGraph Stack positioning, and moved the
  blog TextPack handoff notes to the centralized FirstPair Omnighost flow.

## 0.13.0 — Lido

### 2026-07-15

- Wired the Marciana document-lineage artwork into the unified book package as
  Lido's FirstPair library headboard.
- Removed an accidentally tracked, platform-specific Python extension binary
  from release sources and corrected the Python and WASM package links to the
  canonical `querygraph/typesec` repository.

### 2026-07-14

- Prepared the **Lido** release line at `0.13.0`, keeping the workspace crates,
  internal TypeSec dependency constraints, Python package, and release ledger
  on one version while retaining Grust `0.12.0` as the graph substrate.
- Reworked the book around the completed Marciana v1 contract: the architecture
  and workspace tour now include all eleven crates, a dedicated
  `typesec-memory` chapter follows authority from a typed capability through
  the vault to the durable QueryGraph proof, and the evidence, release history,
  roadmap, and conclusion separate shipped guarantees from post-v1 scale and
  hosted-service work.
- Added the **Announcing TypeSec Memory** post, its original document-lineage
  headboard, and an import-ready TextPack. The announcement presents Marciana
  as TypeSec's privacy-first, capability-gated memory layer across QueryGraph,
  grounds the claim in the working Pydantic AI v2 proof, and keeps native ANN,
  fuller memory-specific GQL, distributed Sail cognition, durable anti-replay,
  and hosted multi-tenant operations explicit as post-v1 work.
- Restored strict Clippy for the transactional memory batch API by boxing
  record insertions, and reconciled Marciana's status docs with the shipped
  TypeSec core, persistent Turso QueryGraph adapter, identity-bound `qg-rust`
  memory API, Pydantic AI v2 credential-and-memory demo, and genuinely
  post-v1 scale/hosted work.
- Replaced the text-only book title page with a First Pair Press image cover
  adapted from the TypeSec blog headboard. The cover names Alexy Khrabrov as
  the sole author and is shared by PDF, EPUB, MOBI, and hosted HTML output.

### 2026-07-11

- Added the required `FIRSTPAIR.md` library identity and deployment contract,
  with root agent guidance for the centralized FirstPair pipeline.
- Unified the book build with FirstPair's pinned Pandoc/Typst toolchain,
  machine-readable `book.build.json`, shared HTML/chapter generation, complete
  `VERSION.md`, and mandatory rendered PDF plus EPUB/HTML verification.

### 2026-07-04

- **Marciana (branch `fable/memory`): `typesec-memory`** — capability-secured
  AI memory per `FABLE-MEMORY-1.md`, M1–M5 plus all agent-surface follow-ons:
  vault core (clearance-typed recall, quarantine, bi-temporal supersede,
  compile-fail-guarded content privacy), policy depth (use-time ODRL binding,
  retention reaper, signed deletion receipts), memory as guarded tool calls
  (Rust router + Python `MemoryGate` + `typesec memory-serve` MCP server +
  `WasmMemoryVault`), the Grust entity-graph store with neighborhood recall,
  and cognition hooks (`RuleExtractor` + local-model `OllamaExtractor`,
  fail-closed output contract). Fixes en route: CLI logs moved to stderr
  (JSON-RPC stdout corruption), `typesec_core::time` web-time shim for wasm.
  **QueryGraph handoff prerequisites** (design §5.2 tier 1): the
  `SemanticIndex` trait (ids-in/ids-out ranking with a documented
  embedding-privacy contract — content above `Internal` never goes to a
  remote embedder) + `KeywordIndex` reference impl, vault wiring
  (`with_index` / `recall_semantic` behind the same label gate, best-effort
  index maintenance on remember/forget/reap), and the `conformance` feature —
  a versioned fixture corpus + `run_store_conformance` harness that both
  reference stores pass in-tree, so "Marciana-compatible" is a test any
  backend can run. Sync/async seam decided: `MemoryStore` stays sync; the
  async-GraphStore bridge lives in `querygraph-memory`.
  **Transactional consolidation:** `MemoryStore::apply_batch(ops)` (default
  sequential, overridable) + `StoreBatchOp`; `MemoryVault::consolidate` now
  emits one batch for the whole plan so a transactional backend never leaves
  a half-merged memory (the SecLib label-join and index maintenance are
  preserved). Verified: consolidation makes exactly one `apply_batch` call.

- **Design: `FABLE-MEMORY-1.md` — Marciana**, a capability-secured AI memory
  subsystem (mem0/Zep/cognee-class, minus their security gap): memory spaces
  as resources, capability-gated `MemoryVault` ops, SecLib-labeled contents
  with clearance-typed `recall::<L>`, provenance-based quarantine against
  memory poisoning, ODRL purpose/retention, audited tombstones + signed
  deletion receipts, bi-temporal knowledge graph on Grust (0.12 transactions),
  and agent access via the existing interop tool-call plane. Placement:
  security core as `typesec-memory` (member #11); scale/cognition tier
  (`SemanticIndex` at scale, entity resolution, community summaries) as
  `querygraph-memory` in the QueryGraph stack. The implemented outcome and
  audited v1/post-v1 QueryGraph boundary are tracked in §§5–6.

## 0.12.0 — Torcello

### 2026-07-04

Codename **Torcello** — the fourth Venetian-landmark release (after Burano).
**The agent-interoperability release.** Typesec grows from an in-process Rust
capability model into a security *platform* other agent stacks plug into: a
wire-level, deny-by-default tool-call guard for **OpenAI, Anthropic,
LangChain, Pydantic AI, and MCP**, exposed to Rust, Python (the PyPI-ready
`typesec` package), and — new — JavaScript/TypeScript via the `typesec-wasm`
crate (workspace member #10). Ships the full FABLE-REVIEW-1 program: the
`typesec_agent::interop` plane, the `typesec mcp-gate` / `typesec proxy`
enforcement gateways (the proxy enforces streaming SSE too), signed decision
receipts, JSON-Schema argument guards, an OpenTelemetry audit sink, policy
decision logging + `typesec replay`, the `#[typesec_tool]` macro, capability
lease attenuation, and a consent-handshake conversation typestate. Tracks
**Grust 0.12.0 (Lobster)**. ~50 new tests (279 total, plus 16 Python).
`FABLE-REVIEW-1.md` (repo root) is the full review and roadmap behind it.

### 2026-07-04

- **Grust 0.12.0 (Lobster):** bumped the `grust-graph`/`grust-cypher`/
  `grust-sail` dependency constraints from `0.11.0` to `0.12.0`; the full
  workspace verifies green against the new release.

### 2026-07-03

- **Python: PyPI-ready `typesec` package** (P2 rest): `typesec-python` is now
  a mixed maturin project distributing package **`typesec`** — the native
  module moves to `typesec._native`, re-exported from `typesec` alongside a
  pure-Python layer: `ToolCallReport`/`GuardResult` dataclasses and
  `typesec.guard(...)` over whole model turns, plus SDK adapters in
  `typesec.adapters.{openai,anthropic,langchain,pydantic_ai,mcp}` (all
  dependency-free; the Pydantic AI one adds a `prepare_tools_filter` hook
  that hides denied tools from the model up front). New unittest suite
  `tests/python/test_typesec_package.py`; examples/docs import
  `from typesec import ...`. Publish with `maturin publish` when ready.
- **Interop: JSON-Schema argument validation** (P3 rest):
  `ToolBinding::args_schema(schema)` compiles a JSON Schema once (via the
  `jsonschema` crate, no network resolvers) and denies calls whose arguments
  fail it — before any policy evaluation. Available from Python binding
  dicts (`"args_schema": "<json>"`) and mcp-gate bindings YAML
  (`args_schema:` mapping). Invalid schemas are rejected at declaration time.
- **Integrations: OpenTelemetry audit sink** (P7 rest, `otel` feature):
  `OtelAuditSink` wraps any OTel tracer as a Typesec `AuditSink` — every
  mint decision becomes a `typesec.decision` span with subject / action /
  resource / verdict (+ reason) attributes at the decision timestamp.
  Install via `set_audit_sink`; tested against the in-memory exporter.
- **Interop: policy-aware tool listing, all dialects** (§6 item):
  `ToolCallGuard::allows_listing` decides whether a tool should be *shown*
  to the model (unbound → hidden; fixed resource the subject can't reach →
  hidden; per-argument resource → listed, call-time guard still applies),
  and every dialect gains `filter_tools(tools, keep)` over its
  tool-definition request shape (unidentifiable entries dropped, fail
  closed). Python: `ToolGate.filter_tools(subject, tools_json, dialect)`.
  `typesec mcp-gate --filter-list` upgraded from bound-name to policy-aware
  filtering.
- **Macro: `#[typesec_tool]`** (§6 item): annotate a tool function with
  `action`/`resource` (+ optional `name`, `resource_arg`, `required_args`)
  and get a generated `<fn>_binding()` returning the wire-guard
  `ToolBinding` — the tool and its security manifest live in one
  declaration. End-to-end test in `typesec-agent/tests/tool_macro.rs`.
- **WASM/TS bindings** (§6 item): new `typesec-wasm` crate (workspace member
  #10) exposing `WasmGate` (subject/action/resource decisions) and
  `WasmToolGate` (the JS twin of Python's `ToolGate`: full binding manifest
  incl. arg globs and args_schema, `guard_json` over all five dialects,
  `filter_tools`) via wasm-bindgen; builds for `wasm32-unknown-unknown`.
  An npm package pipeline (`crates/typesec-wasm/build-npm.sh` →
  `pkg/`, for `nodejs`/`web`/`bundler` targets, with a committed `smoke.mjs`
  Node test and README; the generated `pkg/` is git-ignored) turns it into a
  publishable `typesec-wasm` module. Enablers, useful on
  their own: `typesec-agent` dropped its runtime deps on
  tokio/futures/rbac/odrl (test-only now — the interop layer is
  engine-agnostic and async-free), `typesec-rbac` gained a `graph` feature
  (default on) gating the grust stack, and the dialect codec dispatch moved
  to `interop::dialects` — one registry shared by Python, WASM, and the CLI.
  getrandom's JS backend is wired via `.cargo/config.toml` for wasm builds.
- **CLI: `typesec proxy`** (§6 item): an OpenAI/Anthropic-compatible
  enforcement proxy — point any SDK's base URL at it and it forwards to the
  real upstream while enforcing tool authority in both directions:
  `--filter-tools` prunes request `tools` arrays policy-aware, and denied
  tool calls are scrubbed from responses (removed from
  `choices[*].message.tool_calls` / replaced `tool_use` blocks, with a
  visible `[typesec] blocked …` note; `finish_reason`/`stop_reason` restored
  when nothing remains). Enforced paths: `…/chat/completions` (openai) and
  `…/messages` (anthropic); other paths pass through. **Streaming (SSE) is
  enforced too**: the model's `tool_calls`/`tool_use` deltas are buffered and
  reassembled before the guard decides (a call can't be judged before its
  arguments arrive), while OpenAI text deltas stream through live; denied
  calls are dropped/annotated and the stream is re-emitted in the framework's
  own event shape. Pure scrub + stream cores with 8 unit tests; verified
  end-to-end against scripted non-streaming and SSE upstreams. New axum dep in
  the CLI; bindings YAML shared with mcp-gate.
- **Core: lease attenuation** (§6 item): `Capability::attenuated(max_remaining)`
  derives a proof whose expiry is capped at `min(current, now + max_remaining)`
  — attenuation narrows, never widens. Pairs with the existing
  `coerce`/`coerce_ref` (permission attenuation down the `Implies` lattice,
  already compile-fail-guarded) for handing sub-agents strictly weaker,
  shorter-lived capabilities.
- **Agent: conversation typestate** (§6 item): `typesec_agent::conversation`
  — `Conversation<Proposed → AwaitingConsent → Consented>` with sealed
  states. Consent is not a boolean: `grant_via(engine, subject)` mints a
  `Capability<CanDelegate, _>` over `conversation/<peer>` (policy-checked,
  audited, expiring); a denied grant hands the awaiting conversation back
  for renegotiation. "Ask before acting" becomes a type error to skip.

- **Interop: MCP dialect** (`FABLE-REVIEW-1.md` P1): `interop::mcp` parses
  JSON-RPC `tools/call` requests (single or batched; other methods pass
  through as non-calls) and renders denials as complete JSON-RPC responses
  carrying an `isError: true` tool result — numeric ids survive the round
  trip, and `denial_with_id` echoes an original id verbatim for proxies.
  `ToolGate.guard_json` accepts `dialect="mcp"`.
- **Interop: argument guards** (P3): `ToolBinding::require_args([...])`
  denies calls missing a declared argument, and `arg_glob(arg, pattern)`
  constrains a string argument to a glob (compiled once via the shared
  `GlobPattern`; a constrained argument is implicitly required, and
  non-string values are denied — fail closed). Python binding dicts accept
  `"required_args": "a, b"` and `"arg_glob:<name>": "<pattern>"`.
- **CLI: `typesec mcp-gate`** (P1, the gateway half): a deny-by-default MCP
  stdio proxy — `typesec mcp-gate --policy p.yaml --subject agent:x
  --bindings tools.yaml [--filter-list] -- <server command>`. All JSON-RPC
  traffic passes through except `tools/call`, which is checked first; denied
  or malformed calls never reach the server (the gate answers them with an
  `isError` tool result), and `--filter-list` prunes `tools/list` responses
  to bound tools so the model never sees what it may not call. The
  message-handling core is pure and unit-tested (6 tests); verified
  end-to-end against a scripted MCP server.
- **Integrations: signed decision receipts** (P4):
  `typesec_integrations::receipt` — `ReceiptIssuer` mints short-lived
  ed25519-signed tokens (`base64url(claims).base64url(sig)`) binding
  `(subject, action, resource[, tool, call_id])` with an expiry;
  `ReceiptVerifier` checks them offline against a pinned key (signature
  before parse, expiry and future-dating rejected). Extends the unforgeable-
  capability invariant across process boundaries; positive-only by design.
  New `base64` workspace dep.
- **Python: full `RequestContext`** (P6): `TypesecGate.check/require`, the
  free `check`, and `ToolGate.check_tool/guard_json` all take an optional
  `context={...}` dict feeding ODRL custom constraint operands (e.g.
  `leftOperand: department`), alongside the existing `purpose`.
- **CLI: decision log + `typesec replay`** (P7): `typesec check --audit-log
  decisions.jsonl` appends one JSONL record per decision (subject, action,
  resource, purpose, verdict, reason, timestamp); `typesec replay --policy
  edited.yaml --log decisions.jsonl [--json]` re-evaluates every record and
  reports verdicts that changed — policy edits become testable against real
  traffic before rollout. Exit 0 = no drift, 1 = at least one change.
- **Interop: tainted tool output** (P5): `GuardedToolCall::protect_output`
  wraps an *allowed* call's result in a `SecureValue<L, T, GenericResource>`
  tied to the call's resolved resource id — revealing it downstream requires
  a `CanReadSensitive` capability minted for that same resource. Denied /
  unresolved calls refuse to label output (`TaintError`).
- **Fuzzing** (P8): new `interop_dialects` fuzz target runs arbitrary JSON
  through all five dialect parsers (must never panic). Note: `libfuzzer-sys`
  currently fails to build on this machine (missing C++ stdlib headers; also
  affects the pre-existing targets) — build with `cargo fuzz build` where a
  C++ toolchain works.
- **Examples** (P2, first slice): `examples/pydantic_ai_toolgate.py` — a live
  Pydantic AI agent over `TestModel` whose tool is guarded by the native
  `ToolGate` (allowed subject summarizes; denied subject raises
  `PermissionError` with the policy reason before the payload reaches the
  model). `agent_interop_demo.py` now also shows the `mcp` dialect.

- **Agent-framework interop plane** (`FABLE-REVIEW-1.md` is the full review +
  roadmap): new `typesec_agent::interop` module — normalized
  `ToolCallRequest`/`ToolBinding`/`GuardedToolCall` plus a deny-by-default
  `ToolCallGuard` over any `PolicyEngine`, with wire codecs for **OpenAI**
  (`tool_calls`), **Anthropic** (`tool_use` blocks), **LangChain**
  (`AIMessage.tool_calls`), and **Pydantic AI** (`tool-call` parts). Each
  codec parses the framework's tool-call JSON and renders denials in the
  shape the framework feeds back to the model (error tool-result /
  retry-prompt), so blocked calls become agent feedback instead of crashes.
  Bindings can take the resource from a tool argument (fail-closed when
  missing), be seeded from a typed `ToolRegistry`, or be read from Pydantic
  AI tool metadata. 14 new tests; re-exported from the umbrella crate.
- **Python:** `typesec_native.ToolGate` — compile a policy once, declare the
  tool→(action, resource) manifest, then `check_tool(...)` per call or
  `guard_json(subject, payload, dialect)` per model turn (returns per-call
  verdicts + ready-to-send denial payloads). `CompiledPolicyEngine` now
  implements `PolicyEngine` directly (string entry point renamed `decide`).
  New four-dialect demo `examples/agent_interop_demo.py` (no SDKs or
  credentials needed) and guide `docs/agent-interop.md`.
- **Build note (resolved same day):** the sibling `../grust` checkout briefly
  carried WIP that didn't compile (`grust-cypher` vs. a new `Value::Graph`
  variant), so the three grust workspace deps temporarily dropped their
  `path` keys and resolved from crates.io (`0.11.0`). The grust work landed
  and the `path` keys are restored — local builds use the sibling checkout
  again (FABLE-REVIEW-1.md, F9).

### 2026-06-26

- Docs/examples: added `docs/architecture.md` with Mermaid diagrams (the
  capability-minting flow, workspace layering, the one-trait-many-engines policy
  contract, the agent typestate, and DID/TypeDID messaging), embedded the two
  key diagrams in the README, and added `examples/core_capability.rs` — the
  smallest end-to-end demo of the load-bearing loop (custom `PolicyEngine` →
  `mint_capability` → a function that demands a `Capability` → audit trail) using
  only `typesec-core`. All diagrams validated with `mmdc`.
- Book/blog: added an **Architecture at a Glance** chapter to the book with the
  five diagrams as inline ```` ```mermaid ```` blocks, rendered to PNG at build
  time by a new Pandoc Lua filter (`docs/book/mermaid.lua`, shelling out to
  `mmdc`) so they embed in the EPUB/PDF/MOBI with no checked-in images; rebuilt
  the artifacts. Restructured the announcement post to the
  per-post layout `docs/blog/announcing-typesec/{post.md,diagrams/}`, added the
  capability-flow and layering diagrams, and reflowed the prose to one line per
  paragraph (Ulysses/Ghost-friendly) per `TEXTPACK.md`. The built `.textpack` is
  committed next to the post under `docs/blog/announcing-typesec/dist/`, and
  `docs/book/PUBLISH.md` records that every blog post ships one.
- Book delivery: the build now maintains a commit-stamped versioned link for
  **both** the EPUB and the PDF (`typesec (<version>-<short-commit>).{epub,pdf}`),
  recorded in `VERSION.md` as `epub_link`/`pdf_link` (git-ignored, local); the
  visible title/cover stays clean. `PUBLISH.md` documents publishing both stamped
  artifacts to `~/icloud/books`; `check_epub_metadata.sh` validates the new
  fields and that the links resolve.

## 0.11.0 — Burano

### 2026-06-26

Codename **Burano** — the third of the Venetian-landmark release line (after
Murano). A workspace-wide quality/DRY/test-coverage review (the items below),
shipping ~40 new tests (226 total), the unification of glob matching, a JWT
hardening fix, and adoption of Grust 0.11's graph-type validation. **Behavior
change:** a single `*` in a subject/resource/target pattern no longer crosses
`/` separators — see the glob entry below.

- Bumped the workspace and all internal path-dependency constraints (and
  `crates/typesec-python/pyproject.toml`) from `0.10.0` to `0.11.0`.

### 2026-06-26 — review follow-ups

Workspace-wide quality/DRY/test-coverage review (five-area pass). Changes land as
focused commits; structure was already sound (no monoliths; tests in sibling
files), so the work is DRY consolidation, test-gap filling, and small hardening.

- **typesec-core:** re-exported `CapabilityError` and `AgentError` at the crate
  root (every public `mint_capability*` / `authenticate_*` fn can now have its
  error named by callers) plus `GenericResource`. Extracted the last inline test
  module (`permissions.rs`) into a sibling `permissions/tests.rs`. DRY: the
  sync/async mint paths now share one `audit_event` builder so they can't drift
  in which fields they record, and the three poisoned-audit-lock recovery sites
  collapse to one `recover` helper. Added the previously-missing tests for the
  async `ComposedEngine` and `FallbackEngine` drivers (the "sync/async fold can't
  diverge" guarantee was asserted but untested), the `UnhandledDelegation` mint
  path, `mint_capability_with_async`, `Capability::is_fresh`, custom
  `RequestContext` values, `DelegationReason` display, and empty-token auth
  rejection.
- **typesec-integrations:** DRY — the prompt / reply / typedid envelope
  constructors now share one private `seal()` (resolve → encrypt → sign), the
  Ollama client shares `chat_endpoint`/`chat_body`/`post_chat` helpers, and the
  two HTTP test doubles share one `canned_response` lookup. Hardening — JWT
  validation no longer seeds from the token's own `header.alg` (starts from a
  default validator and installs only the config-permitted algorithms), and the
  JWKS cache lock recovers from poisoning instead of panicking (matching the
  gateway). Tests — added coverage for the gateway guard branches on the real
  Ed25519 path (`Expired`, `WrongRecipient`, `NotYetValid`, replay), the
  `PayloadTooLarge` negotiated-cap enforcement, WorkOS/Arcade
  deny/delegate/transport/parse arms, the Ollama `MissingOllamaReply` path, and
  the keystore rotation errors (`CannotRetireActiveKey`, `MissingKeyVersion`).
- **Glob matching unified into `typesec-core::glob::GlobPattern`.** RBAC's
  subject/resource matcher (the previously-internal `GlobPattern`), the graph
  engine's `matches_glob`, and ODRL's per-check `target_matches` were three
  separate implementations with divergent `*` semantics; they now share one
  compiled type. ODRL compiles each rule's target **once at load** (was: a fresh
  `Pattern::new` on every check) and logs a malformed target instead of silently
  never-matching. **Behavior fix:** the shared matcher enforces
  `require_literal_separator`, so a single `*` no longer crosses `/`
  (`reports/*` grants `reports/q1` but not `reports/2024/q1`; use `reports/**`) —
  the safer authorization default and the semantics the RBAC docs already claimed
  but never enforced (previously untested). Added glob edge-case tests in core
  and at the RBAC integration level.
- **typesec-rbac / typesec-odrl correctness + Grust 0.11 adoption.** The graph
  policy engine's `validate()` now cross-checks the built graph against the
  declarative `company_graph_schema()` via grust 0.11's
  `GraphSchema::validate_graph` (declared labels, required/typed properties, edge
  endpoint labels, uniqueness) — tying the schema to the load path so the two
  can't silently drift — and validates rule resource patterns through the shared
  `GlobPattern` instead of a raw `Pattern::new`. ODRL equality (`eq`/`neq`) now
  compares numerically when both operands parse as numbers (consistent with the
  ordering operators), so `count eq 5` holds for `"5.0"`. Removed the blanket
  `#![allow(missing_docs)]` on the graph-policy module and documented its public
  rule/condition DSL. Tests: graph deny-overrides precedence (order-independent),
  schema-drift rejection at load, numeric `eq`/`neq`, and the ODRL duty-only
  no-op (delegates rather than silently allowing).
- **typesec-agent / cli / macro / python.** CLI: extracted a pure
  `code_for_result` (the exit-code contract) behind the process-terminating
  `exit_for_result`, and added the crate's first tests (`detect_format`
  precedence, the `Allow/Deny/Delegate → 0/1/2` contract, `request_context`).
  Agent: added coverage for the expired-capability branch
  (`TaskError::CapabilityExpired`) and the `AgentBuilder` (missing-engine error,
  `with_engine`, composed-engine fallback). Macro: added `tests/role_derive.rs`
  for `#[derive(TypesecRole)]` (name/permissions/resources and the
  `pascal_to_snake` naming it shares with `policy!`). Python: collapsed the
  four-arm `Decision` struct literal into one `Decision::new` constructor.

### 2026-06-26

- Docs: corrected the stale "Grust is a local path dependency, not on crates.io"
  claim in `CLAUDE.md` and the book. Grust is published on crates.io (the
  `grust-*` crates are at `0.11.0`, codename Crab); the workspace pins each with
  both a `version` and a local `path`, so local builds use the sibling `../grust`
  checkout while the `version` resolves against crates.io for published/sibling-
  less builds. This is also why Typesec itself publishes to crates.io (all eight
  crates released at `0.10.0`). Rebuilt the book artifacts.

## 0.10.0 — Murano

### 2026-06-26

Codename **Murano** — the second of the Venetian-landmark release line (after
Rialto). This release tracks the Grust **0.11.0 (Crab)** dependency and bumps
the workspace.

- Bumped the Grust path dependencies (`grust-graph`, `grust-cypher`,
  `grust-sail`) from `0.10.0` to `0.11.0` (Crab). The upgrade is source-
  compatible: `cargo build --workspace` and `cargo test --workspace` are green
  with no code changes to the typesec crates.
- Bumped the workspace and all internal path-dependency constraints (and
  `crates/typesec-python/pyproject.toml`) from `0.9.0` to `0.10.0`.
- Added `RELEASES.md`: documents the `0.MINOR.0` versioning, the
  Venetian-landmark codename pool, the per-release codename log, and the
  release-cutting checklist.

## 0.9.0 — Rialto

### 2026-06-25

Codename **Rialto** (Ponte di Rialto) — the first of the Venetian-landmark
release line. A workspace-wide human-reviewability refactor (every `.rs` file is
now ≤ ~406 lines, down from a 2635-line monolith; all unit tests live in their
own files; duplicated logic consolidated), plus DID-envelope security hardening,
ODRL audit-trail completion, a batch of correctness fixes, a comprehensive book
review, and a new CI pipeline.

- Bumped the workspace and all internal path-dependency constraints to `0.9.0`.
- Added a GitHub Actions CI workflow (`.github/workflows/ci.yml`): rustfmt
  (scoped to the typesec packages so the Grust path dependency isn't reformatted),
  clippy `-D warnings`, `cargo test --workspace`, and a benchmark smoke step
  (`cargo bench -- --test` runs every Criterion bench once) so a broken bench
  fails CI instead of rotting. CI checks out a sibling `querygraph/grust` for the
  local path dependency. Added `#![allow(dead_code)]` to the shared integration-
  test `common` module (each themed test binary uses only a subset of fixtures).
- Split the remaining oversized test files and the Python impl, so every `.rs`
  file in the workspace is now reviewable in one sitting: `did/tests.rs` (713)
  into a themed `did/tests/` directory (common + demo + ed25519 + ollama +
  typedid); `typesec-agent/tests/integration.rs` (624) into `tests/common/` plus
  themed `rbac_lattice`/`odrl_constraints`/`combinators`/`typestate_audit` files
  (with the inconsistent numeric test-name prefixes dropped); and
  `typesec-python/src/lib.rs` (403 → 237) into `format`/`engine`/`decision`
  modules (tests stay inline — the crate is `cdylib`).
- Bound DID envelope ciphertext to its routing/timing identity as AEAD
  associated data: `encrypt_for`/`decrypt_for` now take an `associated_data`
  argument (the envelope's `id`/`from`/`to`/`created_time`/`expires_time`), so the
  ChaCha20-Poly1305 tag — not just the Ed25519 signature — binds the ciphertext to
  its envelope and a captured ciphertext cannot be lifted into a different one. A
  keystore-level test verifies a mismatched AAD is rejected.
- Hardened `typesec-integrations` DID envelopes: the signed `signing_input` now
  covers `kid` and `nonce` (so neither can be swapped without breaking the
  Ed25519 signature); `DidMessageGateway` rejects replays of already-opened
  envelopes (a pruned signature cache) and envelopes dated implausibly far in the
  future (clock-skew bound); and `SecureEnvelopeAdapter::wrap` enforces the
  negotiated `max_payload_bytes` (previously advertised but never checked). New
  `DidError` variants: `Replayed`, `NotYetValid`, `PayloadTooLarge`. Binding
  envelope metadata as AEAD associated data remains a future defense-in-depth
  item — the signature is the primary integrity guarantee and now covers every
  field.
- Completed the `typesec-odrl` audit trail: rules that match the target but fail
  a constraint now emit an `OdrlVerdict::ConstraintFailed` event (previously
  dropped silently), and *all* matched permissions are logged on an Allow (not
  just the last). `Duty` rules are now an explicit, documented no-op. The
  decision logic moved to a pure `build_decision` that returns the verdict plus
  the full event list, so the audit trail is unit-tested. Removed the dead
  `RuleAction::matches_action`.
- Made `#[derive(TypesecRole)]` derive role names with `pascal_to_snake` like the
  `policy!` macro, so `AnalystReadOnly` yields the same `name()` either way
  (was `to_lowercase`, giving `analystreadonly`).
- Fixed `typesec-odrl` numeric constraint comparison: ordering operators
  (`lt`/`lteq`/`gt`/`gteq`) now compare numerically when both operands parse as
  numbers, so `count lteq 5` correctly rejects a count of 10 (previously it
  compared lexicographically, where `"10" <= "5"`). String operands still order
  lexicographically. Added regression tests.
- Made `typesec run` reflect the policy decision in its exit code (0 allow /
  1 deny / 2 delegate) like `typesec check`, so a denied task no longer exits 0.
  Unified the three divergent CLI `detect_format` copies (and the engine-loading
  and request-context boilerplate) into one shared `commands::engine` module, so
  every subcommand recognises the same formats — `run` now supports graph
  policies, which it previously could not detect.
- Re-exported `TaskError` from `typesec-agent` and the `typesec` umbrella so the
  error type returned by `execute`/`invoke`/`TaskResult` can be named by callers.
- Corrected factual errors in `docs/book/typesec.md`: Grust is a local path
  dependency at 0.10 (not a published crates.io 0.9 package), so the company-graph
  example needs a sibling `../grust` checkout; `Capability`/`new_minted` carry
  `SubjectId`/`ResourceId` fields (not `String`); `typesec-integrations` has six
  modules including `pydantic_ai`; `grust-sail` is imported as its own crate, not
  via `grust::prelude`; `typesec-python`/`typesec_native` is a shipped PyO3 crate
  (not future work); `typesec check --json` is shipped and emits `decision`/
  `allowed` (not `verdict`); example invocations use `-p typesec-cli`; the
  dependency list reflects `serde_norway`, `garde`, `zeroize`, and the DID crypto
  crates. Refreshed the stale Workspace Tour example/doc/test file list.
- Pinned the toolchain to rust 1.96.0 via `rust-toolchain.toml` and refreshed the
  drifted `typesec-core` trybuild UI snapshot, so `cargo test` is green on a fresh
  checkout instead of failing on compiler-version-specific diagnostic wording.
- Began a human-reviewability refactor (see `CLAUDE.md`): moved the inline
  `typesec-core` `lattice` and `typestate` test modules into sibling
  `lattice/tests.rs` and `typestate/tests.rs` files via `#[cfg(test)] mod tests;`.
- Refactored `typesec-rbac` and `typesec-odrl` for reviewability
  (behavior-preserving, except a bench fix): split `graph_policy.rs` (1040) into a
  `graph_policy/` module (schema/authored/typed_graph/rule/engine/eval/tests, each
  ≤259 lines), `rbac/engine.rs` (451) into `engine/{pattern,flatten,tests}`, and
  `odrl/engine.rs` (456) by separating the scan from the audit/decision step.
  Unified the four duplicated role-inheritance DFS traversals into one
  `walk_inheritance` walker and merged the identical `SubjectPattern`/
  `ResourcePattern` into one `GlobPattern`. Moved inline tests to sibling files.
  Fixed the `typesec-odrl` bench, which used `left_operand`/`right_operand` and
  omitted the required `type:` field and so panicked on every run.
- Refactored `typesec-integrations` for reviewability (behavior-preserving):
  split the 2635-line `did.rs` into a `did/` module (11 production files, each
  ≤386 lines, plus `did/tests.rs`) and `jwt.rs` (559) into a `jwt/` module;
  extracted a shared `ProviderHttpEngine`/`bearer_post` helper so `workos.rs` and
  `arcade.rs` no longer duplicate the bearer-auth HTTP shell; moved all inline
  test modules to sibling files; and gave `ReqwestHttpClient` a 30s request
  timeout (was unbounded). Public API unchanged; 34 tests green, clippy clean.
- Moved the inline `typesec-agent` `agent.rs` and `tool.rs` test modules into
  sibling `agent/tests.rs` and `tool/tests.rs` files (`agent.rs` 373 → 255,
  `tool.rs` 326 → 205).
- Split `typesec-macro` `lib.rs` (441 lines) into `lib.rs` (91, the proc-macro
  entry points) plus `shared.rs` (permission validation + name casing),
  `role_derive.rs`, `policy_dsl.rs`, and `tests.rs`; corrected the derive doc
  example to show the actual lower-cased `name()` output.
- Split `typesec-core` `policy.rs` (989 lines) into `policy.rs` (191, the engine
  traits + wiring) plus focused `policy/` submodules: `subject`, `result`,
  `error`, `audit`, `mint`, `fallback`, and `tests`. Unified the identical
  `SubjectId`/`ResourceId` newtypes behind a single `string_newtype!` macro
  (`string_id.rs`), deduplicated the sync/async mint terminal step into one
  `finish_mint` helper, and corrected the stale `new_unchecked` flow comment.
- Consolidated `typesec-core` `combinator.rs` (624 lines) to 314: replaced the
  eight near-duplicate sync/async strategy functions with one shared `Verdicts`
  accumulator (decision logic written once, driven by trivial sync/async loops),
  preserving short-circuit semantics; moved tests to `combinator/tests.rs`.
- Removed the unused `serde` dependency from `typesec-core`.
- Split `typesec-core` `secure_value.rs` (485 lines) into `secure_value.rs` (186)
  plus `secure_value/label.rs` (the privacy-label lattice and `Join`),
  `secure_value/error.rs`, and `secure_value/tests.rs`; re-exported the
  previously unreachable `SecureValueError` from the crate root.
- Split `typesec-core` `capability.rs` (531 lines) into `capability.rs` (306) plus
  `capability/revocation.rs` (the `RevocationEpoch`/`CapabilityRevocationList`/
  `CapabilityUseError` primitives) and `capability/tests.rs`; fixed a broken
  `mint_capability` intra-doc link and the stale "only constructor is
  `new_unchecked`" prose.
- Added `CLAUDE.md` capturing the workspace architecture, a human-reviewability
  standard (file-size budget, tests in their own files, DRY), a full review of
  every crate and the book, and a phased refactor plan toward that standard.
- Added Pydantic AI v2 capability metadata for Typesec-protected tools in
  `typesec-integrations`, plus Python adapter examples and tests that map a
  TypeDID policy gate into a deferred Pydantic AI capability bundle.
- Added a complete Python Pydantic AI v2 capability example that runs a real
  `Agent` with `TestModel`, exercises an allowed TypeDID payload, and verifies
  a denied subject is blocked before tool execution.
- Updated local Grust path dependency constraints from `0.9.0` to `0.10.0`
  so Cargo-backed checks resolve against the sibling Grust checkout.
- Consolidated book metadata and cover publishing guidance into
  `docs/book/PUBLISH.md`, then archived superseded status notes under
  `docs/completed/`.

## 0.8.0

### 2026-06-17

- Bumped workspace crate versions, internal dependency constraints, Python
  package metadata, and user-facing dependency examples to `0.8.0`.
- Updated the local Grust facade dependency from `0.7.0` to `0.9.0`, added the
  published `grust-cypher` and `grust-sail` crates as direct dependencies, and
  added company-graph helpers and examples that apply Grust Cypher DDL
  constraints before using Cypher mutation syntax for an authorized graph write.
- Rebuilt the book artifacts with the Grust 0.9 company-graph documentation.
- Added audit-safe TypeDID attestations derived from verified TypeDID messages,
  giving downstream systems a payload-free proof summary to persist after
  TypeSec verifies the envelope.
- Updated the `grust-graph` dependency and user-facing Grust examples from
  `0.6.2` to `0.7.0`.
- Rebuilt the book artifacts for `typesec (0.7.0)` and delivered the versioned
  EPUB to iCloud Books.

## 0.7.0

### 2026-06-13

- Bumped workspace crate versions, internal dependency constraints, Python
  package metadata, and user-facing dependency examples to `0.7.0`; crates are
  prepared locally but not published.
- Added per-capability revocation with `CapabilityId`,
  `CapabilityRevocationList`, and `MintOptions::with_revocation_list`, allowing
  one live proof to be revoked without bumping a shared revocation epoch.
- Added `SubjectId` and `ResourceId` newtypes across capabilities, audit
  events, policy engines, minting helpers, CLI checks, Python gates, examples,
  and integration policy engines so subject/resource parameters no longer
  collapse into interchangeable strings.
- Added property-based permission lattice law tests with `proptest` to exercise
  runtime implication lookup, cycle prevention, and transitive-closure coverage.
- Exercised the PyO3 `typesec_native` module surface from Rust tests so
  `TypesecGate`, `check`, `validate`, and permission errors are verified
  through Python-callable bindings for RBAC, ODRL, and graph policies.
- Added `policy!` role inheritance with `role Child extends Parent`, flattening
  inherited permissions and resource patterns during macro expansion.
- Added DID key rotation for `Ed25519DidKeyStore`, including active key version
  reporting, rotation-aware DID documents, in-flight verification for previous
  keys, and retired-key rejection.
- Added a `ToolRegistry` for named `ProtectedTool` discovery and erased
  invocation, and tightened protected-tool runtime checks for subject, resource,
  and capability freshness.
- Added `typesec run --scenario` for YAML-described multi-agent traces with
  per-step action/resource checks and optional expected results.
- Added Criterion benchmark targets for core policy paths, RBAC checks, and
  ODRL constraints, plus cargo-fuzz targets for RBAC and ODRL YAML parsing.
- Added RBAC wildcard subject assignments with compiled glob validation, typed
  ODRL constraint operands, prohibition-overridden ODRL audit events, and
  snake_case role names for multiword `policy!` roles.
- Added forward-compatible public policy enums and structured delegation
  reasons so CLI, Python, audit, and composed-engine output can report which
  engine abstained and why.
- Added async policy and audit surfaces plus async capability-minting helpers;
  `SecureAgent::request_capability` now awaits that path directly instead of
  dispatching every policy check through Tokio's blocking pool.
- Added `CanReadInternal`, a lattice relationship below sensitive-read, and
  `SecureValue<Internal>::reveal_internal` so internal data has a least-privilege
  reveal path distinct from sensitive and secret data.
- Indexed ODRL rules by assignee and action at engine construction so common
  exact checks avoid scanning unrelated rules while preserving `use` wildcard
  action behavior.
- Hardened runtime security internals with typed UTC audit timestamps,
  source-preserving engine errors, zeroizing bearer tokens and credentials, and
  Python free-function documentation that steers repeated checks to
  `TypesecGate`.
- Added a core `RequestContext` path for purpose/custom request metadata,
  plumbed it through policy minting, fallback/composed/lattice engines, ODRL,
  CLI checks/runs, and Python policy gates.
- Added compile-fail tests for sealed permissions, sealed agent states,
  private capability construction, and invalid upward capability coercion.
- Added lattice invariant tests and cross-engine integration coverage for
  lattice promotion over composed engines, request-context-aware ODRL
  prohibitions, `PriorityOrder`, and `AllowIfAll`.
- Improved composition observability by collecting all `AllowIfAll` denial
  reasons and documenting lattice promotion call amplification.
- Cached compiled policy engines inside the Python `TypesecGate` so repeated
  checks no longer reparse policy YAML, while preserving per-call ODRL purpose
  context.
- Hardened `SecureValue::zip` to reject values from different resource ids
  instead of silently inheriting the left-hand resource id.
- Added policy decision ergonomics and guardrails: `PolicyResult` display
  formatting, `#[must_use]` annotations for policy decisions and capability
  use paths, audit-sink lock poisoning recovery, cheaper revocation epoch
  atomics, and explicit agent-builder composition strategies.
- Added regression coverage for Python RBAC/ODRL/graph gates and RBAC cyclic
  inheritance rejection during engine construction.

## 0.6.0

### 2026-06-12

- Added a TypeDID ecosystem strategy covering LangChain, Pydantic AI, MCP,
  BAND, WorkOS, and Arcade, plus Python framework-adapter examples and smoke
  tests that use `typesec check --json` as the policy seam.
- Added repository guidance requiring completed units of work to be
  changelogged and committed separately before starting work from a new prompt.
- Implemented TypeDID agent communications with DID-wrapped send and
  request/reply modes, secure profile negotiation, A2A/ACP/BAND/HTTPS
  adapters, examples, tests, and documentation.
- Updated TypeSec's `grust-graph` dependency and user-facing example snippets
  from 0.6.0 to 0.6.2.
- Prepared the 0.6.0 release by bumping workspace crate versions, Python
  package metadata, release-facing docs, and generated book artifacts; verified
  the release-prep path with workspace metadata, build, test, Python smoke,
  DID/TypeDID examples, book validation, and package checks.

### 2026-06-12 (Claude follow-up after the 0.5.0 hardening pass)

All changes below were made *after* commit `16cf54c` ("Add changelog and
repository guidance") and address the review concerns that remained open after
the "Harden Typesec credential and capability boundaries" commit (`60f59c5`):
remaining dependency hygiene, bearer-token log leakage, blocking HTTP inside
async capability requests, fixed capability TTLs, and the lack of mid-lease
revocation.

- **Mid-lease capability revocation** (`typesec-core`): added
  `RevocationEpoch` (a cheap, cloneable shared atomic counter) in
  `crates/typesec-core/src/capability.rs`. Capabilities minted with one record
  the counter value at mint time; `RevocationEpoch::revoke_all()` bumps the
  counter and every previously minted capability then fails
  `Capability::ensure_active()` with the new
  `CapabilityUseError::Revoked { minted_epoch, current_epoch }` variant.
  `Capability::is_revoked()` is the non-erroring probe. Capabilities minted
  without an epoch are never revoked (TTL still applies). This closes the
  TOCTOU window the TTL alone could not: policy reloads can now kill live
  capabilities immediately.
- **Configurable capability TTL** (`typesec-core`): added
  `policy::MintOptions { ttl, revocation }` (defaults:
  `DEFAULT_CAPABILITY_TTL` = 300 s, no revocation) plus
  `mint_capability_with(engine, subject, &resource, &options)` and
  `mint_capability_for_id(engine, subject, resource_id, &options)`. Plain
  `mint_capability` is unchanged in behavior and now delegates to
  `mint_capability_for_id` with defaults. The `_for_id` variant exists so
  async callers can move owned strings onto a blocking thread; the minted
  capability is bound to the given id exactly as before, and all consumption
  sites (`execute`, `reveal`, `declassify`) still compare ids at use time.
  Internally, `Capability::new_minted(subject, id, issued_at, ttl, revocation)`
  is now the single production constructor; `new_unchecked` /
  `new_with_issued_at` are `#[cfg(test)]`-only. `coerce`/`coerce_ref` now go
  through a private `Capability::derive`, which preserves the *full* lease
  (issue time, expiry, and revocation binding) so a downgraded capability is
  never longer-lived than its source — previously `coerce_ref` re-derived
  expiry from the default TTL.
- **Bearer tokens no longer leak through `Debug`** (`typesec-core`,
  `typesec-integrations`): `typestate::Credentials.token` changed from
  `String` to the new `typestate::Token` newtype, which redacts its contents
  from `Debug` (prints `Token(<redacted>)`) and intentionally implements
  neither `Display` nor `PartialEq` (equality against a guess would be a
  brute-force oracle — same rationale as `SecureValue`). Call
  `Token::expose()` at the single point a verifier needs the raw secret;
  `Token::is_empty()` covers the shape check. `Credentials::new` still accepts
  `impl Into<String>`-ish arguments via `impl Into<Token>` (a blanket
  `From<S: Into<String>>` exists), so call sites did not change.
  `JwtAuthenticator::verify_credentials` was updated to
  `credentials.token.expose()`.
- **Async executor no longer blocked by policy I/O** (`typesec-agent`):
  `SecureAgent::request_capability` now runs the policy check + mint inside
  `tokio::task::spawn_blocking`, because engines may do blocking HTTP (JWKS
  fetch in `JwtAuthenticator`, WorkOS FGA via the `reqwest::blocking`-based
  `ReqwestHttpClient` in `typesec-integrations/src/http.rs`, which is
  unchanged). A `JoinError` maps to `CapabilityError::EngineError`. Also added
  `SecureAgent::request_capability_with(resource, MintOptions)` to plumb
  custom TTLs and `RevocationEpoch` bindings from the agent layer.
- **Dependency hygiene** (workspace `Cargo.toml`): `serde_yaml 0.9`
  (archived/unmaintained) replaced by the API-compatible maintained fork via
  package rename — `serde_yaml = { package = "serde_norway", version = "0.9" }`
  — so all `serde_yaml::` source paths still compile untouched. Note:
  `serde_yaml 0.9.34+deprecated` still appears in `Cargo.lock` transitively
  via `grust-core` (external sibling dependency, not fixable here).
  `thiserror` bumped `1` → `2` (no source changes needed).
- **New re-exports** from `typesec_core`: `RevocationEpoch`, `MintOptions`,
  `mint_capability_with`, `mint_capability_for_id`, `typestate::Token`.
- **New tests**: revocation-epoch invalidation and custom-TTL expiry (in both
  `capability.rs` and `policy.rs`), no-binding-never-revoked, and
  `Credentials` `Debug` redaction. Full workspace `cargo test`, `cargo clippy
  --all-targets`, and example builds pass clean.
- Deliberately **not** changed: `ReqwestHttpClient` stays a blocking client
  (now safe because agent-layer calls are wrapped in `spawn_blocking`); an
  async-native `HttpClient` trait remains possible future work.
- **Docs and book updated for the above** (per `docs/book/PUBLISH.md`):
  - `docs/book/typesec.md`: `Capability` struct listing now shows the lease
    fields (`issued_at`, `expires_at`, `revocation`) and `new_minted` as the
    hidden constructor; the Minting section documents `MintOptions`,
    `mint_capability_with`, `mint_capability_for_id`, and a `RevocationEpoch`
    example; the Typestate section replaces the stale "intentionally small
    `authenticate`" description with `authenticate_with`/`Authenticator`,
    `authenticate_unverified`, and the `Token` redaction story; the
    `typesec-agent` section documents `request_capability_with` and the
    `spawn_blocking` policy-check path; the Design Tradeoffs and Roadmap
    sections now treat in-process revocation as done and *distributed*
    revocation (policy-version binding / shared epoch service) as the next
    step; "What We Improved" gained two paragraphs covering the 0.5.0
    hardening pass and this follow-up.
  - `README.md`: the agent walkthrough notes the blocking-pool policy check
    and `request_capability_with(MintOptions)` / `RevocationEpoch`.
  - `docs/improvements.md`: moved the implemented items into "What Was
    Improved" and refocused the revocation gap on distributed epochs.
  - Rebuilt `docs/book/dist/typesec.{pdf,epub,mobi}` with `docs/book/build.sh`;
    `check_epub_metadata.sh` passes, PDF cover page has no printed number and
    body numbering starts at 1 on page 2, the `typesec (0.5.0).epub` symlink
    and `VERSION.md` are intact (built_at: 2026-06-12).

### 2026-06-12

- Added this changelog and project guidance requiring it to be maintained with
  future user-visible, release, packaging, documentation, and book-publishing
  changes.
- Added guidance to keep local auxiliary testing and verification artifacts out
  of repository commits unless explicitly promoted to tracked assets.

## 0.5.0

### 2026-06-12

- Hardened the credential and capability boundary across `typesec-core`,
  `typesec-agent`, `typesec-integrations`, and the examples.
- Added stronger runtime checks for capability subject/resource matching,
  short-lived capability leases, secure-value extraction, typestate transitions,
  JWT handling, and DID envelope processing.
- Updated agent, RBAC, ODRL, provider, DID, and company-graph examples to use
  the stricter capability model.
- Updated Typesec for `grust-graph` 0.6.0 and refreshed graph-policy examples
  and docs to match the current typed schema API.
- Rebuilt the TypeSec book artifacts and refreshed the publishing runbook for
  the current 0.5.0 book output.

### 2026-06-11

- Added DID messaging as a first-class integration boundary in
  `typesec-integrations`, including resolver, key-store, encrypted-message, and
  Ollama client abstractions.
- Added the `examples/did_messaging.rs` offline demo and documented DID,
  Hyperledger, `did:key`, `did:web`, and `did:indy` integration paths.
- Updated the facade crate, README, OAuth/provider docs, improvements notes,
  examples guide, and book manuscript for DID-backed protected inference.
- Updated Typesec for `grust-graph` 0.5.0 and rebuilt the book for the 0.5.0
  release-prep state, including Kindle metadata and generated artifacts.
- Verified the 0.5.0 release-prep path with workspace metadata, package, build,
  test, CLI example, and book-artifact checks.

## 0.4.0

### 2026-06-10

- Strengthened graph policies with typed Grust schemas and added the
  `examples/company_graph/graph_policy_schema.rs` example.
- Updated the graph-policy engine and CLI validation/check flows for the typed
  schema model.
- Released the Elmarit 0.4.0 line, moved the book source from top-level `book/`
  to `docs/book/`, and refreshed release-facing docs and examples.
- Added Kindle/catalog metadata generation for the TypeSec book while keeping
  the visible title clean.
- Added `docs/book/dist/VERSION.md`, generated build dates, and stable
  `typesec.epub` plus versioned Kindle symlink behavior.
- Added EPUB layout repair and metadata validation scripts for cover order,
  title metadata, spine order, title-page suppression, and versioned artifacts.
- Stopped numbering the standalone book cover page and documented the
  no-number cover contract.
- Added `docs/book/PUBLISH.md` as the canonical TypeSec book publishing runbook.
- Compacted EPUB/MOBI code-block spacing and added validation for the CSS rules
  that prevent blank source lines from expanding vertically.

## 0.3.0

### 2026-06-07

- Added `typesec-integrations` for provider-specific engines and adapters,
  including JWT/OIDC claims, WorkOS FGA, Arcade-style tool authorization, and a
  deterministic HTTP client boundary for tests.
- Added `ProtectedTool` in `typesec-agent` so external provider authorization
  still requires a local typed capability before a tool can run.
- Added provider composition tests and `examples/provider_integrations.rs`.
- Added provider and OAuth comparison docs explaining how WorkOS, Arcade, OIDC,
  and Typesec fit together.
- Released and published the 0.3.0 workspace crates, including
  `typesec-integrations` and `typesec-python`.
- Updated repository ownership and embedded repository URLs from
  `alexy/typesec` to `querygraph/typesec`.

## 0.2.1

### 2026-06-07

- Added graph-policy support to `typesec-rbac`, including the
  `graph_policy:` policy format and corporate graph sample policy.
- Updated `typesec check` and `typesec validate` to recognize graph-policy YAML.
- Updated company-graph docs and examples for Grust-backed policy checks.
- Added Python integration support with the `typesec-python` PyO3 crate.
- Added a shared `company_graph_core.py` layer plus LangChain-style and
  Pydantic AI adapters for Python policy gates.
- Added repo-pinned Python tooling through `.tool-versions`, `pyproject.toml`,
  `uv.lock`, and Python smoke tests.
- Made the CLI fail closed for delegated policy decisions so Python-facing gates
  cannot silently pass unresolved authorizations.

## 0.2.0

### 2026-06-06

- Added `SecureValue` for labeled protected data, including privacy-label
  combination behavior and capability-gated extraction.
- Added sensitive read/write permissions and secure-value exports through the
  facade crate.
- Updated RBAC examples and documentation to show secure values in use.
- Added the cleaned David Andrzejewski Scale By the Bay transcript as design
  context for typed information-flow control.
- Rebuilt the design book artifacts and removed repository-publishing notes
  from reader-facing book content.
- Added a separate book cover page and documented the book cover build flow.

## 0.1.0

### 2026-06-06

- Created the initial Typesec Rust workspace with `typesec-core`,
  `typesec-rbac`, `typesec-odrl`, `typesec-agent`, `typesec-macro`, and
  `typesec-cli`.
- Added unforgeable typed capabilities, sealed permissions, typestate agent
  foundations, policy engines, audit logging, RBAC YAML loading/code generation,
  ODRL constraint evaluation, and CLI commands for validate/check/generate/run.
- Added initial Rust examples for RBAC, ODRL, and Grust/Sail company-graph
  policy checks.
- Added Python smoke tests around the CLI policy boundary.
- Added the initial README, architecture docs, improvement notes, and policy
  fixtures.
- Added the TypeSec design book and generated PDF, EPUB, and MOBI artifacts.
- Organized company-graph examples under `examples/company_graph/` and added
  `examples/README_examples.md` with install/run guidance.
- Added the top-level `typesec` facade crate and prepared/published the first
  crate set.

## 0.0.0

### 2026-06-06

- Created the repository with the initial license.

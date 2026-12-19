# Formal verification of TypeSec with Lean and AnTT

TypeSec uses one [Lean 4.36 model](../proofs/lean/TypesecProofs.lean) for
Rust and OxCaml. The model proves laws of the authorization core. A second
set of proofs connects the current implementations to the model for a finite
part of the API. For example, **only `read_secret` can reveal a secret, and
joining two labels gives exactly the intersection of their readers**.
Here a reader is a permission accepted by typed `reveal`. Public values
also have a separate, unrestricted `into_public` operation.

## Verified Modules for memory

Rust and OxCaml use two shared [Vermod](https://github.com/querygraph/vermod)
modules for decisions on vault reads.

| Module | Checked laws | Inputs supplied by the host |
| --- | --- | --- |
| [Labels](../proofs/vermod/Labels.lean) | A level is readable exactly when it is at most the ceiling. Joining levels returns the higher one. | Public, Internal, Sensitive and Secret map to ranks 0 through 3. |
| [Visibility](../proofs/vermod/Visibility.lean) | The first failing check wins in space, quarantine, validity, retention and purpose order. A permitted record above clearance is redacted on a report or suppressed on a content search. | The host compares IDs, dates and purposes, applies the quarantine override and selects the reporting mode. |

Each JSON request beside its Lean file lists the exported functions and
theorems and forbids axioms. The verifier builds pinned revisions of Vermod
and LeanOx under `target/`, cloning from `~/src/vermod` and `~/src/leanox`
when present or from QueryGraph on GitHub. Local edits in those checkouts
stay separate. Use Python 3.10+, Git, Make, the workspace Rust toolchain and
the `5.4.0+ox` opam switch with Dune 3.22+, ocamlfind, zarith, yojson and re.

```sh
python3 scripts/verify_modules.py
cargo test --locked -p typesec-memory --all-features
(cd oxcaml && opam exec --switch=5.4.0+ox -- dune test memory)
```

LeanOx checks each module and slean replays the same elaboration. The
verifier compiles both generated libraries and runs the two observers on
all 16 label pairs, 32 combinations of record predicates and four disclosure
cases. Only after both agree does it specialize the outputs into exhaustive
matches for [Rust](../crates/typesec-memory/src/verified.rs) and
[OxCaml](../oxcaml/memory/verified.ml). This keeps ordinary builds independent
of the proof tools. After changing a contract, run
`python3 scripts/verify_modules.py --write`, review both generated files and
rerun the checks. CI runs the verifier in read-only mode and checks the
contracts with upstream Lean as well.

The laws cover the pure decisions. The observers, specialization step,
host inputs, storage, and order of filtering and limiting remain trusted.
Both host suites exercise the actual adapters, including a hidden result
ahead of a visible result with a one-record limit. When adding a new label
or predicate, extend the observers, specialization domain and host tests
together.

## Rattle and Vox on the same files

For the optional AnTT path, use the same Rust toolchain and OxCaml
switch. Configure the [pinned Vermod driver](https://github.com/querygraph/vermod/blob/9484a5e5cf72d64d06bd55fc7036d9dcd5ccc104/antt/README.md)
with a bootstrapped Rattle compiler, Bazel and both AnTT tools on an
x86-64 Linux machine. The driver also accepts a Linux container. It
reuses the existing compiler. The first run checks the dependencies
of the Rattle example. The TypeSec script checks out the exact Vox
and Vermod revisions in `target/` and selects the Vox command itself.

```sh
eval "$(opam env --switch=5.4.0+ox --set-switch)"
python3 scripts/verify_modules.py --pair rattle-vox
cat target/vermod-vox/observations.txt
cat target/vermod-vox/check_rows.rt
python3 scripts/verify_modules.py --pair both
```

| Pair | What you write | What the verifier checks |
| --- | --- | --- |
| `lean` (default) | Lean functions and laws | LeanOx checks the declarations. slean checks the export. The two generated modules must agree. |
| `rattle-vox` | Three Rattle functions with contracts, shared AnTT definitions and an OxCaml caller | Rattle proves each contract and a program that checks every emitted row. Vox checks the typed table and the arguments, cases and return values of the search. |
| `both` | Both sets of sources | Both routes must reproduce the checked-in Rust and OxCaml files and the same 52 observations. |

Only the first pair can refresh the files with `--write`. The
AnTT-only path never runs Lean. [The additional law](https://github.com/querygraph/vermod/blob/9484a5e5cf72d64d06bd55fc7036d9dcd5ccc104/antt/memory/Law.antt)
compares the typed table with the same three definitions used in
the Rattle contracts. Look in `target/vermod-vox/report.json` for the
input hashes, both kernels and 82 named claims, including that law.

In [the client](../oxcaml/vox/recall.ml), `disclosure within false`
means a text match above clearance must be suppressed. Changing the
second argument to `true` produces a redaction instead. Both branches
discard the ID, so a test of the returned list alone misses this bug.
Vox checks the action as well as the list.

The order theorem starts with a fixed ranking and truthful, frozen
facts. It preserves repeated IDs and ignores inserted invisible rows
before applying the limit. The store, conversion of metadata, clocks,
authority, compiler and runtime remain trusted. The proof excludes
logs, timing and changes in the relative order of visible records.
The [running vault](../oxcaml/README.md#a-parallel-memory-search-with-vox)
rechecks each selected occurrence before releasing it. That protects
against an invalid hit. Completeness also depends on the store
supplying every candidate.

## Run the checks

From the repository root, with Python 3, rustup, Git and elan installed, run

```sh
python3 scripts/verify_lean.py
```

The `lean` CI job runs this on pull requests and pushes to main. The first
run fetches [slean at the pinned revision](https://github.com/vjeux/slean/tree/39aa860554a307b9e7ff6fbfa47a20276d771ef7/crates/slean-kcheck)
under `target/slean-src` and builds its standalone Rust kernel with the
upstream lockfile. TypeSec and slean both use the workspace's
[Rust 1.100.1 pin](../rust-toolchain.toml). For an existing build, set
`SLEAN_KCHECK` to the absolute path of `slean-kcheck`.

For the OxCaml implementation, use the [5.4.0+ox switch](../oxcaml/README.md)
and the [LeanOx checker](https://github.com/querygraph/leanox/blob/v0.1.0-alpha.1/PREVIEW.md).
The optional command uses `leanox` on PATH or the executable named by
`LEANOX`. With a built sibling checkout, run

```sh
LEANOX="$HOME/src/leanox/_build/default/bin/main.exe" python3 scripts/verify_lean.py --oxcaml
```

Both commands require a successful kernel replay. Missing tools, a checker
declining a declaration, or an exhausted checker budget fail the command.
The LeanOx path was exercised with 0.1.0-alpha.1 on Intel macOS. It uses
the export reader, so it can run while the native frontend develops.

## How an implementation edit reaches the proof

1. **Observe the compiled implementation.** The [Rust test probe](../crates/typesec-core/src/secure_value/label/lean.rs)
   obtains concrete types from `impl_permission!` and `impl_privacy_level!`.
   At each concrete pair, rustc selects an inherent constant if the
   `Implies` or `Reveals` bound holds and a fallback trait constant otherwise.
   This catches even a handwritten impl outside `lattice!` or `reveals!`.
   It also reads each `Join::Output` and `PrivacyLevel::read_authority()`.
   The [OxCaml executable](../oxcaml/proofs/surface.ml) uses `Perm.names`,
   `Perm.edges`, `Secure_value.reveals_table`, the read authorities and the
   runtime labels returned by `zip` with all sixteen GADT witnesses.
2. **Prove equality.** [Observed.lean](../proofs/lean/Observed.lean) reads
   fresh JSON as data and embeds literal lists. `Observed.matches_model`
   proves equality by reduction against [Surface.model](../proofs/lean/TypesecProofs/Surface.lean).
   This checks the ordered names, four authorities, 169 implication decisions,
   52 reveal decisions and 16 joins, including negative answers. The
   `secret_readers` and `zip_readers` theorems use that equality. A change
   to the model must still satisfy both laws.
3. **Replay.** [Export.lean](../proofs/lean/Export.lean) discovers non-internal
   theorems in the imported `Typesec` namespace, including generated lemmas,
   requires the observation proofs and `Guard.end_to_end`, and checks the
   transitive axiom dependencies against `propext`, `Quot.sound` and
   `Classical.choice`. It exports the proofs and their dependencies as
   Lean NDJSON for slean or LeanOx. Each run builds a fresh observation
   module in a temporary directory. No checked-in snapshot can substitute
   for running the probe.

For a negative control in a disposable copy, add
`impl Reveals<Secret> for CanReadSensitive {}` to
`crates/typesec-core/src/secure_value/label.rs` and rerun the Rust command.
The probe compiles, then Lean reports
`reveals[secret, read_sensitive] = true, expected false` and rejects
`matches_model`. In OxCaml, changing the secret branch of
`Secure_value.joined` to return `sensitive` fails seven join cells.
The abstract label has an integer representation inside the module, so
this change can pass the type checker.

### Trust boundary

The proof covers the observed tables. It relies on the probes, the registered
marker sets, the compilers and the data-to-term conversion. The Rust probe
uses the test build. The OxCaml probe sees the listed witnesses, so an extra
value in a public interface omitted from the table requires separate review.
Neither kernel derives semantics from arbitrary Rust or OxCaml source.
Changing a method to bypass a bound, omitting a resource check, or adding
a release-only branch can leave these tables unchanged.

## Other checks and proposed rollout

Keep the model, conformance fixtures and compiler checks together. Run the
existing suites from the repository root with

```sh
(cd proofs/lean && lake build && lake exe conformance && git diff --exit-code golden/)
cargo test -p typesec-core
(cd oxcaml && opam exec --switch=5.4.0+ox -- dune test)
```

The Rust sync and async combinators and both OxCaml combinator tests replay
1,364 cases including reasons, over lists of up to four verdicts. The
lattice fixtures check permission names and runtime edge order.
Rust trybuild and OxCaml's negative Dune tests exercise sealing, constructors
and restricted operations. The [port's differential tests](../oxcaml/README.md#how-the-port-is-verified)
also cover CLI, Python, memory, codecs, providers and wasm.

**Next CI step.** Run the OxCaml command and `dune test` as a separate job
on pull requests and pushes to main with a pinned switch and LeanOx binary.
Start with a reporting job while the checker evolves. Require it once the
runner can reproduce both acceptance and rejection. Keep the Rust job
independent. Only cache tools and ordinary library builds. For a new
permission or label, review the registrations, witnesses, model and laws
together before refreshing the conformance fixtures.

| Area | Review finding and proposed next check |
|---|---|
| Policy composition and ODRL | The model proves laws for arbitrary lists. The combinator replay is bounded. Extract finite decision steps from both engines, including ODRL's unknown operand case, and prove that iterating the steps preserves denial when context is withheld. Test reason selection separately. |
| Capabilities and memory | Rust uses `SystemTime` and `Duration`, OxCaml uses floating-point seconds, and the model uses naturals. Inject fixed clocks and compare mint, attenuation, coercion, expiry and revocation traces, then check that vault reads and declassification enforce resource identity. |
| RBAC, graph policy and tools | Compare generated small policies across both implementations for role cycles, missing nodes, unbound calls and delegation. Check the guard before and after each codec. Keep graph-store and transport tests separate from the decision theorem. |
| Macros, PPX, bindings and crypto | Retain compile-fail tests and generated-code comparisons. Python uses the OxCaml native layer, so exercise its actual ABI as well as the Rust oracle. Outputs matching test vectors say nothing about [timing or zeroization](../oxcaml/crypto/README.md). |

### Other model limits

- Glob matching (the `glob` crate) and graph node predicates are abstract
  parameters.
- ODRL numbers are modelled as integers, not `f64`, so `NaN`, `inf` and
  fractions are not covered.
- Cryptography (DID/TypeDID, receipts, JWT) is not modelled.
- Transport parsing (`mcp-gate`, `typesec proxy`, dialect codecs) is not
  modelled. The guard theorem assumes that the transport has delivered a
  decoded request to the guard.

## Theorem map

| Module | Rust source | Main results |
|---|---|---|
| `Surface` and `Observed` | `core/src/secure_value/label.rs`, `permissions.rs`, `lattice.rs` | `matches_model`, `secret_readers`, `zip_readers` over the compiled observations. |
| `Combinator` | `core/src/combinator.rs`, `policy/fallback.rs` | Each strategy's `Verdicts` fold equals a declarative spec (`combine_*`).<br>`denyOverrides_allow_iff`: Allow ⇔ some Allow ∧ no Deny.<br>`denyOverrides_isDeny_iff`; `denyOverrides_deny_stable`: adding engines never lifts a Deny.<br>`denyOverrides_kind_perm`: order-independent.<br>`allowIfAll_allow_iff` (same predicate; `allowIfAll_ignores_delegate`).<br>`allowIfAny_allow_iff`; `priority_allow_iff`.<br>`combine_allow_needs_allow`: no strategy invents an Allow.<br>`fallback_eq_priority`. |
| `Lattice` | `core/src/permissions.rs`, `lattice.rs` | The explicit `lattice!` table is a strict partial order (`implies_irrefl`, `implies_trans`, `implies_asymm`).<br>Permission names are injective.<br>`execute_isolated`; `ai_not_sensitive`; `atLeast_readSensitive_iff`.<br>`latticeEngine_allow_iff`: one-step promotion is sound and complete for the transitive closure. |
| `Capability` | `core/src/capability.rs`, `revocation.rs`, `policy/mint.rs` | `mint_ok_iff`: mint succeeds ⇔ engine Allow; Deny and Delegate fail closed.<br>`Capability.authorized`: **every** capability, however derived, is backed by an engine Allow of an at-least-as-strong permission.<br>`Capability.lattice_allows`.<br>`active_antitone`: expiry and revocation are permanent.<br>`revoke_all_effective`; `mint_overflow_expired`.<br>`attenuated_le` / `attenuated_active`: attenuation never extends a lease.<br>`coerce_active`: coercions share revocation. |
| `SecureValue` | `core/src/secure_value.rs`, `label.rs`, `typestate.rs` | `join_lub`, `join_comm`, `join_assoc`, `join_idem`; `zip_label`.<br>`reveal_authorized` and `declassify_authorized`: an active capability for the same resource, backed by an Allow.<br>`canObserve_mono`; `canObserve_internal_iff`.<br>`secret_strictly_above`, `canObserve_secret_iff`, `reveal_secret_needs_readSecret`, `declassifySecret_authorized` (the T1 fix).<br>Typestate: `subjectOf_nonempty` (the `expect` never panics); `authenticate_needs_verify`. |
| `Rbac` | `rbac/src/model.rs`, `engine.rs`, `engine/flatten.rs` | `walk_sound` / `flatten_sound`: the cycle-detecting DFS only collects reachable roles.<br>`insert_keyed`: grant keys stay unique, so binary search and linear search agree.<br>`allows_insert`: grant merging is exact.<br>`check_allow_sound`: every Allow is explained by an assignment → role → inheritance chain → permission → matching pattern.<br>`check_never_delegates`; `check_empty_denies`. |
| `Odrl` | `odrl/src/constraint.rs`, `engine.rs`, `engine/index.rs` | `check_deny_iff`: Deny ⇔ an applicable prohibition.<br>`check_allow_iff`: Allow ⇔ an applicable permission and no applicable prohibition.<br>`check_ignores_duty`; `check_nil` (delegates).<br>`count_numeric` (regression).<br>`check_deny_antitone`, `check_allow_monotone` (fix for T2). |
| `Graph` | `rbac/src/graph_policy/engine.rs`, `eval.rs` | `check_allow_iff`: deny-overrides and deny by default.<br>`check_never_delegates`.<br>`pathExists_sound`: the BFS answer `true` implies a real path.<br>`pathExists_trivial` (finding T3); the fix `pathMatches_granting_sound`, `pathMatches_ghost`, `pathMatches_deny_eq`. |
| `Guard` | `agent/src/interop/guard.rs` | `check_allowed_iff`: Allow ⇔ bound ∧ args valid ∧ resource resolved ∧ engine Allow; Delegate is never allowed.<br>`unbound_denied`.<br>`end_to_end`: a tool call allowed through `DenyOverrides[RBAC, ODRL]` has an RBAC grant chain and no applicable ODRL prohibition. |

## Findings the proofs surfaced

- **T1 (design, fixed).** `Secret` was not stronger than `Sensitive`
  (`secret_eq_sensitive`): `SecureValue::reveal` took `CanReadSensitive` for
  every label. Now each label names its read authority, and the new
  `CanReadSecret`, which nothing implies, alone reveals `Secret`
  (`secret_strictly_above`, `reveal_secret_needs_readSecret`). Declassifying a
  secret takes both `CanDeclassify` and `CanReadSecret`
  (`declassifySecret_authorized`).
- **T2 (security, fixed).** ODRL prohibitions used to fail open on missing
  context. `evaluate` returned `false` for a missing purpose or custom key, or
  for an unparseable date. That was fail-closed for a permission, but for a
  prohibition it meant "does not apply", so a caller who left out `purpose`
  escaped a "no marketing use" prohibition. This was reproduced against the
  real `OdrlEngine`.
  - Fix: constraints are now three-valued (`evaluate_known`). An unknown
    value satisfies a prohibition and fails a permission. Invalid target
    globs are rejected by `from_yaml`; under `new` they widen a prohibition
    to every resource.
  - Proved: `check_deny_antitone` (a Deny survives withholding context) and
    `check_allow_monotone` (withholding context never creates an Allow).
- **T3 (low, fixed).** `path_exists(x, x)` is `true` even if `x` is not a
  graph node, so a path condition was satisfied by any subject whose id
  equals the target node id. Fixed in `path_matches`: an allow rule's
  reflexive condition now needs a real node (`pathMatches_granting_sound`,
  `pathMatches_ghost`). Deny rules keep the reflexive case so they never fire
  less (`pathMatches_deny_eq`).
- **Confirmed sound.** `AllowIfAll` is "all *non-delegating* engines allow"
  (`allowIfAll_ignores_delegate`). This matches its doc comment, but it is
  weaker than the name suggests; prefer `DenyOverrides` when a silent engine
  should not count as consent.

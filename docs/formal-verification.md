# Formal verification of TypeSec (Lean 4)

`proofs/lean/` is a Lean 4 development (toolchain `v4.36.0`, no Mathlib)
that models TypeSec's authorization core and proves its security properties.
It contains no `sorry` and no `native_decide`. The theorems depend only on
Lean's standard axioms (`propext`, `Quot.sound`, `Classical.choice`). CI
checks all of this in the `lean` job.

```bash
cd proofs/lean
lake build                 # check every proof
lake exe conformance       # regenerate golden/*.jsonl
cargo test -p typesec-core --test lean_conformance   # replay goldens against Rust
```

## What is proved, and of what

The theorems are about a **model** written to mirror the Rust code line for
line. They are not about the Rust code directly. The two are tied together in
three ways:

1. **Structure.** Each Lean definition names the Rust function it models and
   follows its control flow: the same accumulator, short-circuits and
   iteration order.
2. **Differential conformance.** `lake exe conformance` enumerates all 1,364
   verdict lists of length ≤ 4 for all four combinator strategies, plus the
   permission names and the `lattice!` edge table.
   `crates/typesec-core/tests/lean_conformance.rs` replays them against
   `ComposedEngine` (sync and async) and `implication_pairs()`. A divergence
   between the proven model and the shipped code fails CI. The comparison
   includes reason strings.
3. **Rust's own guards.** The trybuild compile-fail tests remain what make
   `Capability`, `Permission`, `AgentState` and `PrivacyLevel` unforgeable or
   sealed in Rust. Lean models that boundary as a proof field and relies on it.

Out of scope:

- Glob matching (the `glob` crate) and graph node predicates are abstract
  parameters.
- ODRL numbers are modelled as integers, not `f64`, so `NaN`, `inf` and
  fractions are not covered.
- Cryptography (DID/TypeDID, receipts, JWT) is not modelled.
- Transport parsing (`mcp-gate`, `typesec proxy`, dialect codecs) is not
  modelled. The guard theorem says the guard *decides* correctly, not that
  every byte stream is routed through it. See the review findings below,
  where several transports fail open.

## Theorem map

| Module | Rust source | Main results |
|---|---|---|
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

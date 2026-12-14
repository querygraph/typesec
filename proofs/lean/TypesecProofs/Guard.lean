import TypesecProofs.Combinator
import TypesecProofs.Rbac
import TypesecProofs.Odrl

/-!
# ToolCallGuard and end-to-end composition

Model of `crates/typesec-agent/src/interop/guard.rs` (`ToolCallGuard::check`,
`resolve`, `finish`). Argument validation and resource resolution are
abstract functions of the call arguments.

**Scope.** This is the guard's *decision*. Whether a transport (the
`mcp-gate` stdio proxy, `typesec proxy`, the dialect codecs) actually routes
every tool call through the guard is a property of that transport's parsing,
which this model does not cover — see `docs/formal-verification.md`.
-/

namespace Typesec.Guard

structure Binding (Args : Type) where
  action : Action
  validate : Args → Bool
  resolve : Args → Option ResourceId

inductive Verdict where
  | allow | deny | delegate
  deriving DecidableEq, Repr

def Verdict.isAllowed : Verdict → Bool
  | .allow => true | _ => false

/-- `ToolCallGuard::check` -/
def check {Args} (engine : Engine) (bindings : String → Option (Binding Args))
    (sub : Subject) (tool : String) (args : Args) (ctx : Ctx) : Verdict :=
  match bindings tool with
  | none => .deny
  | some b =>
    if b.validate args then
      match b.resolve args with
      | none => .deny
      | some res =>
        match engine sub b.action res ctx with
        | .allow => .allow
        | .deny _ => .deny
        | .delegate _ => .delegate
    else .deny

/-- **The guard is deny-by-default and engine-faithful.** A call is allowed iff
the tool is bound, its arguments validate, its resource resolves, and the
engine allows the bound action on that resource. A Delegate is never allowed. -/
theorem check_allowed_iff {Args} (engine bindings sub tool) (args : Args) ctx :
    (check engine bindings sub tool args ctx).isAllowed = true ↔
      ∃ b, bindings tool = some b ∧ b.validate args = true ∧
        ∃ res, b.resolve args = some res ∧ engine sub b.action res ctx = .allow := by
  unfold check
  split
  · simp [Verdict.isAllowed, *]
  · rename_i b hb
    split
    · rename_i hv
      split
      · simp [Verdict.isAllowed, *]
      · rename_i res hr
        split <;> simp_all [Verdict.isAllowed]
    · simp_all [Verdict.isAllowed]

theorem unbound_denied {Args} (engine bindings sub tool) (args : Args) ctx
    (h : bindings tool = none) : check engine bindings sub tool args ctx = .deny := by
  simp [check, h]

/-! ## End to end

A deployment that guards tool calls with `DenyOverrides` over RBAC and ODRL.
Combining the guard, combinator, RBAC and ODRL theorems: an allowed tool call
is explained by an RBAC grant chain, no ODRL prohibition applied, and no
engine denied. -/

theorem end_to_end {Args} (glob : String → String → Bool) (P : Rbac.Policy) (fuel : Nat)
    (rules : List Odrl.Rule) (toCCtx : Ctx → Odrl.CCtx)
    (bindings : String → Option (Binding Args)) (sub tool) (args : Args) (ctx : Ctx)
    (h : (check (composed .denyOverrides
              [Rbac.check glob P fuel, fun s a r c => Odrl.check rules s a r (toCCtx c)])
            bindings sub tool args ctx).isAllowed = true) :
    ∃ b res, bindings tool = some b ∧ b.resolve args = some res ∧
      (∃ asg ∈ P.assignments, ∃ n ∈ asg.roles, ∃ m r, Rbac.Reaches P n m ∧
        P.lookup m = some r ∧ b.action ∈ r.permissions ∧ ∃ pat ∈ r.resources, glob pat res = true) ∧
      ¬ Odrl.Applies rules sub b.action res (toCCtx ctx) .prohibition := by
  obtain ⟨b, hb, -, res, hr, he⟩ := (check_allowed_iff _ _ _ _ _ _).1 h
  simp only [composed, List.map] at he
  obtain ⟨-, hnd⟩ := (denyOverrides_allow_iff _).1 he
  -- RBAC never delegates and did not deny, so it allowed
  have hrb : Rbac.check glob P fuel sub b.action res ctx = .allow := by
    have h1 := hnd (Rbac.check glob P fuel sub b.action res ctx) (by simp)
    have h2 := Rbac.check_never_delegates glob P fuel sub b.action res ctx
    cases hx : Rbac.check glob P fuel sub b.action res ctx <;> simp_all [Decision.isDeny, Decision.isDelegate]
  have hod : (Odrl.check rules sub b.action res (toCCtx ctx)).isDeny = false := hnd _ (by simp)
  refine ⟨b, res, hb, hr, Rbac.check_allow_sound glob P fuel sub b.action res ctx hrb, ?_⟩
  intro hp
  have := (Odrl.check_deny_iff rules sub b.action res (toCCtx ctx)).2 hp
  simp_all

end Typesec.Guard

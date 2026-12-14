import TypesecProofs.Decision

/-!
# Policy combinators

A faithful model of `crates/typesec-core/src/combinator.rs`: the `Verdicts`
accumulator, its `step` (which may short-circuit with `ControlFlow::Break`)
and `finish`, driven left to right over the engine verdicts exactly like
`ComposedEngine::check_with_context`.

Each strategy is then proved equal to a *declarative* specification that says
what the strategy means without mentioning accumulators or short-circuiting.
`FallbackEngine` (`policy/fallback.rs`) is shown to be `PriorityOrder` over two
engines.
-/

namespace Typesec

inductive Strategy where
  | allowIfAll | allowIfAny | denyOverrides | priorityOrder
  deriving DecidableEq, Repr

/-- `all_delegated()` -/
def allDelegated : Decision := .delegate "composed: all engines delegated"

/-- The `Verdicts` accumulator enum. -/
inductive Acc where
  | priority
  | allowIfAny (lastDeny : Option Decision)
  | allowIfAll (anyDefinitive : Bool) (denyReasons : List String)
  | denyOverrides (anyAllow : Bool) (firstDeny : Option String)
  deriving Repr

def Acc.new : Strategy → Acc
  | .priorityOrder => .priority
  | .allowIfAny => .allowIfAny none
  | .allowIfAll => .allowIfAll false []
  | .denyOverrides => .denyOverrides false none

/-- `Verdicts::step`: `.inl r` is `ControlFlow::Break(r)`, `.inr acc` is
`Continue` with the updated accumulator. -/
def Acc.step : Acc → Decision → Decision ⊕ Acc
  | .priority, .delegate _ => .inr .priority
  | .priority, d => .inl d
  | .allowIfAny _, .allow => .inl .allow
  | .allowIfAny _, .deny r => .inr (.allowIfAny (some (.deny r)))
  | .allowIfAny l, .delegate _ => .inr (.allowIfAny l)
  | .allowIfAll _ rs, .allow => .inr (.allowIfAll true rs)
  | .allowIfAll b rs, .deny r => .inr (.allowIfAll b (rs ++ [r]))
  | .allowIfAll b rs, .delegate _ => .inr (.allowIfAll b rs)
  | .denyOverrides _ f, .allow => .inr (.denyOverrides true f)
  | .denyOverrides b none, .deny r => .inr (.denyOverrides b (some r))
  | .denyOverrides b (some f), .deny _ => .inr (.denyOverrides b (some f))
  | .denyOverrides b f, .delegate _ => .inr (.denyOverrides b f)

/-- `Verdicts::finish` -/
def Acc.finish : Acc → Decision
  | .priority => allDelegated
  | .allowIfAny l => l.getD allDelegated
  | .allowIfAll b rs =>
      if !rs.isEmpty then .deny (String.intercalate "; " rs)
      else if b then .allow else allDelegated
  | .denyOverrides b f =>
      match f with
      | some r => .deny r
      | none => if b then .allow else allDelegated

/-- The loop in `ComposedEngine::check_with_context`. -/
def Acc.run : Acc → List Decision → Decision
  | acc, [] => acc.finish
  | acc, d :: ds =>
      match acc.step d with
      | .inl r => r
      | .inr acc' => acc'.run ds

/-- The verdict of a composed engine over the engines' individual verdicts. -/
def combine (s : Strategy) (ds : List Decision) : Decision :=
  (Acc.new s).run ds

/-- `ComposedEngine` as an `Engine`: query every engine, then combine. The
Rust loop stops querying after a `Break`; because engines are pure, querying
them all and combining is observationally identical. -/
def composed (s : Strategy) (es : List Engine) : Engine :=
  fun sub act res ctx => combine s (es.map fun e => e sub act res ctx)

/-! ## Declarative specifications -/

def firstDenyReason : List Decision → Option String
  | [] => none
  | .deny r :: _ => some r
  | _ :: ds => firstDenyReason ds

def lastDeny : List Decision → Option Decision
  | [] => none
  | d :: ds =>
    match lastDeny ds with
    | some x => some x
    | none => if d.isDeny then some d else none

def denyReasons : List Decision → List String
  | [] => []
  | .deny r :: ds => r :: denyReasons ds
  | _ :: ds => denyReasons ds

/-- DenyOverrides (XACML): first deny's reason if any engine denies; otherwise
Allow if any engine allows; otherwise Delegate. -/
def specDenyOverrides (ds : List Decision) : Decision :=
  match firstDenyReason ds with
  | some r => .deny r
  | none => if ds.any Decision.isAllow then .allow else allDelegated

/-- AllowIfAny: Allow if any engine allows; else the last Deny; else Delegate. -/
def specAllowIfAny (ds : List Decision) : Decision :=
  if ds.any Decision.isAllow then .allow else (lastDeny ds).getD allDelegated

/-- AllowIfAll: every deny reason joined if any engine denies; else Allow if
any engine allows; else Delegate. -/
def specAllowIfAll (ds : List Decision) : Decision :=
  let rs := denyReasons ds
  if !rs.isEmpty then .deny (String.intercalate "; " rs)
  else if ds.any Decision.isAllow then .allow else allDelegated

/-- PriorityOrder: the first non-delegate verdict, else Delegate. -/
def specPriority (ds : List Decision) : Decision :=
  (ds.find? fun d => !d.isDelegate).getD allDelegated

/-! ## Implementation = specification -/

theorem lastDeny_isDeny : ∀ (ds : List Decision) (d : Decision),
    lastDeny ds = some d → d.isDeny = true := by
  intro ds; induction ds with
  | nil => simp [lastDeny]
  | cons x xs ih =>
    intro d h
    cases hl : lastDeny xs with
    | some y => simp [lastDeny, hl] at h; subst h; exact ih y hl
    | none =>
      simp only [lastDeny, hl] at h
      split at h <;> simp_all

theorem run_denyOverrides : ∀ (ds : List Decision) (b : Bool) (f : Option String),
    (Acc.denyOverrides b f).run ds =
      match f.orElse fun _ => firstDenyReason ds with
      | some r => .deny r
      | none => if b || ds.any Decision.isAllow then .allow else allDelegated := by
  intro ds; induction ds with
  | nil => intro b f; cases f <;> simp [Acc.run, Acc.finish, Option.orElse, firstDenyReason]
  | cons d ds ih =>
    intro b f
    cases d <;> cases f <;>
      simp [Acc.run, Acc.step, ih, firstDenyReason, Option.orElse, Decision.isAllow]

theorem combine_denyOverrides (ds : List Decision) :
    combine .denyOverrides ds = specDenyOverrides ds := by
  simp [combine, Acc.new, run_denyOverrides, specDenyOverrides, Option.orElse]

theorem run_allowIfAll : ∀ (ds : List Decision) (b : Bool) (rs : List String),
    (Acc.allowIfAll b rs).run ds =
      let rs' := rs ++ denyReasons ds
      if !rs'.isEmpty then .deny (String.intercalate "; " rs')
      else if b || ds.any Decision.isAllow then .allow else allDelegated := by
  intro ds; induction ds with
  | nil => intro b rs; cases rs <;> simp [Acc.run, Acc.finish, denyReasons]
  | cons d ds ih =>
    intro b rs
    cases d <;> simp [Acc.run, Acc.step, ih, denyReasons, Decision.isAllow]

theorem combine_allowIfAll (ds : List Decision) :
    combine .allowIfAll ds = specAllowIfAll ds := by
  simp [combine, Acc.new, run_allowIfAll, specAllowIfAll]

theorem run_allowIfAny : ∀ (ds : List Decision) (l : Option Decision),
    (Acc.allowIfAny l).run ds =
      if ds.any Decision.isAllow then .allow
      else ((lastDeny ds).orElse fun _ => l).getD allDelegated := by
  intro ds; induction ds with
  | nil => intro l; simp [Acc.run, Acc.finish, lastDeny, Option.orElse]
  | cons d ds ih =>
    intro l
    cases d with
    | allow => simp [Acc.run, Acc.step, Decision.isAllow]
    | deny r =>
      simp only [Acc.run, Acc.step, ih, List.any_cons, Decision.isAllow, Bool.false_or,
        lastDeny, Decision.isDeny]
      cases lastDeny ds <;> rfl
    | delegate r =>
      simp only [Acc.run, Acc.step, ih, List.any_cons, Decision.isAllow, Bool.false_or,
        lastDeny, Decision.isDeny]
      cases lastDeny ds <;> rfl

theorem combine_allowIfAny (ds : List Decision) :
    combine .allowIfAny ds = specAllowIfAny ds := by
  simp only [combine, Acc.new, run_allowIfAny, specAllowIfAny]
  cases lastDeny ds <;> rfl

theorem combine_priority : ∀ ds : List Decision, combine .priorityOrder ds = specPriority ds := by
  intro ds; induction ds with
  | nil => rfl
  | cons d ds ih =>
    cases d <;> simp_all [combine, Acc.new, Acc.run, Acc.step, specPriority,
      Decision.isDelegate]

/-! ## Security properties of the strategies -/

theorem any_isAllow_iff (ds : List Decision) : ds.any Decision.isAllow = true ↔ .allow ∈ ds := by
  simp [List.any_eq_true]

theorem firstDenyReason_none_iff : ∀ ds : List Decision,
    firstDenyReason ds = none ↔ ∀ d ∈ ds, d.isDeny = false := by
  intro ds; induction ds with
  | nil => simp [firstDenyReason]
  | cons d ds ih => cases d <;> simp [firstDenyReason, ih, Decision.isDeny]

theorem denyReasons_nil_iff : ∀ ds : List Decision,
    denyReasons ds = [] ↔ ∀ d ∈ ds, d.isDeny = false := by
  intro ds; induction ds with
  | nil => simp [denyReasons]
  | cons d ds ih => cases d <;> simp [denyReasons, ih, Decision.isDeny]

/-- **DenyOverrides allows exactly when some engine allows and none denies.** -/
theorem denyOverrides_allow_iff (ds : List Decision) :
    combine .denyOverrides ds = .allow ↔ .allow ∈ ds ∧ ∀ d ∈ ds, d.isDeny = false := by
  rw [combine_denyOverrides, specDenyOverrides, ← firstDenyReason_none_iff, ← any_isAllow_iff]
  cases firstDenyReason ds <;> simp [allDelegated]

/-- **DenyOverrides denies whenever any engine denies.** -/
theorem denyOverrides_deny_of_mem (ds : List Decision) (r : String) (h : .deny r ∈ ds) :
    (combine .denyOverrides ds).isDeny = true := by
  rw [combine_denyOverrides, specDenyOverrides]
  cases hf : firstDenyReason ds with
  | some _ => rfl
  | none =>
    have := (firstDenyReason_none_iff ds).1 hf _ h
    simp [Decision.isDeny] at this

/-- **AllowIfAll allows exactly when some engine allows and none denies** — the
same predicate as DenyOverrides. Delegating engines are *ignored*, so this is
"all non-delegating engines allow", as the Rust doc comment says; it is *not*
"every engine allows" (see `allowIfAll_ignores_delegate`). -/
theorem allowIfAll_allow_iff (ds : List Decision) :
    combine .allowIfAll ds = .allow ↔ .allow ∈ ds ∧ ∀ d ∈ ds, d.isDeny = false := by
  rw [combine_allowIfAll, specAllowIfAll, ← any_isAllow_iff, ← denyReasons_nil_iff]
  cases h : denyReasons ds <;> simp [allDelegated]

/-- AllowIfAll and DenyOverrides agree on the verdict kind (they differ only in
which deny reason they report). -/
theorem allowIfAll_kind_eq_denyOverrides (ds : List Decision) :
    (combine .allowIfAll ds).kind = (combine .denyOverrides ds).kind := by
  rw [combine_allowIfAll, combine_denyOverrides, specAllowIfAll, specDenyOverrides]
  cases h1 : denyReasons ds <;> cases h2 : firstDenyReason ds
  · simp [Decision.kind]
  · exfalso
    have := (denyReasons_nil_iff ds).1 h1
    have h3 : firstDenyReason ds = none := (firstDenyReason_none_iff ds).2 this
    simp_all
  · exfalso
    have := (firstDenyReason_none_iff ds).1 h2
    have h3 : denyReasons ds = [] := (denyReasons_nil_iff ds).2 this
    simp_all
  · simp [Decision.kind]

theorem allowIfAll_ignores_delegate :
    combine .allowIfAll [.allow, .delegate "no rule"] = .allow := by decide

/-- **AllowIfAny allows exactly when some engine allows.** -/
theorem allowIfAny_allow_iff (ds : List Decision) :
    combine .allowIfAny ds = .allow ↔ .allow ∈ ds := by
  rw [combine_allowIfAny, specAllowIfAny, ← any_isAllow_iff]
  by_cases h : ds.any Decision.isAllow = true
  · simp [h]
  · simp only [h, Bool.false_eq_true, ite_false, iff_false]
    intro hc
    cases hl : lastDeny ds with
    | none => simp [hl, allDelegated] at hc
    | some d =>
      have := lastDeny_isDeny ds d hl
      simp [hl] at hc; subst hc; simp [Decision.isDeny] at this

/-- **PriorityOrder allows exactly when the first non-delegating engine allows.** -/
theorem priority_allow_iff (ds : List Decision) :
    combine .priorityOrder ds = .allow ↔ ds.find? (fun d => !d.isDelegate) = some .allow := by
  rw [combine_priority, specPriority]
  cases ds.find? (fun d => !d.isDelegate) <;> simp [allDelegated]

/-- No strategy invents an Allow: a composed Allow needs some engine's Allow. -/
theorem combine_allow_needs_allow (s : Strategy) (ds : List Decision)
    (h : combine s ds = .allow) : .allow ∈ ds := by
  cases s with
  | allowIfAll => exact ((allowIfAll_allow_iff ds).1 h).1
  | allowIfAny => exact (allowIfAny_allow_iff ds).1 h
  | denyOverrides => exact ((denyOverrides_allow_iff ds).1 h).1
  | priorityOrder =>
    have := List.mem_of_find?_eq_some ((priority_allow_iff ds).1 h)
    exact this

/-- No composition of zero engines allows (deny-by-default at the combinator). -/
theorem combine_nil_not_allow (s : Strategy) : combine s [] ≠ .allow := by
  intro h; have := combine_allow_needs_allow s [] h; simp at this

theorem firstDenyReason_mem : ∀ (ds : List Decision) (r : String),
    firstDenyReason ds = some r → .deny r ∈ ds := by
  intro ds; induction ds with
  | nil => simp [firstDenyReason]
  | cons d ds ih =>
    intro r h
    cases d with
    | deny r' => simp [firstDenyReason] at h; simp [h]
    | allow => simp [firstDenyReason] at h; simp [ih r h]
    | delegate _ => simp [firstDenyReason] at h; simp [ih r h]

/-- DenyOverrides denies iff some engine denies. -/
theorem denyOverrides_isDeny_iff (ds : List Decision) :
    (combine .denyOverrides ds).isDeny = true ↔ ∃ r, .deny r ∈ ds := by
  constructor
  · intro h
    rw [combine_denyOverrides, specDenyOverrides] at h
    cases hf : firstDenyReason ds with
    | some r => exact ⟨r, firstDenyReason_mem ds r hf⟩
    | none =>
      simp only [hf] at h
      by_cases ha : ds.any Decision.isAllow = true <;>
        simp [ha, allDelegated, Decision.isDeny] at h
  · rintro ⟨r, hr⟩; exact denyOverrides_deny_of_mem ds r hr

/-- **Adding an engine never turns a DenyOverrides Deny into Allow.** -/
theorem denyOverrides_deny_stable (ds : List Decision) (d : Decision)
    (h : (combine .denyOverrides ds).isDeny = true) :
    (combine .denyOverrides (ds ++ [d])).isDeny = true ∧
    (combine .denyOverrides (d :: ds)).isDeny = true := by
  obtain ⟨r, hr⟩ := (denyOverrides_isDeny_iff ds).1 h
  exact ⟨denyOverrides_deny_of_mem _ r (by simp [hr]),
         denyOverrides_deny_of_mem _ r (by simp [hr])⟩

/-- DenyOverrides' verdict kind does not depend on engine order. -/
theorem denyOverrides_kind_perm (ds ds' : List Decision) (hp : ds.Perm ds') :
    (combine .denyOverrides ds).kind = (combine .denyOverrides ds').kind := by
  have hmem : ∀ x, x ∈ ds ↔ x ∈ ds' := fun x => hp.mem_iff
  have hdeny : (∀ d ∈ ds, d.isDeny = false) ↔ (∀ d ∈ ds', d.isDeny = false) := by
    constructor <;> intro h d hd
    · exact h d ((hmem d).2 hd)
    · exact h d ((hmem d).1 hd)
  rw [combine_denyOverrides, combine_denyOverrides, specDenyOverrides, specDenyOverrides]
  have hany : ds.any Decision.isAllow = ds'.any Decision.isAllow := by
    rw [Bool.eq_iff_iff, any_isAllow_iff, any_isAllow_iff]; exact hmem _
  cases h1 : firstDenyReason ds <;> cases h2 : firstDenyReason ds'
  · simp [hany]
  · exfalso
    have := (firstDenyReason_none_iff ds).1 h1
    have := (firstDenyReason_none_iff ds').2 (hdeny.1 this)
    simp_all
  · exfalso
    have := (firstDenyReason_none_iff ds').1 h2
    have := (firstDenyReason_none_iff ds).2 (hdeny.2 this)
    simp_all
  · rfl

/-! ## FallbackEngine -/

/-- `FallbackEngine::check_with_context`: the fallback is consulted only when
the primary delegates. -/
def fallback (primary secondary : Engine) : Engine :=
  fun sub act res ctx =>
    match primary sub act res ctx with
    | .delegate _ => secondary sub act res ctx
    | d => d

/-- `FallbackEngine` agrees with `PriorityOrder` over `[primary, fallback]`
except for the reason text of a double delegation. -/
theorem fallback_eq_priority (p f : Engine) (sub act res ctx) :
    (fallback p f sub act res ctx).kind =
      (composed .priorityOrder [p, f] sub act res ctx).kind := by
  simp only [fallback, composed, List.map, combine, Acc.new, Acc.run]
  cases p sub act res ctx <;> cases f sub act res ctx <;> rfl

end Typesec

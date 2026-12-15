import TypesecProofs.Decision

/-!
# ODRL

Model of `crates/typesec-odrl/src/constraint.rs` and `engine.rs`
(`scan_candidates`, `build_decision`) with `engine/index.rs` candidate
selection.

Numbers: the Rust code parses operands as `f64`; this model parses them as
integers (`parseInt`: optional sign, then ASCII digits). The two agree on the integer operands that ODRL
policies use in practice (`count`, limits); the model does not cover `NaN`,
`inf` or fractional operands. Dates are modelled as already-parsed integers.
-/

namespace Typesec.Odrl

inductive Operand where
  | purpose | dateTime | count
  | custom (name : String)
  deriving DecidableEq, Repr

inductive Op where
  | eq | neq | lt | lteq | gt | gteq | isPartOf
  deriving DecidableEq, Repr

structure Constraint where
  left : Operand
  op : Op
  right : String
  deriving Repr

/-- `ConstraintContext` (`now` already resolved to an integer timestamp). -/
structure CCtx where
  purpose : Option String := none
  now : Int := 0
  custom : List (String × String) := []

def digits : List Char → Nat → Option Nat
  | [], acc => some acc
  | c :: cs, acc => if c.isDigit then digits cs (acc * 10 + (c.toNat - '0'.toNat)) else none

/-- Integer parsing, structural so that concrete cases are kernel-decidable. -/
def parseInt (s : String) : Option Int :=
  match s.toList with
  | [] => none
  | ['-'] => none
  | ['+'] => none
  | '-' :: ds => (digits ds 0).map fun n => -(n : Int)
  | '+' :: ds => (digits ds 0).map Int.ofNat
  | ds => (digits ds 0).map Int.ofNat

def ordering (op : Op) {α} [LT α] [LE α] [DecidableRel (α := α) (· < ·)]
    [DecidableRel (α := α) (· ≤ ·)] (a b : α) : Bool :=
  match op with
  | .lt => decide (a < b) | .lteq => decide (a ≤ b)
  | .gt => decide (b < a) | .gteq => decide (b ≤ a)
  | _ => false

/-- `evaluate_string_op`: numeric when *both* sides parse, otherwise string. -/
def stringOp (op : Op) (actual expected : String) : Bool :=
  match op with
  | .eq => match (parseInt actual), (parseInt expected) with
    | some a, some b => a == b | _, _ => actual == expected
  | .neq => match (parseInt actual), (parseInt expected) with
    | some a, some b => a != b | _, _ => actual != expected
  | .isPartOf => (expected.splitOn ",").any fun v => v.trimAscii.toString == actual
  | op => match (parseInt actual), (parseInt expected) with
    | some a, some b => ordering op a b
    | _, _ => decide (actual < expected) && (op == .lt || op == .lteq) ||
              decide (actual = expected) && (op == .lteq || op == .gteq) ||
              decide (expected < actual) && (op == .gt || op == .gteq)

/-- `evaluate_known`: three-valued. `none` means the context cannot decide
the constraint (missing purpose / custom key, unparseable date, operator not
applicable to dates). -/
def evaluate (c : Constraint) (ctx : CCtx) : Option Bool :=
  match c.left with
  | .purpose => ctx.purpose.map (stringOp c.op · c.right)
  | .dateTime => match (parseInt c.right) with
    | none => none
    | some rhs => match c.op with
      | .isPartOf => none
      | .eq => some (ctx.now == rhs) | .neq => some (ctx.now != rhs)
      | op => some (ordering op ctx.now rhs)
  | .count => (ctx.custom.lookup "count").map (stringOp c.op · c.right)
  | .custom k => (ctx.custom.lookup k).map (stringOp c.op · c.right)

/-- Numeric operators compare numerically when both operands are numbers —
the regression fixed for `count lteq "5"` vs `"10"`. -/
theorem count_numeric :
    evaluate ⟨.count, .lteq, "5"⟩ { custom := [("count", "10")] } = some false := by
  decide

/-- `c'` carries at most the information in `c`: every attribute `c'` has, `c`
has with the same value (the clock is shared). -/
def CCtx.le (c' c : CCtx) : Prop :=
  c'.now = c.now ∧ (∀ p, c'.purpose = some p → c.purpose = some p) ∧
  ∀ k v, c'.custom.lookup k = some v → c.custom.lookup k = some v

/-- Removing information only ever turns a constraint's value into *unknown*. -/
theorem evaluate_le (x : Constraint) {c' c : CCtx} (h : c'.le c) :
    evaluate x c' = none ∨ evaluate x c' = evaluate x c := by
  obtain ⟨hn, hp, hk⟩ := h
  unfold evaluate
  cases x.left with
  | purpose =>
    cases hc : c'.purpose with
    | none => simp
    | some p => simp [hp p hc]
  | dateTime => right; simp [hn]
  | count =>
    cases hc : c'.custom.lookup "count" with
    | none => left; rfl
    | some v => right; simp only [hk _ v hc]
  | custom k =>
    show Option.map _ (c'.custom.lookup k) = none ∨
      Option.map _ (c'.custom.lookup k) = Option.map _ (c.custom.lookup k)
    cases hc : c'.custom.lookup k with
    | none => left; rfl
    | some v => right; rw [hk _ v hc]

inductive RuleType where
  | permission | prohibition | duty
  deriving DecidableEq, Repr

structure Rule where
  policyUid : String
  type : RuleType
  assignee : String
  /-- `none` is `RuleAction::Use` (the wildcard action). -/
  action : Option String
  /-- `CompiledTarget::matches` -/
  target : String → Bool
  constraints : List Constraint

/-- Candidate rules for (subject, action), in document order: `RuleCandidates`
merges the exact and wildcard indexes by ordinal, which is document order. -/
def candidates (rules : List Rule) (sub act : String) : List Rule :=
  rules.filter fun r => r.assignee == sub && (r.action.isNone || r.action == some act)

/-- A permission applies only if every constraint is *definitely* satisfied. -/
def permits (ctx : CCtx) (res : String) (r : Rule) : Bool :=
  r.target res && r.constraints.all (evaluate · ctx == some true)

/-- A prohibition applies unless some constraint is *definitely* false. -/
def prohibits (ctx : CCtx) (res : String) (r : Rule) : Bool :=
  r.target res && r.constraints.all (evaluate · ctx != some false)

/-- `scan_candidates` + `build_decision` (verdict only; the audit events are
not modelled). -/
def check (rules : List Rule) (sub act res : String) (ctx : CCtx) : Decision :=
  let cs := candidates rules sub act
  match cs.find? (fun r => r.type == .prohibition && prohibits ctx res r) with
  | some p => .deny s!"prohibited by policy '{p.policyUid}'"
  | none =>
    if cs.any (fun r => r.type == .permission && permits ctx res r) then .allow
    else .delegate "odrl: no matching ODRL rule"

def Matches (rules : List Rule) (sub act : String) (r : Rule) : Prop :=
  r ∈ rules ∧ r.assignee = sub ∧ (r.action = none ∨ r.action = some act)

def Prohibited (rules : List Rule) (sub act res : String) (ctx : CCtx) : Prop :=
  ∃ r, Matches rules sub act r ∧ r.type = .prohibition ∧ prohibits ctx res r = true

def Permitted (rules : List Rule) (sub act res : String) (ctx : CCtx) : Prop :=
  ∃ r, Matches rules sub act r ∧ r.type = .permission ∧ permits ctx res r = true

theorem mem_candidates {rules : List Rule} {sub act r} :
    r ∈ candidates rules sub act ↔ Matches rules sub act r := by
  simp [candidates, Matches, Option.isNone_iff_eq_none]

/-- **Prohibitions override.** The engine denies iff a prohibition applies. -/
theorem check_deny_iff (rules sub act res ctx) :
    (check rules sub act res ctx).isDeny = true ↔ Prohibited rules sub act res ctx := by
  unfold check Prohibited; dsimp only
  split
  · rename_i p hp
    have hm := mem_candidates.1 (List.mem_of_find?_eq_some hp)
    have ht := List.find?_some hp
    simp only [Bool.and_eq_true, beq_iff_eq] at ht
    simp only [Decision.isDeny, true_iff]
    exact ⟨p, hm, ht⟩
  · rename_i hn
    simp only [List.find?_eq_none, Bool.and_eq_true, beq_iff_eq, not_and] at hn
    constructor
    · intro h; split at h <;> simp [Decision.isDeny] at h
    · rintro ⟨r, hm, ht, hp⟩
      exact absurd hp (by simpa using hn r (mem_candidates.2 hm) ht)

/-- **ODRL allows iff a permission applies and no prohibition does.** -/
theorem check_allow_iff (rules sub act res ctx) :
    check rules sub act res ctx = .allow ↔
      Permitted rules sub act res ctx ∧ ¬ Prohibited rules sub act res ctx := by
  rw [← check_deny_iff]
  unfold check Permitted; dsimp only
  split
  · simp [Decision.isDeny]
  · simp only [Decision.isDeny]
    split
    · rename_i h
      obtain ⟨r, hr, ht⟩ := List.any_eq_true.1 h
      simp only [Bool.and_eq_true, beq_iff_eq] at ht
      simp only [true_iff]
      exact ⟨⟨r, mem_candidates.1 hr, ht⟩, by simp⟩
    · rename_i h
      simp only [List.any_eq_true, not_exists, not_and, Bool.and_eq_true, beq_iff_eq] at h
      simp only [reduceCtorEq, false_iff, not_and]
      rintro ⟨r, hm, ht, hp⟩
      exact absurd hp (by simpa using h r (mem_candidates.2 hm) ht)

/-- Duties never influence the decision ("explicit documented no-op"). -/
theorem check_ignores_duty (rules sub act res ctx) (d : Rule) (hd : d.type = .duty) :
    check (rules ++ [d]) sub act res ctx = check rules sub act res ctx := by
  unfold check candidates; dsimp only
  simp [List.filter_append, List.find?_append, hd]

/-- No rules for the subject: the engine delegates (it never invents a verdict). -/
theorem check_nil (sub act res ctx) :
    check [] sub act res ctx = .delegate "odrl: no matching ODRL rule" := rfl

/-! ## Withholding context never weakens a prohibition

The fix for the review finding: constraints are three-valued, unknown counts
as *satisfied* for prohibitions and *unsatisfied* for permissions. The engine
is then antitone in context information: with less information it never
allows more. -/

theorem prohibits_antitone {c' c : CCtx} (h : c'.le c) (res) (r : Rule)
    (hp : prohibits c res r = true) : prohibits c' res r = true := by
  simp only [prohibits, Bool.and_eq_true, List.all_eq_true, bne_iff_ne, ne_eq] at hp ⊢
  refine ⟨hp.1, fun x hx => ?_⟩
  rcases evaluate_le x h with he | he <;> rw [he]
  · simp
  · exact hp.2 x hx

theorem permits_monotone {c' c : CCtx} (h : c'.le c) (res) (r : Rule)
    (hp : permits c' res r = true) : permits c res r = true := by
  simp only [permits, Bool.and_eq_true, List.all_eq_true, beq_iff_eq] at hp ⊢
  refine ⟨hp.1, fun x hx => ?_⟩
  rcases evaluate_le x h with he | he
  · have := hp.2 x hx; rw [he] at this; cases this
  · rw [← he]; exact hp.2 x hx

/-- **A Deny survives withholding context.** -/
theorem check_deny_antitone (rules sub act res) {c' c : CCtx} (h : c'.le c)
    (hd : (check rules sub act res c).isDeny = true) :
    (check rules sub act res c').isDeny = true := by
  rw [check_deny_iff] at hd ⊢
  obtain ⟨r, hm, ht, hp⟩ := hd
  exact ⟨r, hm, ht, prohibits_antitone h res r hp⟩

/-- **Withholding context never turns a non-Allow into an Allow.** -/
theorem check_allow_monotone (rules sub act res) {c' c : CCtx} (h : c'.le c)
    (ha : check rules sub act res c' = .allow) : check rules sub act res c = .allow := by
  rw [check_allow_iff] at ha ⊢
  obtain ⟨⟨r, hm, ht, hp⟩, hn⟩ := ha
  refine ⟨⟨r, hm, ht, permits_monotone h res r hp⟩, fun ⟨q, hqm, hqt, hqp⟩ => hn ?_⟩
  exact ⟨q, hqm, hqt, prohibits_antitone h res q hqp⟩

/-- Read is permitted, but prohibited for marketing purposes. -/
def marketingDoc : List Rule :=
  [ ⟨"p1", .permission, "alice", some "read", fun _ => true, []⟩,
    ⟨"p2", .prohibition, "alice", some "read", fun _ => true,
      [⟨.purpose, .eq, "marketing"⟩]⟩ ]

theorem marketing_denied :
    (check marketingDoc "alice" "read" "doc" { purpose := some "marketing" }).isDeny = true := by
  decide

/-- The former bypass: omitting the purpose no longer escapes the prohibition. -/
theorem marketing_omission_denied :
    (check marketingDoc "alice" "read" "doc" {}).isDeny = true := by decide

/-- A context that decides the constraint false lifts the prohibition. -/
theorem marketing_other_purpose_allowed :
    check marketingDoc "alice" "read" "doc" { purpose := some "analytics" } = .allow := by decide

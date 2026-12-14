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

/-- `evaluate`. A missing purpose or custom key, or an unparseable date, makes
the constraint **false**. -/
def evaluate (c : Constraint) (ctx : CCtx) : Bool :=
  match c.left with
  | .purpose => match ctx.purpose with
    | some p => stringOp c.op p c.right
    | none => false
  | .dateTime => match (parseInt c.right) with
    | none => false
    | some rhs => match c.op with
      | .isPartOf => false
      | .eq => ctx.now == rhs | .neq => ctx.now != rhs
      | op => ordering op ctx.now rhs
  | .count => match ctx.custom.lookup "count" with
    | some v => stringOp c.op v c.right | none => false
  | .custom k => match ctx.custom.lookup k with
    | some v => stringOp c.op v c.right | none => false

/-- Numeric operators compare numerically when both operands are numbers —
the regression fixed for `count lteq "5"` vs `"10"`. -/
theorem count_numeric : evaluate ⟨.count, .lteq, "5"⟩ { custom := [("count", "10")] } = false := by
  decide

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

def applicable (ctx : CCtx) (res : String) (r : Rule) : Bool :=
  r.target res && r.constraints.all (evaluate · ctx)

/-- `scan_candidates` + `build_decision` (verdict only; the audit events are
not modelled). -/
def check (rules : List Rule) (sub act res : String) (ctx : CCtx) : Decision :=
  let cs := (candidates rules sub act).filter (applicable ctx res)
  match cs.find? (·.type == .prohibition) with
  | some p => .deny s!"prohibited by policy '{p.policyUid}'"
  | none =>
    if cs.any (·.type == .permission) then .allow
    else .delegate "odrl: no matching ODRL rule"

def Applies (rules : List Rule) (sub act res : String) (ctx : CCtx) (t : RuleType) : Prop :=
  ∃ r ∈ rules, r.type = t ∧ r.assignee = sub ∧ (r.action = none ∨ r.action = some act) ∧
    applicable ctx res r = true

theorem mem_cs {rules : List Rule} {sub act res ctx r} :
    r ∈ (candidates rules sub act).filter (applicable ctx res) ↔
      r ∈ rules ∧ r.assignee = sub ∧ (r.action = none ∨ r.action = some act) ∧
        applicable ctx res r = true := by
  simp [candidates, Option.isNone_iff_eq_none]
  intro _
  exact ⟨fun ⟨a, b, c⟩ => ⟨b, c, a⟩, fun ⟨a, b, c⟩ => ⟨c, a, b⟩⟩

/-- **Prohibitions override.** The engine denies iff an applicable
prohibition exists. -/
theorem check_deny_iff (rules sub act res ctx) :
    (check rules sub act res ctx).isDeny = true ↔ Applies rules sub act res ctx .prohibition := by
  unfold check Applies; dsimp only
  split
  · rename_i p hp
    have hm := List.mem_of_find?_eq_some hp
    have ht := List.find?_some hp
    simp only [beq_iff_eq] at ht
    rw [mem_cs] at hm
    simp only [Decision.isDeny, true_iff]
    exact ⟨p, hm.1, ht, hm.2⟩
  · rename_i hn
    simp only [List.find?_eq_none, beq_iff_eq] at hn
    constructor
    · intro h; split at h <;> simp [Decision.isDeny] at h
    · rintro ⟨r, hr, ht, rest⟩
      exact absurd ht (hn r (mem_cs.2 ⟨hr, rest⟩))

/-- **ODRL allows iff an applicable permission exists and no applicable
prohibition does.** -/
theorem check_allow_iff (rules sub act res ctx) :
    check rules sub act res ctx = .allow ↔
      Applies rules sub act res ctx .permission ∧ ¬ Applies rules sub act res ctx .prohibition := by
  rw [← check_deny_iff]
  unfold check Applies; dsimp only
  split
  · simp [Decision.isDeny]
  · simp only [Decision.isDeny]
    split
    · rename_i h
      obtain ⟨r, hr, ht⟩ := List.any_eq_true.1 h
      simp only [beq_iff_eq] at ht
      rw [mem_cs] at hr
      simp only [true_iff]
      exact ⟨⟨r, hr.1, ht, hr.2⟩, by simp⟩
    · rename_i h
      simp only [List.any_eq_true, not_exists, not_and, beq_iff_eq] at h
      simp only [reduceCtorEq, false_iff, not_and]
      rintro ⟨r, hr, ht, rest⟩
      exact absurd ht (h r (mem_cs.2 ⟨hr, rest⟩))

/-- Duties never influence the decision ("explicit documented no-op"). -/
theorem check_ignores_duty (rules sub act res ctx) (d : Rule) (hd : d.type = .duty) :
    check (rules ++ [d]) sub act res ctx = check rules sub act res ctx := by
  unfold check candidates; dsimp only
  simp [List.filter_append, List.find?_append, hd]

/-- No rules for the subject: the engine delegates (it never invents a verdict). -/
theorem check_nil (sub act res ctx) : check [] sub act res ctx = .delegate "odrl: no matching ODRL rule" := rfl

/-! ## Finding: missing context disables prohibitions

`evaluate` returns `false` for a missing purpose / custom key (the debug log
says "failing closed"). That is fail-closed for a *permission*, but for a
*prohibition* it means "the prohibition does not apply". So withholding a
context attribute can turn a Deny into an Allow. -/

/-- Read is permitted, but prohibited for marketing purposes. -/
def marketingDoc : List Rule :=
  [ ⟨"p1", .permission, "alice", some "read", fun _ => true, []⟩,
    ⟨"p2", .prohibition, "alice", some "read", fun _ => true,
      [⟨.purpose, .eq, "marketing"⟩]⟩ ]

theorem marketing_denied :
    (check marketingDoc "alice" "read" "doc" { purpose := some "marketing" }).isDeny = true := by
  decide

/-- The same caller, simply not stating a purpose, is allowed. -/
theorem marketing_bypass_by_omission :
    check marketingDoc "alice" "read" "doc" {} = .allow := by decide

/-- The ODRL engine is **not monotone in context information**: removing an
attribute from the request context can turn a Deny into an Allow. -/
theorem odrl_not_antitone_in_context :
    ∃ (rules : List Rule) (sub act res : String) (c c' : CCtx),
      (check rules sub act res c).isDeny = true ∧ check rules sub act res c' = .allow ∧
      c'.purpose = none ∧ c'.custom = [] := by
  exact ⟨_, _, _, _, _, {}, marketing_denied, marketing_bypass_by_omission, rfl, rfl⟩

/-- The same holds for `neq` prohibitions on a custom key: "deny unless
region = EU" is bypassed by not sending `region`. -/
def regionDoc : List Rule :=
  [ ⟨"p1", .permission, "alice", none, fun _ => true, []⟩,
    ⟨"p2", .prohibition, "alice", none, fun _ => true, [⟨.custom "region", .neq, "EU"⟩]⟩ ]

theorem region_denied :
    (check regionDoc "alice" "export" "db" { custom := [("region", "US")] }).isDeny = true := by
  decide

theorem region_bypass_by_omission : check regionDoc "alice" "export" "db" {} = .allow := by
  decide

end Typesec.Odrl

/-!
# Policy decisions

Model of `typesec_core::policy::PolicyResult` and the `PolicyEngine` contract
(`crates/typesec-core/src/policy/result.rs`, `policy.rs`).

Reasons are kept as opaque strings: no theorem depends on their text, but the
model keeps them so the combinators below choose *which* reason exactly as the
Rust code does (first deny, last deny, joined reasons).
-/

namespace Typesec

/-- `PolicyResult`: `Allow | Deny(String) | Delegate(DelegationReason)`. -/
inductive Decision where
  | allow
  | deny (reason : String)
  | delegate (reason : String)
  deriving DecidableEq, Repr, Inhabited

namespace Decision

def isAllow : Decision → Bool
  | allow => true
  | _ => false

def isDeny : Decision → Bool
  | deny _ => true
  | _ => false

def isDelegate : Decision → Bool
  | delegate _ => true
  | _ => false

/-- The reason-free shape of a decision, used where only the verdict matters. -/
inductive Kind where
  | allow | deny | delegate
  deriving DecidableEq, Repr

def kind : Decision → Kind
  | allow => .allow
  | deny _ => .deny
  | delegate _ => .delegate

@[simp] theorem isAllow_iff (d : Decision) : d.isAllow = true ↔ d = allow := by
  cases d <;> simp [isAllow]

@[simp] theorem kind_allow_iff (d : Decision) : d.kind = .allow ↔ d = allow := by
  cases d <;> simp [kind]

@[simp] theorem kind_deny_iff (d : Decision) : d.kind = .deny ↔ d.isDeny = true := by
  cases d <;> simp [kind, isDeny]

@[simp] theorem kind_delegate_iff (d : Decision) :
    d.kind = .delegate ↔ d.isDelegate = true := by
  cases d <;> simp [kind, isDelegate]

end Decision

/-- Subjects, actions and resources are strings in the Rust API
(`SubjectId`, `&str`, `ResourceId`). -/
abbrev Subject := String
abbrev Action := String
abbrev ResourceId := String

/-- A request context. Its contents are opaque to every engine except ODRL,
which models its own view of it. -/
structure Ctx where
  purpose : Option String := none
  custom : List (String × String) := []
  deriving DecidableEq, Repr, Inhabited

/-- `PolicyEngine::check_with_context`, as a pure function. The Rust trait is
`&self`, synchronous or async; every engine in the workspace is
deterministic given its loaded policy, which is what this models. -/
abbrev Engine := Subject → Action → ResourceId → Ctx → Decision

end Typesec

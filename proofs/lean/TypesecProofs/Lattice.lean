import TypesecProofs.Decision

/-!
# Permission lattice

Model of `crates/typesec-core/src/permissions.rs` and `lattice.rs`.

The Rust `lattice!` macro lists `Implies` edges *explicitly*; nothing derives
the transitive closure. Two things therefore have to be checked about the
table, and both are proved here by exhaustive computation over the thirteen
sealed permissions:

* it is a strict partial order (irreflexive, transitive, so also acyclic and
  antisymmetric). Transitivity is what makes `Capability::coerce` compositional:
  a chain of two coercions is always available as one;
* `LatticeEngine` consults only the *direct* table (`implied_by`), so its
  promotion is complete for the transitive closure only because the table is
  transitively closed.
-/

namespace Typesec

/-- The sealed `Permission` markers. The trait is sealed, so this list is
exhaustive (guarded by the trybuild test `cannot_impl_permission`). -/
inductive Perm where
  | read | write | delete | execute | delegate
  | readInternal | readSensitive | readSecret | writeSensitive | declassify
  | aiInfer | aiTrain | aiExfiltrate
  deriving DecidableEq, Repr

namespace Perm

def all : List Perm :=
  [read, write, delete, execute, delegate, readInternal, readSensitive, readSecret,
   writeSensitive, declassify, aiInfer, aiTrain, aiExfiltrate]

theorem mem_all (p : Perm) : p ∈ all := by cases p <;> decide

/-- Quantifiers over the finite, sealed permission set are decidable, which is
what lets every table property below be checked by `decide`. -/
instance decForall {P : Perm → Prop} [DecidablePred P] : Decidable (∀ p, P p) :=
  decidable_of_iff (∀ p ∈ all, P p) ⟨fun h p => h p (mem_all p), fun h p _ => h p⟩

/-- `Permission::name()` -/
def name : Perm → String
  | read => "read" | write => "write" | delete => "delete" | execute => "execute"
  | delegate => "delegate" | readInternal => "read_internal"
  | readSensitive => "read_sensitive" | readSecret => "read_secret"
  | writeSensitive => "write_sensitive"
  | declassify => "declassify" | aiInfer => "ai:infer" | aiTrain => "ai:train"
  | aiExfiltrate => "ai:exfiltrate"

/-- Permission names are distinct, so a policy string identifies at most one
permission and `implied_by(name)` is unambiguous. -/
theorem name_injective : ∀ p q : Perm, p.name = q.name → p = q := by
  decide

/-- The `lattice!` table, verbatim and in order: `(higher, lower)`. -/
def edges : List (Perm × Perm) :=
  [(write, read), (delete, read), (delegate, read), (readInternal, read),
   (readSensitive, readInternal), (readSensitive, read),
   (readSecret, readSensitive), (readSecret, readInternal), (readSecret, read),
   (writeSensitive, write), (writeSensitive, readSensitive),
   (writeSensitive, readInternal), (writeSensitive, read),
   (declassify, readSensitive), (declassify, readInternal), (declassify, read),
   (aiTrain, aiInfer), (aiTrain, read),
   (aiExfiltrate, aiInfer), (aiExfiltrate, read)]

/-- `P: Implies<Q>` — an impl exists for the pair. -/
def implies (p q : Perm) : Bool := edges.contains (p, q)

/-- `p` is at least as strong as `q`: equal, or `p: Implies<q>`. -/
def atLeast (p q : Perm) : Bool := p == q || implies p q

theorem implies_irrefl : ∀ p : Perm, implies p p = false := by decide

theorem implies_trans : ∀ p q r : Perm,
    implies p q = true → implies q r = true → implies p r = true := by decide

theorem implies_asymm : ∀ p q : Perm, implies p q = true → implies q p = false := by decide

theorem atLeast_refl (p : Perm) : atLeast p p = true := by cases p <;> decide

theorem atLeast_trans : ∀ p q r : Perm,
    atLeast p q = true → atLeast q r = true → atLeast p r = true := by decide

theorem atLeast_antisymm : ∀ p q : Perm, atLeast p q = true → atLeast q p = true → p = q := by
  decide

/-- Reading is the bottom of the read hierarchy: every permission other than
`execute` and `ai:infer` implies `read`. -/
theorem implies_read : ∀ p : Perm,
    p ≠ read → p ≠ execute → p ≠ aiInfer → implies p read = true := by decide

/-- `execute` is isolated: it neither implies nor is implied by anything. A
capability to run a tool never doubles as a read capability. -/
theorem execute_isolated : ∀ p : Perm, implies execute p = false ∧ implies p execute = false := by
  decide

/-- The only permissions at or above `read_sensitive` (the authority that
reveals `Sensitive` `SecureValue`s). -/
theorem atLeast_readSensitive_iff : ∀ p : Perm,
    atLeast p readSensitive = true ↔
      p = readSensitive ∨ p = readSecret ∨ p = writeSensitive ∨ p = declassify := by
  decide

/-- Nothing implies `read_secret`, the only authority that reveals `Secret`
values: no existing grant (`write_sensitive`, `declassify`, …) reaches it. -/
theorem atLeast_readSecret_iff : ∀ p : Perm, atLeast p readSecret = true ↔ p = readSecret := by
  decide

/-- AI permissions never reach sensitive data: training and exfiltration
permissions imply plain `read` but not `read_internal` or `read_sensitive`. -/
theorem ai_not_sensitive : ∀ p ∈ [aiInfer, aiTrain, aiExfiltrate],
    implies p readInternal = false ∧ implies p readSensitive = false := by decide

/-- `implied_by(lower)`: the direct predecessors, in table order. -/
def impliedBy (q : Perm) : List Perm := (edges.filter fun e => e.2 == q).map Prod.fst

theorem mem_impliedBy (p q : Perm) : p ∈ impliedBy q ↔ implies p q = true := by
  revert p q; decide

end Perm

/-! ## LatticeEngine -/

/-- Action strings that name a permission. Any other action string has no
lattice predecessors (`implied_by` returns nothing). -/
def Perm.ofName? (a : Action) : Option Perm := Perm.all.find? fun p => p.name == a

/-- `LatticeEngine::check_with_context`: ask the inner engine; on a non-Allow,
try every direct higher permission and allow if any is allowed; otherwise
return the inner engine's original verdict. -/
def latticeEngine (inner : Engine) : Engine :=
  fun sub act res ctx =>
    match inner sub act res ctx with
    | .allow => .allow
    | original =>
      let highers := match Perm.ofName? act with
        | some q => Perm.impliedBy q
        | none => []
      if highers.any (fun h => inner sub h.name res ctx == .allow) then .allow else original

/-- **Soundness and completeness of lattice promotion.** For an action naming
permission `q`, the lattice engine allows exactly when the inner engine allows
some permission at least as strong as `q` — including indirect implications,
because the table is transitively closed. -/
theorem latticeEngine_allow_iff (inner : Engine) (sub res ctx) (q : Perm) :
    latticeEngine inner sub q.name res ctx = .allow ↔
      ∃ p, Perm.atLeast p q = true ∧ inner sub p.name res ctx = .allow := by
  have hname : Perm.ofName? q.name = some q := by cases q <;> rfl
  simp only [latticeEngine, hname]
  constructor
  · intro h
    split at h
    · exact ⟨q, Perm.atLeast_refl q, by assumption⟩
    · split at h
      · rename_i hany
        obtain ⟨p, hp, hpa⟩ := List.any_eq_true.1 hany
        refine ⟨p, ?_, by simpa using hpa⟩
        simp [Perm.atLeast, (Perm.mem_impliedBy p q).1 hp]
      · rename_i hne _; exact absurd h hne
  · rintro ⟨p, hpq, hp⟩
    split
    · rfl
    · rename_i d hd
      by_cases heq : p = q
      · subst heq; exact absurd hp hd
      · have himp : Perm.implies p q = true := by
          simpa [Perm.atLeast, heq] using hpq
        have : (Perm.impliedBy q).any (fun h => inner sub h.name res ctx == .allow) = true :=
          List.any_eq_true.2 ⟨p, (Perm.mem_impliedBy p q).2 himp, by simp [hp]⟩
        simp [this]

/-- The lattice never promotes an action that does not name a permission. -/
theorem latticeEngine_unknown (inner : Engine) (sub act res ctx)
    (h : Perm.ofName? act = none) : latticeEngine inner sub act res ctx = inner sub act res ctx := by
  simp only [latticeEngine, h]
  split <;> simp_all

end Typesec

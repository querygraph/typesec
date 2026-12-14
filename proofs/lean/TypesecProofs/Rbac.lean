import TypesecProofs.Decision

/-!
# RBAC

Model of `crates/typesec-rbac/src/model.rs` (`walk_inheritance`),
`engine/flatten.rs` and `engine.rs` (`CompiledGrants`, `RbacEngine::check`).

Glob matching is delegated to the `glob` crate in Rust; here it is an
abstract parameter `glob : String → String → Bool` (pattern, value), with the
one property the engine relies on: `"*"` matches everything
(`GlobPattern::Any`).
-/

namespace Typesec.Rbac

structure Role where
  name : String
  permissions : List String
  resources : List String
  inherits : List String

structure Assignment where
  subject : String
  roles : List String

structure Policy where
  roles : List Role
  assignments : List Assignment

/-- `policy.roles.iter().find(|r| r.name == role_name)` -/
def Policy.lookup (P : Policy) (n : String) : Option Role := P.roles.find? (·.name == n)

/-- Declarative inheritance: `b` is reachable from `a` through `inherits`
(reflexively), resolving names the same way the walker does. -/
inductive Reaches (P : Policy) : String → String → Prop where
  | refl (n) : Reaches P n n
  | step {a b c} (r : Role) : P.lookup a = some r → b ∈ r.inherits → Reaches P b c → Reaches P a c

/-- `walk_inheritance_inner`, faithfully: the `path` set detects cycles, the
`visited` set prunes revisits, unknown names are skipped. Visited roles are
returned in visit order. `fuel` bounds recursion depth (the Rust recursion is
bounded by the number of distinct role names, since a name on `path` is never
re-entered). Running out of fuel is reported as an error, i.e. fails closed. -/
def walk (P : Policy) : Nat → String → List String → List String → List Role →
    Except String (List String × List Role)
  | 0, _, _, _, _ => .error "inheritance too deep"
  | fuel + 1, n, visited, path, acc =>
    if n ∈ path then .error s!"circular inheritance detected for role '{n}'"
    else if n ∈ visited then .ok (visited, acc)
    else match P.lookup n with
      | none => .ok (n :: visited, acc)
      | some r =>
        let rec go : List String → List String → List Role → Except String (List String × List Role)
          | [], v, a => .ok (v, a)
          | p :: ps, v, a =>
            match walk P fuel p v (n :: path) a with
            | .ok (v', a') => go ps v' a'
            | .error e => .error e
        go r.inherits (n :: visited) (acc ++ [r])

/-- **Walker soundness.** Every role the walker visits from `start` is
reachable from `start` through inheritance — so flattening a role never picks
up permissions from an unrelated role. -/
theorem walk_sound (P : Policy) : ∀ fuel n visited path acc v' acc',
    walk P fuel n visited path acc = .ok (v', acc') →
    ∀ r ∈ acc', r ∈ acc ∨ ∃ m, Reaches P n m ∧ P.lookup m = some r := by
  intro fuel
  induction fuel with
  | zero => intro n visited path acc v' acc' h; simp [walk] at h
  | succ fuel ih =>
    intro n visited path acc v' acc' h r hr
    unfold walk at h
    split at h
    · cases h
    split at h
    · cases h; exact .inl hr
    split at h
    · cases h; exact .inl hr
    rename_i rn hrn
    -- invariant for the inner loop over parents
    have go_sound : ∀ (ps : List String), (∀ p ∈ ps, p ∈ rn.inherits) →
        ∀ v a v2 a2, walk.go P fuel n path ps v a = .ok (v2, a2) →
        ∀ x ∈ a2, x ∈ a ∨ ∃ m, Reaches P n m ∧ P.lookup m = some x := by
      intro ps
      induction ps with
      | nil => intro _ v a v2 a2 h x hx; simp [walk.go] at h; obtain ⟨-, rfl⟩ := h; exact .inl hx
      | cons p ps ihp =>
        intro hps v a v2 a2 h x hx
        simp only [walk.go] at h
        split at h
        · rename_i v1 a1 hw
          rcases ihp (fun q hq => hps q (List.mem_cons_of_mem _ hq)) v1 a1 v2 a2 h x hx with h1 | h1
          · rcases ih p v (n :: path) a v1 a1 hw x h1 with h2 | ⟨m, hm, hl⟩
            · exact .inl h2
            · exact .inr ⟨m, .step rn hrn (hps p (List.mem_cons_self ..)) hm, hl⟩
          · exact .inr h1
        · cases h
    rcases go_sound rn.inherits (fun _ h => h) _ _ _ _ h r hr with h1 | h1
    · simp at h1
      rcases h1 with h1 | h1
      · exact .inl h1
      · subst h1; exact .inr ⟨n, .refl n, hrn⟩
    · exact .inr h1

/-- A flattened grant: one permission over the role's resource patterns. -/
structure Grant where
  permission : String
  patterns : List String

/-- `flatten_role`: every permission of every visited role, with that role's
resources. (Rust ignores the walker's error here because `validate` has
already rejected cycles; this model returns no grants on error.) -/
def flatten (P : Policy) (fuel : Nat) (n : String) : List Grant :=
  match walk P fuel n [] [] [] with
  | .ok (_, roles) => roles.flatMap fun r => r.permissions.map fun p => ⟨p, r.resources⟩
  | .error _ => []

theorem flatten_sound (P : Policy) (fuel n) (g : Grant) (hg : g ∈ flatten P fuel n) :
    ∃ m r, Reaches P n m ∧ P.lookup m = some r ∧ g.permission ∈ r.permissions ∧
      g.patterns = r.resources := by
  unfold flatten at hg
  split at hg
  · rename_i v roles hw
    simp only [List.mem_flatMap, List.mem_map] at hg
    obtain ⟨r, hr, p, hp, rfl⟩ := hg
    rcases walk_sound P fuel n [] [] [] v roles hw r hr with h | ⟨m, hm, hl⟩
    · simp at h
    · exact ⟨m, r, hm, hl, hp, rfl⟩
  · simp at hg

/-! ## CompiledGrants -/

/-- `CompiledGrants`: one entry per permission, patterns merged. -/
abbrev Compiled := List Grant

/-- `CompiledGrants::insert`: merge into the entry with the same permission, or
append a new entry. -/
def insert : Compiled → String → List String → Compiled
  | [], perm, pats => [⟨perm, pats⟩]
  | g :: gs, perm, pats =>
    if g.permission = perm then ⟨g.permission, g.patterns ++ pats⟩ :: gs
    else g :: insert gs perm pats

/-- `CompiledGrants::allows` (linear-search branch). -/
def allows (glob : String → String → Bool) (gs : Compiled) (act res : String) : Bool :=
  match gs.find? (·.permission == act) with
  | some g => g.patterns.any (glob · res)
  | none => false

/-- Distinct permission keys — the invariant that makes "the" entry for a key
well defined, so `find` and `binary_search_by` (on the sorted vector) return
the same entry. -/
def Keyed (gs : Compiled) : Prop := (gs.map (·.permission)).Nodup

theorem insert_keys (gs : Compiled) (perm pats) :
    (insert gs perm pats).map (·.permission) =
      if perm ∈ gs.map (·.permission) then gs.map (·.permission)
      else gs.map (·.permission) ++ [perm] := by
  induction gs with
  | nil => simp [insert]
  | cons g gs ih =>
    by_cases h : g.permission = perm
    · simp [insert, h]
    · simp only [insert, h, ite_false, List.map_cons, ih, List.mem_cons]
      have : ¬ perm = g.permission := fun e => h e.symm
      by_cases hm : perm ∈ gs.map (·.permission) <;> simp [hm, this]

theorem insert_keyed (gs : Compiled) (perm pats) (h : Keyed gs) : Keyed (insert gs perm pats) := by
  unfold Keyed at *
  rw [insert_keys]
  split
  · exact h
  · rename_i hm
    exact List.nodup_append.2 ⟨h, by simp, by
      simp only [List.mem_singleton]
      intro x hx e he hxe; apply hm; rw [← he, ← hxe]; exact hx⟩

/-- **Merging is exact.** After inserting `perm ↦ pats`, a request is allowed
iff it was allowed before or it is for `perm` and some new pattern matches. -/
theorem allows_nil (glob act res) : allows glob [] act res = false := rfl

theorem allows_cons (glob) (g : Grant) (gs : Compiled) (act res) :
    allows glob (g :: gs) act res =
      if g.permission = act then g.patterns.any (glob · res) else allows glob gs act res := by
  by_cases h : g.permission = act
  · simp [allows, List.find?, h]
  · have hb : (g.permission == act) = false := by simp [h]
    simp [allows, List.find?, hb, h]

theorem allows_insert (glob) (gs : Compiled) (perm pats act res) :
    allows glob (insert gs perm pats) act res =
      (allows glob gs act res || (act == perm && pats.any (glob · res))) := by
  induction gs with
  | nil =>
    simp only [insert, allows_cons, allows_nil]
    by_cases h : perm = act
    · subst h; simp
    · simp [h, Ne.symm h]
  | cons g gs ih =>
    by_cases hg : g.permission = perm
    · subst hg
      simp only [insert, ite_true, allows_cons]
      by_cases ha : g.permission = act
      · subst ha; simp [List.any_append]
      · simp [ha, Ne.symm ha]
    · simp only [insert, hg, ite_false, allows_cons, ih]
      by_cases ha : g.permission = act
      · subst ha; simp; intro e; exact absurd e hg
      · simp [ha]

/-! ## RbacEngine::check -/

/-- The grants a subject receives: from every assignment naming it exactly, or
whose subject pattern (one containing `*`, `?` or `[`) glob-matches it. -/
def subjectGrants (glob : String → String → Bool) (P : Policy) (fuel : Nat) (sub : String) :
    List Grant :=
  (P.assignments.filter fun a => a.subject == sub ||
      ((a.subject.toList.any fun c => c == '*' || c == '?' || c == '[') && glob a.subject sub)).flatMap
    fun a => a.roles.flatMap (flatten P fuel)

/-- `RbacEngine::check`: Allow iff some received grant for `act` has a pattern
matching `res`; otherwise Deny. RBAC never delegates. -/
def check (glob : String → String → Bool) (P : Policy) (fuel : Nat) : Engine :=
  fun sub act res _ =>
    if (subjectGrants glob P fuel sub).any (fun g => g.permission == act && g.patterns.any (glob · res))
    then .allow
    else .deny s!"no rule grants '{sub}' permission '{act}' on '{res}'"

theorem check_never_delegates (glob P fuel sub act res ctx) :
    (check glob P fuel sub act res ctx).isDelegate = false := by
  unfold check; split <;> rfl

/-- **RBAC soundness.** An Allow is always explained by an assignment covering
the subject, an assigned role, an inherited role reachable from it that lists
the action as a permission, and one of that role's resource patterns matching
the resource. -/
theorem check_allow_sound (glob P fuel sub act res ctx)
    (h : check glob P fuel sub act res ctx = .allow) :
    ∃ a ∈ P.assignments, ∃ n ∈ a.roles, ∃ m r, Reaches P n m ∧ P.lookup m = some r ∧
      act ∈ r.permissions ∧ ∃ pat ∈ r.resources, glob pat res = true := by
  unfold check at h
  split at h
  · rename_i hany
    obtain ⟨g, hg, hgm⟩ := List.any_eq_true.1 hany
    simp only [subjectGrants, List.mem_flatMap, List.mem_filter] at hg
    obtain ⟨a, ⟨ha, -⟩, n, hn, hgf⟩ := hg
    obtain ⟨m, r, hm, hl, hp, hpat⟩ := flatten_sound P fuel n g hgf
    simp only [Bool.and_eq_true, beq_iff_eq, List.any_eq_true] at hgm
    obtain ⟨rfl, pat, hpat', hgl⟩ := hgm
    exact ⟨a, ha, n, hn, m, r, hm, hl, hp, pat, hpat ▸ hpat', hgl⟩
  · cases h

/-- With no assignments, RBAC denies everything (deny by default). -/
theorem check_empty_denies (glob roles fuel sub act res ctx) :
    (check glob ⟨roles, []⟩ fuel sub act res ctx).isDeny = true := by
  simp [check, subjectGrants, Decision.isDeny]

end Typesec.Rbac

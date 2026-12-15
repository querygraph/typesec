import TypesecProofs.Decision

/-!
# Graph policy engine

Model of `crates/typesec-rbac/src/graph_policy/engine.rs` (`check`) and the
`path_exists` breadth-first search in `graph_policy/eval.rs`.

`rule_matches` (globs, labels, property predicates) is abstract here; the
engine-level theorems hold for every matcher. Edges are the label-filtered,
direction-resolved adjacency that `neighbors` computes.
-/

namespace Typesec.Graph

inductive Effect where
  | allow | deny
  deriving DecidableEq

structure Rule (Ρ : Type) where
  effect : Effect
  body : Ρ

/-- The rule loop of `GraphPolicyEngine::check`. -/
def scan {Ρ} (m : Ρ → Subject → Action → ResourceId → Bool) (sub : Subject) (act : Action)
    (res : ResourceId) :
    List (Rule Ρ) → Bool → Decision
  | [], allow => if allow then .allow else .deny "no graph rule grants"
  | r :: rs, allow =>
    if m r.body sub act res then
      match r.effect with
      | .deny => .deny "graph policy deny rule matched"
      | .allow => scan m sub act res rs true
    else scan m sub act res rs allow

/-- `GraphPolicyEngine::check`: the first matching Deny rule wins; otherwise
Allow if any Allow rule matched; otherwise Deny (deny by default). -/
def check {Ρ} (m : Ρ → Subject → Action → ResourceId → Bool) (rules : List (Rule Ρ)) : Engine :=
  fun sub act res _ => scan m sub act res rules false

theorem scan_allow_iff {Ρ} (m : Ρ → Subject → Action → ResourceId → Bool) (sub act res) :
    ∀ (rs : List (Rule Ρ)) (b : Bool), scan m sub act res rs b = .allow ↔
      (b = true ∨ ∃ r ∈ rs, r.effect = .allow ∧ m r.body sub act res = true) ∧
      ∀ r ∈ rs, r.effect = .deny → m r.body sub act res = false := by
  intro rs
  induction rs with
  | nil => intro b; cases b <;> simp [scan]
  | cons r rs ih =>
    intro b
    by_cases hm : m r.body sub act res = true
    · cases he : r.effect
      · simp only [scan, hm, ite_true, he, ih]
        constructor
        · rintro ⟨-, h2⟩
          refine ⟨.inr ⟨r, by simp, he, hm⟩, ?_⟩
          intro x hx hd
          rcases List.mem_cons.1 hx with rfl | hx
          · simp [he] at hd
          · exact h2 x hx hd
        · rintro ⟨-, h2⟩
          exact ⟨.inl trivial, fun x hx => h2 x (List.mem_cons_of_mem _ hx)⟩
      · simp only [scan, hm, ite_true, he]
        simp only [reduceCtorEq, false_iff, not_and]
        intro _ h; have := h r (by simp) he; simp_all
    · have hm' : m r.body sub act res = false := by simpa using hm
      simp only [scan, hm', Bool.false_eq_true, ite_false, ih]
      constructor
      · rintro ⟨h1, h2⟩
        refine ⟨?_, ?_⟩
        · rcases h1 with h1 | ⟨x, hx, hx'⟩
          · exact .inl h1
          · exact .inr ⟨x, List.mem_cons_of_mem _ hx, hx'⟩
        · intro x hx hd
          rcases List.mem_cons.1 hx with rfl | hx
          · exact hm'
          · exact h2 x hx hd
      · rintro ⟨h1, h2⟩
        refine ⟨?_, fun x hx => h2 x (List.mem_cons_of_mem _ hx)⟩
        rcases h1 with h1 | ⟨x, hx, hx'⟩
        · exact .inl h1
        · rcases List.mem_cons.1 hx with rfl | hx
          · simp_all
          · exact .inr ⟨x, hx, hx'⟩

/-- **Graph policy: deny overrides, deny by default.** Allow iff some Allow
rule matches and no Deny rule matches. -/
theorem check_allow_iff {Ρ} (m : Ρ → Subject → Action → ResourceId → Bool) (rules sub act res ctx) :
    check m rules sub act res ctx = .allow ↔
      (∃ r ∈ rules, r.effect = .allow ∧ m r.body sub act res = true) ∧
      ∀ r ∈ rules, r.effect = .deny → m r.body sub act res = false := by
  simp [check, scan_allow_iff]

theorem scan_never_delegates {Ρ} (m : Ρ → Subject → Action → ResourceId → Bool) (sub act res) :
    ∀ (rs : List (Rule Ρ)) b, (scan m sub act res rs b).isDelegate = false := by
  intro rs; induction rs with
  | nil => intro b; cases b <;> rfl
  | cons r rs ih =>
    intro b; simp only [scan]
    split
    · split
      · rfl
      · exact ih true
    · exact ih b

theorem check_never_delegates {Ρ} (m : Ρ → Subject → Action → ResourceId → Bool) (rules sub act res ctx) :
    (check m rules sub act res ctx).isDelegate = false := scan_never_delegates m sub act res rules false

/-! ## path_exists -/

/-- One-step adjacency (`neighbors`): edges already filtered by label and
oriented by direction. -/
def succs (edges : List (String × String)) (n : String) : List String :=
  edges.filterMap fun e => if e.1 = n then some e.2 else none

inductive Reach (edges : List (String × String)) : String → String → Prop where
  | refl (a) : Reach edges a a
  | step {a b c} : (a, b) ∈ edges → Reach edges b c → Reach edges a c

theorem Reach.snoc {edges a b c} (h : Reach edges a b) (hbc : (b, c) ∈ edges) : Reach edges a c := by
  induction h with
  | refl => exact .step hbc (.refl _)
  | step hab _ ih => exact .step hab (ih hbc)

/-- The BFS loop. Rust needs no fuel (the `seen` set bounds it); here fuel
exhaustion answers `false`, i.e. fails closed. -/
def bfs (edges : List (String × String)) (goal : String) :
    Nat → List String → List String → Bool
  | 0, _, _ => false
  | _ + 1, [], _ => false
  | f + 1, cur :: queue, seen =>
    let ns := succs edges cur
    if goal ∈ ns then true
    else
      let fresh := ns.filter (· ∉ seen)
      bfs edges goal f (queue ++ fresh) (seen ++ fresh)

/-- `path_exists(from, to)`: `start == goal` short-circuits to `true`. -/
def pathExists (edges : List (String × String)) (fuel : Nat) (src dst : String) : Bool :=
  src == dst || bfs edges dst fuel [src] [src]

theorem mem_succs {edges n x} : x ∈ succs edges n ↔ (n, x) ∈ edges := by
  simp only [succs, List.mem_filterMap]
  constructor
  · rintro ⟨⟨a, b⟩, h, h'⟩; split at h' <;> simp_all
  · intro h; exact ⟨(n, x), h, by simp⟩

theorem bfs_sound (edges : List (String × String)) (src goal : String) : ∀ fuel queue seen,
    (∀ q ∈ queue, Reach edges src q) → bfs edges goal fuel queue seen = true → Reach edges src goal := by
  intro fuel
  induction fuel with
  | zero => intro q s _ h; simp [bfs] at h
  | succ f ih =>
    intro queue seen hq h
    cases queue with
    | nil => simp [bfs] at h
    | cons cur rest =>
      simp only [bfs] at h
      split at h
      · rename_i hg
        exact (hq cur (by simp)).snoc (mem_succs.1 hg)
      · refine ih _ _ ?_ h
        intro q hq'
        rcases List.mem_append.1 hq' with h1 | h1
        · exact hq q (by simp [h1])
        · have := (List.mem_filter.1 h1).1
          exact (hq cur (by simp)).snoc (mem_succs.1 this)

/-- **`path_exists` is sound**: `true` means a path exists. -/
theorem pathExists_sound (edges fuel src dst) (h : pathExists edges fuel src dst = true) :
    Reach edges src dst := by
  unfold pathExists at h
  rcases Bool.or_eq_true_iff.1 h with h | h
  · simp at h; subst h; exact .refl _
  · exact bfs_sound edges src dst fuel [src] [src] (by simp; exact .refl _) h

/-- **Finding (low).** The zero-length path short-circuit holds even when the
node is not in the graph: a `path_exists: {from: $subject, to: "team-x"}`
condition is satisfied by *any* subject whose id is literally `team-x`,
with no edges at all. Subject ids and node ids share one namespace. -/
theorem pathExists_trivial (fuel n) : pathExists [] fuel n n = true := by simp [pathExists]

/-- The fix, `path_matches` (Rust `eval.rs`): for an allow rule (`granting`)
the zero-length path needs its endpoint to be a graph node; deny rules keep
the unconditional reflexive case so the fix never makes a deny fire less. -/
def pathMatches (nodes : List String) (edges : List (String × String)) (fuel : Nat)
    (granting : Bool) (src dst : String) : Bool :=
  if granting && src == dst && !nodes.contains src then false
  else pathExists edges fuel src dst

/-- **An allow rule's path condition is sound and grounded**: it implies a real
path, and a reflexive one implies the node exists. -/
theorem pathMatches_granting_sound (nodes edges fuel src dst)
    (h : pathMatches nodes edges fuel true src dst = true) :
    Reach edges src dst ∧ (src = dst → src ∈ nodes) := by
  unfold pathMatches at h
  split at h
  · exact absurd h (by simp)
  · rename_i hc
    refine ⟨pathExists_sound _ _ _ _ h, ?_⟩
    intro heq
    subst heq
    simpa using hc

/-- The T3 witness no longer grants: a non-node never satisfies its own
reflexive allow-rule condition. -/
theorem pathMatches_ghost (nodes fuel n) (hn : n ∉ nodes) :
    pathMatches nodes [] fuel true n n = false := by
  simp [pathMatches, hn]

/-- Deny rules are unchanged by the fix. -/
theorem pathMatches_deny_eq (nodes edges fuel src dst) :
    pathMatches nodes edges fuel false src dst = pathExists edges fuel src dst := by
  simp [pathMatches]

end Typesec.Graph

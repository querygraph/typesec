import TypesecProofs.Lattice

/-!
# Capabilities: minting, coercion, expiry, revocation

Model of `crates/typesec-core/src/capability.rs`, `capability/revocation.rs`,
`policy/mint.rs` and `Capability::coerce` in `lattice.rs`.

**The load-bearing invariant.** In Rust a `Capability<P, R>` has no public
constructor; the only production path is `mint_capability*`, which runs a
`PolicyEngine`. The trybuild compile-fail tests guard that boundary. Here the
same boundary is a *proof field*: a `Capability E p` cannot be built without a
proof that engine `E` allowed this subject some permission at least as strong
as `p` on this resource. Every theorem about capabilities therefore holds for
*every* capability value, not just freshly minted ones.

Time is a natural number of seconds bounded by `tmax` (the representable range
of `SystemTime`), so `checked_add` overflow is modelled.
-/

namespace Typesec

/-- Global revocation state at an instant: the `RevocationEpoch` counter and the
ids in the `CapabilityRevocationList`. Both only ever grow. -/
structure RevState where
  epoch : Nat
  revoked : List Nat

/-- Revocation state `s'` is a possible future of `s`. -/
def RevState.le (s s' : RevState) : Prop := s.epoch ≤ s'.epoch ∧ ∀ i ∈ s.revoked, i ∈ s'.revoked

/-- `Capability<P, R>` minted by engine `E`. The `backed` field is the model of
"no public constructor". -/
structure Capability (E : Engine) (p : Perm) where
  id : Nat
  subject : Subject
  resource : ResourceId
  ctx : Ctx
  issuedAt : Nat
  expiresAt : Nat
  /-- `revocation: Option<(RevocationEpoch, minted_epoch)>` -/
  mintedEpoch : Option Nat
  /-- whether a `revocation_list` is attached -/
  usesList : Bool
  backed : ∃ q, Perm.atLeast q p = true ∧ E subject q.name resource ctx = .allow

/-- `SystemTime::checked_add` with representable range `[0, tmax]`. -/
def checkedAdd (tmax t d : Nat) : Option Nat := if t + d ≤ tmax then some (t + d) else none

/-- `CapabilityError` -/
inductive MintError where
  | denied (reason : String)
  | unhandledDelegation
  deriving DecidableEq, Repr

/-- `MintOptions` -/
structure MintOptions where
  ttl : Nat := 300
  /-- current value of the attached `RevocationEpoch`, if any -/
  epoch : Option Nat := none
  usesList : Bool := false
  ctx : Ctx := {}

/-- `mint_capability_for_id` followed by `finish_mint` and `new_minted`.
`id` is the next value of the global `NEXT_CAPABILITY_ID` counter. -/
def mint (E : Engine) (p : Perm) (tmax now id : Nat) (sub : Subject) (res : ResourceId)
    (o : MintOptions) : Except MintError (Capability E p) :=
  match h : E sub p.name res o.ctx with
  | .allow => .ok {
      id, subject := sub, resource := res, ctx := o.ctx, issuedAt := now,
      expiresAt := (checkedAdd tmax now o.ttl).getD now,
      mintedEpoch := o.epoch, usesList := o.usesList,
      backed := ⟨p, Perm.atLeast_refl p, h⟩ }
  | .deny r => .error (.denied r)
  | .delegate _ => .error .unhandledDelegation

/-- **Minting succeeds exactly when the engine allows.** Deny and Delegate both
fail closed. -/
theorem mint_ok_iff (E : Engine) (p : Perm) (tmax now id sub res o) :
    (∃ c, mint E p tmax now id sub res o = .ok c) ↔ E sub p.name res o.ctx = .allow := by
  unfold mint
  split
  · rename_i h; exact ⟨fun _ => h, fun _ => ⟨_, rfl⟩⟩
  · rename_i h; simp [h]
  · rename_i h; simp [h]

theorem mint_delegate (E : Engine) (p : Perm) (tmax now id sub res o r)
    (h : E sub p.name res o.ctx = .delegate r) :
    mint E p tmax now id sub res o = .error .unhandledDelegation := by
  unfold mint; split <;> simp_all

/-- A minted capability carries exactly the requested subject and resource. -/
theorem mint_binds (E : Engine) (p : Perm) (tmax now id sub res o c)
    (h : mint E p tmax now id sub res o = .ok c) :
    c.subject = sub ∧ c.resource = res ∧ c.issuedAt = now ∧ c.expiresAt ≤ now + o.ttl := by
  unfold mint at h
  split at h
  · cases h; refine ⟨rfl, rfl, rfl, ?_⟩
    simp only [checkedAdd]; split <;> simp
  · cases h
  · cases h

/-- `Capability::coerce` / `coerce_ref` (via `derive`): only along the lattice.
The backing proof is carried over by transitivity of `atLeast`. -/
def Capability.coerce {E p} (c : Capability E p) (q : Perm) (h : Perm.implies p q = true) :
    Capability E q :=
  { c with
    backed := by
      obtain ⟨r, hr, ha⟩ := c.backed
      exact ⟨r, Perm.atLeast_trans r p q hr (by simp [Perm.atLeast, h]), ha⟩ }

/-- **The capability invariant**: whatever chain of mints and coercions produced
it, a `Capability E p` proves the engine allowed its subject a permission at
least as strong as `p` on its resource. -/
theorem Capability.authorized {E p} (c : Capability E p) :
    ∃ q, Perm.atLeast q p = true ∧ E c.subject q.name c.resource c.ctx = .allow := c.backed

/-- Composed with `LatticeEngine`, the invariant is exact: the lattice engine
itself allows `p`. -/
theorem Capability.lattice_allows {inner p} (c : Capability (latticeEngine inner) p) :
    latticeEngine inner c.subject p.name c.resource c.ctx = .allow := by
  obtain ⟨q, hqp, hq⟩ := c.backed
  obtain ⟨r, hrq, hr⟩ := (latticeEngine_allow_iff inner _ _ _ q).1 hq
  exact (latticeEngine_allow_iff inner _ _ _ p).2 ⟨r, Perm.atLeast_trans r q p hrq hqp, hr⟩

/-! ## Expiry, attenuation, revocation -/

/-- `CapabilityUseError` -/
inductive UseError where
  | expired | revoked | revokedById
  deriving DecidableEq, Repr

/-- `Capability::ensure_active` at time `now` under revocation state `s`. -/
def Capability.ensureActive {E p} (c : Capability E p) (now : Nat) (s : RevState) :
    Except UseError Unit :=
  if now ≥ c.expiresAt then .error .expired
  else match c.mintedEpoch with
    | some m => if s.epoch > m then .error .revoked
      else if c.usesList && c.id ∈ s.revoked then .error .revokedById else .ok ()
    | none => if c.usesList && c.id ∈ s.revoked then .error .revokedById else .ok ()

theorem Capability.ensureActive_ok_iff {E p} (c : Capability E p) (now s) :
    c.ensureActive now s = .ok () ↔
      now < c.expiresAt ∧ (∀ m, c.mintedEpoch = some m → s.epoch ≤ m) ∧
      ¬(c.usesList = true ∧ c.id ∈ s.revoked) := by
  unfold ensureActive
  by_cases ht : now ≥ c.expiresAt
  · simp only [ht, ite_true]; simp; omega
  · simp only [ht, ite_false]
    have hlt : now < c.expiresAt := by omega
    cases hm : c.mintedEpoch with
    | none =>
      by_cases hr : (c.usesList && decide (c.id ∈ s.revoked)) = true
      · simp only [hr, ite_true]; simp_all
      · simp only [hr]; simp_all
    | some m =>
      by_cases he : s.epoch > m
      · simp only [he, ite_true]; simp; intro _; omega
      · simp only [he, ite_false]
        by_cases hr : (c.usesList && decide (c.id ∈ s.revoked)) = true
        · simp only [hr, ite_true]; simp_all
        · simp only [hr]; simp_all

/-- **Expiry and revocation are permanent.** A capability that is active at a
later time under a later revocation state was active at every earlier time and
state — equivalently, once rejected it is rejected forever. -/
theorem Capability.active_antitone {E p} (c : Capability E p) (t t' : Nat) (s s' : RevState)
    (ht : t ≤ t') (hs : s.le s') (h : c.ensureActive t' s' = .ok ()) :
    c.ensureActive t s = .ok () := by
  rw [ensureActive_ok_iff] at h ⊢
  obtain ⟨h1, h2, h3⟩ := h
  refine ⟨by omega, fun m hm => Nat.le_trans hs.1 (h2 m hm), ?_⟩
  rintro ⟨hu, hi⟩; exact h3 ⟨hu, hs.2 _ hi⟩

/-- `revoke_all` bumps the epoch: every capability minted under an earlier
epoch is rejected from then on. -/
theorem Capability.revoke_all_effective {E p} (c : Capability E p) (m now : Nat) (s : RevState)
    (hm : c.mintedEpoch = some m) (hs : s.epoch > m) : c.ensureActive now s ≠ .ok () := by
  rw [ne_eq, ensureActive_ok_iff]; rintro ⟨_, h, _⟩; have := h m hm; omega

/-- A minted capability whose TTL overflows the clock is born expired
(`checked_add(ttl).unwrap_or(issued_at)` fails closed). -/
theorem mint_overflow_expired (E : Engine) (p : Perm) (tmax now id sub res o c s)
    (hov : now + o.ttl > tmax) (h : mint E p tmax now id sub res o = .ok c) :
    c.ensureActive now s ≠ .ok () := by
  unfold mint at h
  split at h
  · cases h
    rw [ne_eq, Capability.ensureActive_ok_iff]
    rintro ⟨hlt, -, -⟩
    have hn : ¬ (now + o.ttl ≤ tmax) := by omega
    simp [checkedAdd, hn] at hlt
  · cases h
  · cases h

/-- `Capability::attenuated(max_remaining)` at time `now`. -/
def Capability.attenuated {E p} (c : Capability E p) (tmax now maxRemaining : Nat) :
    Capability E p :=
  { c with expiresAt := min c.expiresAt ((checkedAdd tmax now maxRemaining).getD c.expiresAt) }

/-- **Attenuation never extends a lease**, keeps the identity (so id
revocation still applies), subject, resource and backing. -/
theorem Capability.attenuated_le {E p} (c : Capability E p) (tmax now d : Nat) :
    (c.attenuated tmax now d).expiresAt ≤ c.expiresAt ∧
    (c.attenuated tmax now d).id = c.id ∧
    (c.attenuated tmax now d).subject = c.subject ∧
    (c.attenuated tmax now d).resource = c.resource := by
  simp [attenuated, Nat.min_le_left]

theorem Capability.attenuated_active {E p} (c : Capability E p) (tmax now d t s)
    (h : (c.attenuated tmax now d).ensureActive t s = .ok ()) : c.ensureActive t s = .ok () := by
  rw [ensureActive_ok_iff] at h ⊢
  obtain ⟨h1, h2, h3⟩ := h
  exact ⟨Nat.lt_of_lt_of_le h1 (c.attenuated_le tmax now d).1, h2, h3⟩

/-- Coercion shares the parent's id, expiry and revocation hooks: revoking the
parent revokes every capability coerced from it. -/
theorem Capability.coerce_active {E p} (c : Capability E p) (q h t s) :
    (c.coerce q h).ensureActive t s = c.ensureActive t s := rfl

end Typesec

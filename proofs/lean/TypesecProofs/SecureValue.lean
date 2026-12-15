import TypesecProofs.Capability

/-!
# Labeled values and agent typestate

Model of `crates/typesec-core/src/secure_value.rs`, `secure_value/label.rs`
and `typestate.rs`.
-/

namespace Typesec

/-- The sealed `PrivacyLevel` markers. -/
inductive Label where
  /-- `Public` (`public` is a Lean keyword) -/
  | pub | internal | sensitive | secret
  deriving DecidableEq, Repr

namespace Label

def all : List Label := [pub, internal, sensitive, secret]
theorem mem_all (l : Label) : l ∈ all := by cases l <;> decide
instance decForall {P : Label → Prop} [DecidablePred P] : Decidable (∀ l, P l) :=
  decidable_of_iff (∀ l ∈ all, P l) ⟨fun h l => h l (mem_all l), fun h l _ => h l⟩

def rank : Label → Nat
  | pub => 0 | internal => 1 | sensitive => 2 | secret => 3

def le (a b : Label) : Bool := a.rank ≤ b.rank

/-- `PrivacyLevel::read_authority`: the least permission that reveals the label. -/
def readAuthority : Label → Perm
  | pub => .read | internal => .readInternal | sensitive => .readSensitive
  | secret => .readSecret

/-- The sixteen `impl_join!` lines, verbatim. -/
def join : Label → Label → Label
  | pub, pub => pub | pub, internal => internal
  | pub, sensitive => sensitive | pub, secret => secret
  | internal, pub => internal | internal, internal => internal
  | internal, sensitive => sensitive | internal, secret => secret
  | sensitive, pub => sensitive | sensitive, internal => sensitive
  | sensitive, sensitive => sensitive | sensitive, secret => secret
  | secret, pub => secret | secret, internal => secret
  | secret, sensitive => secret | secret, secret => secret

/-- **`Join` is the least upper bound** of the four-point chain: an upper bound
of both inputs, and below every other upper bound. So `zip` never lowers a
label, and never raises it more than necessary. -/
theorem join_lub : ∀ a b c : Label,
    le a (join a b) = true ∧ le b (join a b) = true ∧
    (le a c = true → le b c = true → le (join a b) c = true) := by decide

theorem join_comm : ∀ a b : Label, join a b = join b a := by decide
theorem join_assoc : ∀ a b c : Label, join (join a b) c = join a (join b c) := by decide
theorem join_idem : ∀ a : Label, join a a = a := by decide

end Label

/-- `SecureValue<L, T, R>`: the value is private; only the operations below
exist. -/
structure SecureValue (α : Type) where
  label : Label
  resource : ResourceId
  value : α

namespace SecureValue

variable {α β : Type}

def protect (l : Label) (v : α) (res : ResourceId) : SecureValue α := ⟨l, res, v⟩

/-- `map` keeps the label and resource. -/
def map (f : α → β) (x : SecureValue α) : SecureValue β := ⟨x.label, x.resource, f x.value⟩

/-- `zip`: same resource id required; the label is the join. -/
def zip (x : SecureValue α) (y : SecureValue β) : Option (SecureValue (α × β)) :=
  if x.resource = y.resource then some ⟨Label.join x.label y.label, x.resource, (x.value, y.value)⟩
  else none

theorem zip_label {x : SecureValue α} {y : SecureValue β} {z} (h : x.zip y = some z) :
    Label.le x.label z.label = true ∧ Label.le y.label z.label = true := by
  unfold zip at h; split at h
  · cases h; exact ⟨(Label.join_lub _ _ x.label).1, (Label.join_lub _ _ x.label).2.1⟩
  · cases h

/-- `reveal<P: Reveals<L>>(&Capability<P, R>)` — defined for every label; the
permission must be at least the label's read authority (`Reveals<L>` is
exactly that relation, checked against the lattice in Rust by
`reveals_table_matches_the_lattice`). -/
def reveal {E p} (x : SecureValue α) (c : Capability E p)
    (_h : Perm.atLeast p x.label.readAuthority = true) (now : Nat) (s : RevState) : Option α :=
  match c.ensureActive now s with
  | .ok () => if c.resource = x.resource then some x.value else none
  | .error _ => none

/-- `reveal_internal(&Capability<CanReadInternal, R>)` — only on `Internal`. -/
def revealInternal {E p} (x : SecureValue α) (_hl : x.label = .internal) (c : Capability E p)
    (_h : Perm.atLeast p .readInternal = true) (now : Nat) (s : RevState) : Option α :=
  match c.ensureActive now s with
  | .ok () => if c.resource = x.resource then some x.value else none
  | .error _ => none

/-- `into_public` — only on `Public`. -/
def intoPublic (x : SecureValue α) (_hl : x.label = .pub) : α := x.value

/-- `declassify(&Capability<CanDeclassify, R>)` — every label but `Secret`
(`L: Declassify`). -/
def declassify {E p} (x : SecureValue α) (_hl : x.label ≠ .secret) (c : Capability E p)
    (_h : Perm.atLeast p .declassify = true) (now : Nat) (s : RevState) :
    Option (SecureValue α) :=
  match c.ensureActive now s with
  | .ok () => if c.resource = x.resource then some ⟨.pub, x.resource, x.value⟩ else none
  | .error _ => none

/-- `declassify_secret(&Capability<CanDeclassify, R>, &Capability<CanReadSecret, R>)`. -/
def declassifySecret {E p q} (x : SecureValue α) (_hl : x.label = .secret)
    (d : Capability E p) (_hd : Perm.atLeast p .declassify = true)
    (r : Capability E q) (_hr : Perm.atLeast q .readSecret = true) (now : Nat) (s : RevState) :
    Option (SecureValue α) :=
  match d.ensureActive now s, r.ensureActive now s with
  | .ok (), .ok () =>
    if d.resource = x.resource ∧ r.resource = x.resource then some ⟨.pub, x.resource, x.value⟩
    else none
  | _, _ => none

/-- **Reveal is authorized.** Any successful reveal used an active capability for
the value's own resource, backed by an engine Allow of a permission at least
the label's read authority for the capability's subject. -/
theorem reveal_authorized {E p} (x : SecureValue α) (c : Capability E p) h now s v
    (hr : x.reveal c h now s = some v) :
    v = x.value ∧ c.ensureActive now s = .ok () ∧ c.resource = x.resource ∧
    ∃ q, Perm.atLeast q x.label.readAuthority = true ∧
      E c.subject q.name x.resource c.ctx = .allow := by
  unfold reveal at hr; split at hr
  · rename_i ha; split at hr
    · rename_i hres; cases hr
      obtain ⟨q, hqp, hq⟩ := c.backed
      exact ⟨rfl, ha, hres, q, Perm.atLeast_trans q p _ hqp h, hres ▸ hq⟩
    · cases hr
  · cases hr

/-- **Secrets need `read_secret`.** A successful reveal of a `Secret` value
means the engine allowed `read_secret` itself — nothing else implies it. -/
theorem reveal_secret_needs_readSecret {E p} (x : SecureValue α) (hl : x.label = .secret)
    (c : Capability E p) h now s v (hr : x.reveal c h now s = some v) :
    E c.subject Perm.readSecret.name x.resource c.ctx = .allow := by
  obtain ⟨_, _, _, q, hq, hallow⟩ := reveal_authorized x c h now s v hr
  rw [hl] at hq
  have : q = .readSecret := (Perm.atLeast_readSecret_iff q).1 hq
  subst this
  exact hallow

/-- **Declassifying a secret is doubly authorized**: the engine allowed both
`declassify` and `read_secret`, each for its capability's subject, on the
value's resource. -/
theorem declassifySecret_authorized {E p q} (x : SecureValue α) hl (d : Capability E p) hd
    (r : Capability E q) hrq now s y (hy : x.declassifySecret hl d hd r hrq now s = some y) :
    y.label = .pub ∧ y.value = x.value ∧
    E d.subject Perm.declassify.name x.resource d.ctx = .allow ∧
    E r.subject Perm.readSecret.name x.resource r.ctx = .allow := by
  unfold declassifySecret at hy
  split at hy
  · split at hy
    · rename_i hres
      obtain ⟨hdres, hrres⟩ := hres
      cases hy
      obtain ⟨a, hap, ha⟩ := d.backed
      obtain ⟨b, hbq, hb⟩ := r.backed
      have ha' : a = .declassify := by
        have key : ∀ t : Perm, Perm.atLeast t .declassify = true → t = .declassify := by decide
        exact key a (Perm.atLeast_trans a p _ hap hd)
      have hb' : b = .readSecret :=
        (Perm.atLeast_readSecret_iff b).1 (Perm.atLeast_trans b q _ hbq hrq)
      subst ha'; subst hb'
      exact ⟨rfl, rfl, hdres ▸ ha, hrres ▸ hb⟩
    · cases hy
  · cases hy

theorem declassify_authorized {E p} (x : SecureValue α) hl (c : Capability E p) h now s y
    (hr : x.declassify hl c h now s = some y) :
    y.label = .pub ∧ y.value = x.value ∧ c.ensureActive now s = .ok () ∧
    c.resource = x.resource ∧ E c.subject Perm.declassify.name x.resource c.ctx = .allow := by
  unfold declassify at hr; split at hr
  · rename_i ha; split at hr
    · rename_i hres; cases hr
      obtain ⟨q, hqp, hq⟩ := c.backed
      have hq' : q = .declassify := by
        have key : ∀ r : Perm, Perm.atLeast r .declassify = true → r = .declassify := by decide
        exact key q (Perm.atLeast_trans q p _ hqp h)
      subst hq'
      exact ⟨rfl, rfl, ha, hres, hres ▸ hq⟩
    · cases hr
  · cases hr

/-- Which held permissions can *observe* a value at each label, given the
reveal methods that exist (`into_public`, `reveal_internal`, `reveal`). -/
def canObserve (l : Label) (p : Perm) : Bool :=
  match l with
  | .pub => true
  | l => Perm.atLeast p l.readAuthority

/-- Observation is monotone in the label: whoever can see a more restricted
label can see every less restricted one. -/
theorem canObserve_mono : ∀ (a b : Label) (p : Perm),
    Label.le a b = true → canObserve b p = true → canObserve a p = true := by decide

/-- AI permissions, `write`, `delete`, `execute` and `delegate` observe nothing
above `Public`. -/
theorem canObserve_internal_iff : ∀ p : Perm,
    canObserve .internal p = true ↔
      p ∈ [.readInternal, .readSensitive, .readSecret, .writeSensitive, .declassify] := by
  decide

/-- **`Secret` is strictly stronger than `Sensitive`** (this replaces the earlier
finding `secret_eq_sensitive`): whoever can observe a secret can observe
sensitive data, not conversely, and only `read_secret` observes secrets. -/
theorem secret_strictly_above :
    (∀ p : Perm, canObserve .secret p = true → canObserve .sensitive p = true) ∧
    (∃ p : Perm, canObserve .sensitive p = true ∧ canObserve .secret p = false) :=
  ⟨by decide, .readSensitive, by decide, by decide⟩

theorem canObserve_secret_iff : ∀ p : Perm, canObserve .secret p = true ↔ p = .readSecret := by
  decide

end SecureValue

/-! ## Agent typestate -/

inductive AgentState where
  | unauthenticated | authenticated
  deriving DecidableEq

/-- `Agent<S>`. The `subject_ok` field is the typestate invariant the Rust code
relies on in `Agent<Authenticated>::subject`'s `expect`. -/
structure Agent (s : AgentState) where
  subject : Option String
  subject_ok : s = .authenticated → ∃ x, subject = some x ∧ x ≠ ""

def Agent.new : Agent .unauthenticated := ⟨none, by simp⟩

/-- `authenticate_with`: the authenticator's verdict, then the non-empty check. -/
def Agent.authenticateWith (_a : Agent .unauthenticated)
    (verify : Except String String) : Except String (Agent .authenticated) :=
  match verify with
  | .error e => .error e
  | .ok sub =>
    if h : sub = "" then .error "authenticator returned an empty subject"
    else .ok ⟨some sub, fun _ => ⟨sub, rfl, h⟩⟩

/-- `Agent<Authenticated>::subject()` never panics: it is total here because
the invariant supplies the subject. -/
def Agent.subjectOf (a : Agent .authenticated) : String :=
  match h : a.subject with
  | some x => x
  | none => absurd h (by obtain ⟨x, hx, _⟩ := a.subject_ok rfl; simp [hx])

theorem Agent.subjectOf_nonempty (a : Agent .authenticated) : a.subjectOf ≠ "" := by
  obtain ⟨x, hx, hne⟩ := a.subject_ok rfl
  unfold subjectOf; split <;> simp_all

/-- Authentication succeeds only if the authenticator accepted. -/
theorem Agent.authenticate_needs_verify (a : Agent .unauthenticated) v b
    (h : a.authenticateWith v = .ok b) : ∃ sub, v = .ok sub ∧ b.subject = some sub := by
  unfold authenticateWith at h
  split at h
  · cases h
  · split at h
    · cases h
    · cases h; exact ⟨_, rfl, rfl⟩

end Typesec

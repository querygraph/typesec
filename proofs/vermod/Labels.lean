def withinLimit (level ceiling : Nat) : Bool :=
  if level ≤ ceiling then true else false

theorem permitted (a b : Nat) (h : a ≤ b) : withinLimit a b = true := by
  unfold withinLimit
  split
  · rfl
  · contradiction

theorem restricted (a b : Nat) (h : ¬ a ≤ b) : withinLimit a b = false := by
  unfold withinLimit
  split
  · contradiction
  · rfl

def joinLabel (a b : Nat) : Nat :=
  if a ≤ b then b else a

theorem rightHigher (a b : Nat) (h : a ≤ b) : joinLabel a b = b := by
  unfold joinLabel
  split
  · rfl
  · contradiction

theorem leftHigher (a b : Nat) (h : ¬ a ≤ b) : joinLabel a b = a := by
  unfold joinLabel
  split
  · contradiction
  · rfl

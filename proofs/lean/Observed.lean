import TypesecProofs
import Lean.Elab.Deriving.FromToJson
import Lean.Elab.Deriving.ToExpr

/-!
Elaborated afresh by scripts/verify_lean.py. Decode the probe as data only.
The proof term contains literal lists, independent of the parser and the file.
-/
deriving instance Lean.FromJson, Lean.ToExpr for Typesec.Surface

-- Help locate a failed equality. The proof below checks even the dimensions
-- and entries that these diagnostic loops do not visit.
private def compareRows {α : Type} [BEq α] [Repr α] (field : String)
    (rows cols : List String) (actual expected : List (List α)) : IO Unit := do
  for r in rows, xs in actual, ys in expected do
    for c in cols, x in xs, y in ys do
      if x != y then
        IO.eprintln s!"{field}[{r}, {c}] = {repr x}, expected {repr y}"

open Lean in
elab "readSurface" : term => do
  let some path ← IO.getEnv "TYPESEC_PROBE" | throwError "missing TYPESEC_PROBE"
  let data ← IO.FS.readFile path
  let s : Typesec.Surface ← IO.ofExcept (Json.parse data >>= fromJson?)
  let m := Typesec.Surface.model
  if s.permissions != m.permissions || s.labels != m.labels || s.authorities != m.authorities then
    IO.eprintln "Permission names, label names or read authorities differ from Surface.model"
  compareRows "implies" m.permissions m.permissions s.implies m.implies
  compareRows "joins" m.labels m.labels s.joins m.joins
  compareRows "reveals" m.labels m.permissions s.reveals m.reveals
  return toExpr s

namespace Typesec.Observed

def current : Surface := readSurface

theorem matches_model : current = Surface.model := by rfl

theorem secret_readers : current.readers "secret" = ["read_secret"] := by
  rw [matches_model]
  rfl

/-- A permission can reveal the joined label exactly when it can reveal
both inputs. Also require the observed join to exist for every pair. -/
theorem zip_readers (a b : Label) :
    (current.joined? a.name b.name).map current.readers =
      some ((current.readers a.name).filter (current.readers b.name).contains) := by
  rw [matches_model]
  cases a <;> cases b <;> rfl

end Typesec.Observed

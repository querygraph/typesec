import TypesecProofs.SecureValue

/-!
The finite permission and label interface observable from both implementations.
Rows and columns follow the registered order, including false entries. Thus a new
marker, a missing row or an extra grant must be reconciled with the model.
-/

namespace Typesec

def Label.name : Label → String
  | .pub => "public"
  | .internal => "internal"
  | .sensitive => "sensitive"
  | .secret => "secret"

structure Surface where
  permissions : List String
  labels : List String
  authorities : List String
  implies : List (List Bool)
  joins : List (List String)
  reveals : List (List Bool)

namespace Surface

def model : Surface where
  permissions := Perm.all.map Perm.name
  labels := Label.all.map Label.name
  authorities := Label.all.map fun l => l.readAuthority.name
  implies := Perm.all.map fun p => Perm.all.map (Perm.implies p)
  joins := Label.all.map fun l => Label.all.map fun r => (l.join r).name
  -- Reveals<Public> still needs read authority. into_public is a separate API.
  reveals := Label.all.map fun l => Perm.all.map fun p => p.atLeast l.readAuthority

/-- The permissions that can reveal a given label through the typed interface. -/
def readers (s : Surface) (label : String) : List String :=
  let row := ((s.labels.zip s.reveals).lookup label).getD []
  (s.permissions.zip row).filterMap fun (p, ok) => if ok then some p else none

def joined? (s : Surface) (left right : String) : Option String := do
  let row ← (s.labels.zip s.joins).lookup left
  (s.labels.zip row).lookup right

end Surface
end Typesec

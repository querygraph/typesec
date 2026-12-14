import TypesecProofs

/-!
# Conformance golden files

`lake exe conformance` prints JSON Lines that the Rust test
`crates/typesec-core/tests/lean_conformance.rs` replays against the real
implementation, so the Lean model and the Rust code are checked to agree on
every case enumerated here (not only on paper):

* every combinator strategy on every verdict list of length ≤ 4 over
  `{allow, deny a, deny b, delegate}` — output including reason text;
* the permission names and the `lattice!` edge table, in order.
-/

open Typesec

def jsonStr (s : String) : String := "\"" ++ s ++ "\""

def decJson : Decision → String
  | .allow => "{\"kind\":\"allow\"}"
  | .deny r => "{\"kind\":\"deny\",\"reason\":" ++ jsonStr r ++ "}"
  | .delegate r => "{\"kind\":\"delegate\",\"reason\":" ++ jsonStr r ++ "}"

def stratName : Strategy → String
  | .allowIfAll => "AllowIfAll" | .allowIfAny => "AllowIfAny"
  | .denyOverrides => "DenyOverrides" | .priorityOrder => "PriorityOrder"

def atoms : List Decision := [.allow, .deny "a", .deny "b", .delegate "engine: x"]

def lists : Nat → List (List Decision)
  | 0 => [[]]
  | n + 1 => [] :: (atoms.flatMap fun d => (lists n).filterMap fun l =>
      if l.length = n then some (d :: l) else none)

def allLists : List (List Decision) := ((List.range 5).flatMap fun n =>
  (lists n).filter (·.length = n))

def main : IO Unit := do
  let out ← IO.FS.Handle.mk "golden/combinators.jsonl" .write
  for s in [Strategy.allowIfAll, .allowIfAny, .denyOverrides, .priorityOrder] do
    for ds in allLists do
      out.putStrLn <| "{\"strategy\":" ++ jsonStr (stratName s) ++ ",\"inputs\":[" ++
        ",".intercalate (ds.map decJson) ++ "],\"output\":" ++ decJson (combine s ds) ++ "}"
  let lat ← IO.FS.Handle.mk "golden/lattice.jsonl" .write
  for p in Perm.all do
    lat.putStrLn <| "{\"permission\":" ++ jsonStr p.name ++ "}"
  for (h, l) in Perm.edges do
    lat.putStrLn <| "{\"higher\":" ++ jsonStr h.name ++ ",\"lower\":" ++ jsonStr l.name ++ "}"
  IO.println s!"wrote {allLists.length * 4} combinator cases, {Perm.edges.length} lattice edges"

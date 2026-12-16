import LeanExport.Basic

/-! Export the current proof roots, including the freshly compiled observations.
    Refuse extra axioms before asking an independent kernel to replay proofs. -/
open Lean

def main (args : List String) : IO Unit := do
  let [work] := args | throw <| IO.userError "expected the observation directory"
  initSearchPath (← findSysroot) [work]
  let env ← importModules #[{ module := `Observed }] {}
  let roots := env.constants.toList.filterMap fun (name, c) =>
    if (`Typesec).isPrefixOf name && c.isTheorem && !name.isInternal then some name else none
  for root in [`Typesec.Observed.matches_model, `Typesec.Observed.secret_readers,
               `Typesec.Observed.zip_readers, `Typesec.Guard.end_to_end] do
    unless roots.contains root do throw <| IO.userError s!"missing proof {root}"
  let check : CoreM Unit := do
    for name in roots do
      for ax in ← collectAxioms name do
        unless [`propext, `Quot.sound, `Classical.choice].contains ax do
          throwError "{name} depends on unexpected axiom {ax}"
  let _ ← check.toIO {fileName := "", fileMap := default} {env}
  IO.eprintln s!"Exporting {roots.length} TypeSec theorems and their dependencies"
  LeanExport.dumpEnv env (some roots)

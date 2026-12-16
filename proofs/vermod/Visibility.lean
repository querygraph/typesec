inductive Verdict where
  | outside
  | quarantined
  | invalid
  | expired
  | denied
  | visible

def checkRecord (inside unrestricted valid expired allowed : Bool) : Verdict :=
  if inside then
    if unrestricted then
      if valid then
        if expired then .expired else if allowed then .visible else .denied
      else .invalid
    else .quarantined
  else .outside

theorem wrongSpace (q v e p : Bool) : checkRecord false q v e p = Verdict.outside := by rfl
theorem isolated (v e p : Bool) : checkRecord true false v e p = Verdict.quarantined := by rfl
theorem invalidTime (e p : Bool) : checkRecord true true false e p = Verdict.invalid := by rfl
theorem pastRetention (p : Bool) : checkRecord true true true true p = Verdict.expired := by rfl
theorem wrongPurpose : checkRecord true true true false false = Verdict.denied := by rfl
theorem eligible : checkRecord true true true false true = Verdict.visible := by rfl

inductive Disclosure where
  | suppress
  | redact
  | reveal

def disclose (within report : Bool) : Disclosure :=
  if within then .reveal else if report then .redact else .suppress

theorem withinCeiling (report : Bool) : disclose true report = Disclosure.reveal := by rfl
theorem hiddenScan : disclose false true = Disclosure.redact := by rfl
theorem hiddenSearch : disclose false false = Disclosure.suppress := by rfl

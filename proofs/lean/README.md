# TypeSec Lean proofs

Lean 4 (`v4.36.0`, no Mathlib) model of TypeSec's authorization core, with
proofs of its security properties and a conformance generator whose output
the Rust and OxCaml test suites replay.

```bash
lake build && lake exe conformance
```

From the repository root, `python3 scripts/verify_lean.py` also checks the
compiled Rust tables and replays the proofs with slean. Add `--oxcaml` to
check the OxCaml tables with LeanOx. The script builds `Observed.lean`
outside Lake's cache because its input comes from the current implementation.
See the [setup, theorem map and trust boundary](../../docs/formal-verification.md).

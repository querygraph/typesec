# TypeSec Lean proofs

Lean 4 (`v4.36.0`, no Mathlib) model of TypeSec's authorization core, with
proofs of its security properties and a conformance generator whose output
the Rust test suite replays. See `docs/formal-verification.md` for the
theorem map, the trust boundary, and the findings.

```bash
lake build && lake exe conformance
```

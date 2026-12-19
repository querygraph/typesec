# Typesec releases

TypeSec entered the 1.x series with Spinoza. Cannaregio resumes the
Venetian landmarks in list order.

## Release log

| Version | Codename | Notes |
|---|---|---|
| 1.1.0 | Cannaregio | Optional Vox selection inside the OxCaml vault, a working memory agent and the Rattle and Vox pair in Vermod. The two proof routes agree on the same 52 decisions. |
| 1.0.0 | Spinoza | OxCaml libraries and CLI, Python bindings to the OxCaml runtime, shared Verified Modules for label and visibility decisions, Rust 1.100.1 and Grust 0.24.1. |
| 0.14.0 | Dorsoduro | The alignment release: tracks Grust 0.13.0 (Prawn) from crates.io only (no sibling path dependencies), plus the post-Lido performance work (accelerated SHA-256, pruned replay claims, one-pass cognition identity, keyword-indexed selective recall, bounded top-k) and signed, immutable-model-bound semantic decision receipts consumed by LakeCat's Apache Ossie publication path. |
| 0.13.1 | Arsenale | Patch release of the Marciana cognition and capability-memory APIs, aligned with Grust 0.12.1 and published for registry consumers. |
| 0.13.0 | Lido | The Marciana release: capability-secured agent memory with clearance-typed recall, provenance quarantine, purpose and retention policy, audited forgetting, Grust-backed temporal memory, guarded Rust/Python/WASM/MCP surfaces, a shared backend conformance contract, and the durable QueryGraph service proof. Post-v1 scale and hosted-service limits remain explicit. |
| 0.12.0 | Torcello | The agent-interoperability release: wire-level deny-by-default tool-call guard for OpenAI/Anthropic/LangChain/Pydantic-AI/MCP across Rust, Python, and WASM/JS (`typesec-wasm`, member #10); `mcp-gate` + streaming-aware `proxy` gateways; signed receipts, arg schemas, OTel sink, decision log + `replay`, `#[typesec_tool]`, capability attenuation, conversation typestate. Tracks Grust 0.12 (Lobster). |
| 0.11.0 | Burano  | Workspace quality/DRY/test review; glob unification (behavior change); Grust 0.11 graph-type validation. |
| 0.10.0 | Murano  | Tracks Grust 0.11.0 (Crab). |
| 0.9.0  | Rialto  | Human-reviewability refactor; opens the Venetian-landmark line. |

## Codename pool (Venice landmarks, in assignment order)

Names already assigned are struck through.

1. ~~Rialto~~ — assigned to `0.9.0`
2. ~~Murano~~ — assigned to `0.10.0`
3. ~~Burano~~ — assigned to `0.11.0`
4. ~~Torcello~~ — assigned to `0.12.0`
5. ~~Lido~~ — assigned to `0.13.0`
6. ~~Arsenale~~ — assigned to `0.13.1`
7. ~~Dorsoduro~~ — assigned to `0.14.0`
8. ~~Cannaregio~~ — assigned to `1.1.0`
9. Castello
10. Giudecca
11. Zattere
12. Accademia
13. Frari
14. Salute
15. Redentore
16. Campanile
17. Procuratie
18. Ducale
19. Bovolo
20. Fondaco
21. Querini
22. Sansovino
23. Bragora
24. Miracoli
25. Pellestrina

Notes on the picks: *Rialto*, *Murano*, *Burano*, and *Lido* are the most
recognizable and read cleanly as names even to people who've never been.
*Arsenale* has a strong, weighty ring (and a fitting history as Venice's shipyard
and naval powerhouse). *Salute*, *Redentore*, and *Frari* are major churches with
short, memorable names. *Bovolo* (a famous spiral staircase) and *Miracoli* are
more obscure but distinctive if you want deeper cuts for internal codenames.

## Cannaregio dependency check

This release has a one-time TypeSec-only exception. The stack check on
2026-12-19 reported the same stale edges before and after the version
change. Marciana, LakeCat, Pinax and QueryGraph still refer to older
TypeSec or Grust versions. The shared matrix is also stale. TypeSec
continues to use Grust 0.24.1 from the registry. The exception covers
neither a downstream pin change nor a downstream release. Compatibility
with those newer sibling versions requires a separate update and test.

## Cutting a release

To cut a release:

1. Bump the workspace version **and** the internal path-dep constraints (they
   must match or cargo errors), and `crates/typesec-python/pyproject.toml`.
2. Update the Grust registry constraints and the stack dependency matrix. Set the OxCaml version in `oxcaml/dune-project`, CLI, server and tests.
3. Move the `CHANGELOG.md` `Unreleased` section under the new version.
4. Add the version + codename row to the **Release log** above and strike the
   codename off the pool.
5. Rebuild the book following `FIRSTPAIR.md`.
6. Tag `vX.Y.Z` and create a GitHub release titled with the codename.

(** Ordered content search for trusted, already-authorized storage code.
    Callers supply the ranked candidates, a fixed clock and truthful scope.
    Keep capability checks, policy checks and auditing in the vault. *)

open Typesec_memory

type snapshot

val create_vault :
  ?pool:Aurox.Parallel.pool -> jobs:int -> grain:int -> Store.t -> Vault.plain Vault.t
(** Use Vox for authorized text and entity queries in [Vault.recall].
    Configure policy as with [Vault.create]. The vault keeps its usual
    checks, auditing and listing behavior. Use a pooled vault only on
    the owning coordinator and within the lifetime of its pool. *)

val freeze : Visibility.t -> Record.stored list -> snapshot
(** Preserve input order, including duplicate occurrences. Workers read
    immutable metadata and identifiers only. No plaintext enters a snapshot. *)

val search :
  ?pool:Aurox.Parallel.pool -> jobs:int -> grain:int -> limit:int ->
  ceiling:'l Label.clearance -> snapshot -> Space.id list
(** Skip forbidden records before taking the prefix. Content searches
    never disclose a redaction stub. A zero limit returns an empty list.
    Jobs and grain must be positive and the limit nonnegative. *)

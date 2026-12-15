(** Signed deletion receipts for Marciana tombstones
    ([typesec-memory/src/receipt.rs], the [receipts] feature).

    [issuer i] is the {!Typesec_memory.Receipt.issuer} seam backed by a real
    ed25519 {!Typesec_receipt.Issuer.t}: it signs the
    {!Typesec_receipt.Decision.t} the Rust [Tombstone::issue_receipt] builds
    (subject, [action = "forget"], the space's resource id, the tombstone
    time as [issued_at], [issued_at + ttl] as expiry, tool
    [memory.forget], the forgotten ids comma-joined as the call id). The
    token verifies with {!Typesec_receipt.Verifier.verify}, byte-identical to
    the Rust token for the same key and inputs. *)

val decision : Typesec_memory.Receipt.decision -> Typesec_receipt.Decision.t
(** The receipt the Rust code signs. Raises [Invalid_argument] when the
    decision time is outside chrono's range (Rust cannot represent it), and
    [Failure "`DateTime + TimeDelta` overflowed"] when the expiry is (chrono
    panics there). *)

val issuer : Typesec_receipt.Issuer.t -> Typesec_memory.Receipt.issuer

val issue_receipt :
  Typesec_memory.Recall.tombstone ->
  Typesec_receipt.Issuer.t ->
  subject:string ->
  Typesec_memory.Space.t ->
  ttl_seconds:int ->
  string
(** [Tombstone::issue_receipt] with [ttl = TimeDelta::seconds ttl_seconds]. *)

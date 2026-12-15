(* Signed deletion receipts (`receipt.rs`, the `receipts` feature): a
   tombstone becomes a short-lived signed receipt binding what was
   forgotten, from which space, by whom and when.

   The Rust feature signs with typesec-integrations' ed25519
   [ReceiptIssuer], which has no OxCaml port yet. This module fixes the
   interface: [decision] is the [DecisionReceipt] the Rust code builds
   (`action = "forget"`, the space as resource, the tombstone time as
   decision time, tool `memory.forget`, the forgotten ids comma-joined as
   the call id), and [issuer] is the signing seam.
   TODO(receipts): when the typesec-integrations receipt port lands, supply
   [issuer] from its [ReceiptIssuer.issue]; nothing here needs to change. *)

type decision = {
  subject : string;
  action : string;
  resource : string;
  decided_at : Time.t;
  ttl_seconds : int;
  tool : string option;
  call_id : string option;
}

type issuer = { issue : decision -> string }

let decision_of_tombstone (t : Vault_types.tombstone) ~subject (space : Space.t) ~ttl_seconds =
  { subject; action = "forget"; resource = Space.resource_id space; decided_at = t.at; ttl_seconds;
    tool = Some "memory.forget"; call_id = Some (String.concat "," t.forgotten) }

let issue_receipt (t : Vault_types.tombstone) (issuer : issuer) ~subject space ~ttl_seconds =
  issuer.issue (decision_of_tombstone t ~subject space ~ttl_seconds)

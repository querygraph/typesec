(* Vault-owned binding between persisted memories and verified source
   scopes (`governed.rs`). *)

let draft_domain = "typesec.governed-source-draft.v1\000"
let max_evidence_bytes = 16 * 1024 * 1024

(* What the trusted verifier sees. Built only by the vault; the draft
   itself never crosses this boundary, only its digest. *)
type verification = {
  scope : Scope.t;
  subject : string;
  space_id : string;
  context : Typesec.Policy.context;
  evidence : string;
  draft_digest : string;
}

(* `GovernedSourceVerifier`. Implementations keep detailed failures in
   protected diagnostics and return the fixed error. *)
type verifier = { verify : verification -> (unit, Error.governed) result }

let validate_evidence_budget (evidence : string) =
  if String.length evidence <= max_evidence_bytes then Ok () else Error Error.Governed_unavailable

(* The domain-separated digest of the exact draft's serde JSON. *)
let draft_digest (d : Record.draft) : string =
  Sha256.tagged [ draft_domain; Typesec.Json.to_string (Record.draft_to_json d) ]

let records_match_source_scope (records : Record.stored list) (expected : Scope.t option) =
  List.for_all (fun (r : Record.stored) -> r.governed_source_scope = expected) records

(* The scope every record shares (from the first), or [Error ()] if mixed. *)
let unanimous_source_scope (records : Record.stored list) : (Scope.t option, unit) result =
  let expected = match records with (r : Record.stored) :: _ -> r.governed_source_scope | [] -> None in
  if records_match_source_scope records expected then Ok expected else Error ()

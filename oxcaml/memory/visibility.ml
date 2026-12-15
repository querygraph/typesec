(* Shared record-visibility rules for every vault read path
   (`vault/visibility.rs`). *)

type rejection = Outside_space | Quarantined | Not_valid | Retention_expired | Purpose_denied

let reason = function
  | Outside_space -> "outside target space"
  | Quarantined -> "quarantined"
  | Not_valid -> "not valid at the requested time"
  | Retention_expired -> "retention expired"
  | Purpose_denied -> "purpose is not allowed"

type t = {
  space_id : string;
  purpose : string option;
  valid_at : Time.t;
  retention_at : Time.t;
  include_quarantined : bool;
}

let create ~space_id ~purpose ~valid_at ~retention_at ~include_quarantined =
  let purpose = match purpose with Some p when Typesec.Utf8.trim p <> "" -> Some p | _ -> None in
  { space_id; purpose; valid_at; retention_at; include_quarantined }

let check v (r : Record.stored) : (unit, rejection) result =
  if r.space_id <> v.space_id then Error Outside_space
  else if r.quarantined && not v.include_quarantined then Error Quarantined
  else if not (Record.is_valid_at r v.valid_at) then Error Not_valid
  else if Record.is_expired_at r v.retention_at then Error Retention_expired
  else if r.purposes <> [] && not (match v.purpose with Some p -> List.mem p r.purposes | None -> false) then
    Error Purpose_denied
  else Ok ()

(* Report records above the ceiling as redacted stubs, or suppress them. A
   content-selected candidate set (text or entity filter, semantic ranking,
   graph neighborhood) must suppress, or a stub answers "does this hidden
   record match?". *)
type above = Report | Suppress

let split_visible records v ceiling limit above : Vault_types.recalled list * Vault_types.redacted list =
  let eligible =
    List.filter
      (fun (r : Record.stored) -> check v r = Ok () && (above = Report || Label.le r.label ceiling))
      records
  in
  let taken = match limit with Some n -> List.filteri (fun i _ -> i < n) eligible | None -> eligible in
  let hits = List.filter_map (fun (r : Record.stored) -> if Label.le r.label ceiling then Some (Vault_types.recalled_of_record r) else None) taken in
  let redacted = List.filter_map (fun (r : Record.stored) -> if Label.le r.label ceiling then None else Some (Vault_types.redacted_of_record r)) taken in
  (hits, redacted)

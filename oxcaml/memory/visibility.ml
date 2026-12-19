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

(* Freeze one decision before sharing it with workers. The vault and
   the optional Vox adapter must agree on time, purpose and scope. *)
type facts = { inside : bool; unrestricted : bool; valid : bool; expired : bool; allowed : bool }

let with_facts v (r : Record.stored) decide =
  let allowed =
    r.purposes = [] || match v.purpose with Some p -> List.mem p r.purposes | None -> false
  in
  decide (r.space_id = v.space_id) (not r.quarantined || v.include_quarantined)
    (Record.is_valid_at r v.valid_at) (Record.is_expired_at r v.retention_at) allowed

let facts v r =
  with_facts v r (fun inside unrestricted valid expired allowed ->
      { inside; unrestricted; valid; expired; allowed })

let check v r : (unit, rejection) result =
  match with_facts v r Verified.verdict with
  | Outside -> Error Outside_space
  | Quarantined -> Error Quarantined
  | Invalid -> Error Not_valid
  | Expired -> Error Retention_expired
  | Denied -> Error Purpose_denied
  | Visible -> Ok ()

(* Report records above the ceiling as redacted stubs, or suppress them. A
   content-selected candidate set (text or entity filter, semantic ranking,
   graph neighborhood) must suppress, or a stub answers "does this hidden
   record match?". *)
type above = Report | Suppress

(* Resolve IDs only in the original snapshot, in order. A store can repeat
   an ID, so consume a separate visible occurrence for every proposed hit.
   Check the same facts and clearance before touching the payload. *)
let checked_hits records v ceiling limit ids =
  let invalid = Error (Error.Store (Backend "invalid content search result")) in
  let rec take acc left rows = function
    | [] -> Ok (List.rev acc, [])
    | _ when left = 0 -> invalid
    | id :: rest as wanted ->
        match rows with
        | [] -> invalid
        | (r : Record.stored) :: tail ->
            if r.id = id && check v r = Ok ()
               && Verified.disclosure (Label.le r.label ceiling) false = Reveal then
              take (Vault_types.recalled_of_record r :: acc) (left - 1) tail rest
            else take acc left tail wanted
  in
  take [] limit records ids

let split_visible records v ceiling limit above : Vault_types.recalled list * Vault_types.redacted list =
  let eligible =
    List.filter_map
      (fun (r : Record.stored) ->
        if check v r <> Ok () then None
        else match Verified.disclosure (Label.le r.label ceiling) (above = Report) with
          | Suppress -> None
          | Redact -> Some (Either.Right r)
          | Reveal -> Some (Either.Left r))
      records
  in
  let taken = match limit with Some n -> List.filteri (fun i _ -> i < n) eligible | None -> eligible in
  List.partition_map
    (function
      | Either.Left r -> Either.Left (Vault_types.recalled_of_record r)
      | Either.Right r -> Either.Right (Vault_types.redacted_of_record r))
    taken

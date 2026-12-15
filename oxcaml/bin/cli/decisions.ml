(* The JSONL decision log shared by `check --audit-log` and `replay`
   (`commands/replay.rs`): one serde-shaped [DecisionRecord] per line. *)

open Typesec

type record = {
  ts : string;
  subject : string;
  action : string;
  resource : string;
  purpose : string option;
  decision : string;
  reason : string option;
}

(* `decision_parts`: a delegation's rationale is its Display text. *)
let decision_parts = function
  | Policy.Allow -> ("allow", None)
  | Policy.Deny r -> ("deny", Some r)
  | Policy.Delegate d -> ("delegate", Some (Policy.delegation_to_string d))

let make ?(now = Unix.gettimeofday ()) ~subject ~action ~resource ~purpose result =
  let decision, reason = decision_parts result in
  { ts = Audit.format_timestamp now; subject; action; resource; purpose; decision; reason }

(* Struct field order, with `skip_serializing_if = "Option::is_none"`. *)
let fields r =
  let s v = Json.String v in
  let opt k = function Some v -> [ (k, s v) ] | None -> [] in
  [ ("ts", s r.ts); ("subject", s r.subject); ("action", s r.action); ("resource", s r.resource) ]
  @ opt "purpose" r.purpose
  @ [ ("decision", s r.decision) ]
  @ opt "reason" r.reason

let to_line r = Json.to_string (Json.Object (fields r))

(* `serde_json::from_str::<DecisionRecord>`: unknown fields are ignored,
   [purpose] / [reason] may be absent or null. The error text is serde's
   shape; only its first line ("malformed decision log line") is part of the
   CLI contract. *)
let of_line (line : string) : (record, string) result =
  let at = Printf.sprintf " at line 1 column %d" (String.length line) in
  match Json.parse line with
  | Error e -> Error e
  | Ok (Json.Object _ as o) -> (
      let describe = function
        | Json.Null -> "null"
        | Json.Bool b -> Printf.sprintf "boolean `%b`" b
        | Json.Number n -> Printf.sprintf "integer `%s`" (Json.number_to_string n)
        | Json.Array _ -> "sequence"
        | Json.Object _ -> "map"
        | Json.String s -> Printf.sprintf "string %S" s
      in
      let exception Bad of string in
      let str k =
        match Json.get k o with
        | Some (Json.String s) -> s
        | None -> raise (Bad (Printf.sprintf "missing field `%s`%s" k at))
        | Some v -> raise (Bad (Printf.sprintf "invalid type: %s, expected a string%s" (describe v) at))
      in
      let opt k =
        match Json.get k o with
        | None | Some Json.Null -> None
        | Some (Json.String s) -> Some s
        | Some v -> raise (Bad (Printf.sprintf "invalid type: %s, expected a string%s" (describe v) at))
      in
      try
        Ok
          { ts = str "ts"; subject = str "subject"; action = str "action"; resource = str "resource";
            purpose = opt "purpose"; decision = str "decision"; reason = opt "reason" }
      with Bad e -> Error e)
  | Ok v ->
      Error (Printf.sprintf "invalid type: %s, expected struct DecisionRecord%s"
               (match v with Json.Array _ -> "sequence" | Json.String _ -> "string" | Json.Null -> "null" | _ -> "value") at)

(* `append_record`: create if needed, append one line. The error is an
   anyhow chain (context first). *)
let append (path : string) (r : record) : (unit, string list) result =
  match Unix.openfile path [ Unix.O_WRONLY; Unix.O_APPEND; Unix.O_CREAT; Unix.O_CLOEXEC ] 0o666 with
  | exception Unix.Unix_error (e, _, _) -> Error [ "failed to open audit log " ^ path; Common.io_message e ]
  | fd ->
      let line = Bytes.of_string (to_line r ^ "\n") in
      let rec write off =
        if off < Bytes.length line then write (off + Unix.write fd line off (Bytes.length line - off))
      in
      Fun.protect ~finally:(fun () -> Unix.close fd) (fun () ->
          match write 0 with () -> Ok () | exception Unix.Unix_error (e, _, _) -> Error [ Common.io_message e ])

(* ---- replay ------------------------------------------------------------ *)

type change = { record : record; new_decision : string; new_reason : string option }

let replay (engine : Policy.engine) (records : record list) : int * change list =
  let changes =
    List.filter_map
      (fun r ->
        let result =
          Policy.check engine ~subject:r.subject ~action:r.action ~resource:r.resource (Common.request_context r.purpose)
        in
        let new_decision, new_reason = decision_parts result in
        if new_decision <> r.decision then Some { record = r; new_decision; new_reason } else None)
      records
  in
  (List.length records, changes)

(* `#[serde(flatten)] record`, then the new verdict. *)
let change_to_line c =
  Json.to_string
    (Json.Object
       (fields c.record
       @ [ ("new_decision", Json.String c.new_decision) ]
       @ match c.new_reason with Some r -> [ ("new_reason", Json.String r) ] | None -> []))

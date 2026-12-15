(* Portability probe for the js_of_ocaml / wasm_of_ocaml build: an int has
   32 (js) or 31 (wasm) bits there, not 63. Built natively and for both web
   targets; the dune rule feeds all three the same generated corpus and
   requires identical output. Each input line is "<kind> <payload>". *)

open Typesec
module M = Typesec_memory

let json s = match Json.parse s with Ok v -> Json.to_string v | Error e -> "ERR " ^ e

let time s =
  match M.Time.parse s with
  | None -> "NONE"
  | Some t ->
      String.concat " "
        [ M.Time.to_string t; M.Time.to_rfc3339 t; M.Time.to_string (M.Time.add_days t 400);
          M.Time.to_string (M.Time.add_nanos t 999_999_999); string_of_int (M.Time.compare t M.Time.unix_epoch) ]

let draft s =
  match Json.parse s with
  | Error e -> "ERR " ^ e
  | Ok v -> (
      match M.Record.draft_of_json v with
      | Error e -> "ERR " ^ e
      | Ok d -> M.Governed.draft_digest d ^ " " ^ Json.to_string (M.Record.draft_to_json d))

(* A fresh id's time prefix must be the current time, not an overflow. *)
let id () =
  let id = M.Space.next_id () in
  let micros = Int64.of_string ("0x" ^ String.sub id 4 16) in
  let now = Int64.of_float (Unix.gettimeofday () *. 1e6) in
  if String.length id = 44 && Int64.abs (Int64.sub now micros) < 60_000_000L then "id ok" else "id BAD " ^ id

let sample () =
  let d = M.Record.(draft M.Space.Semantic (text "hello") Operator |> valid_from (M.Time.ymd_hms 2026 1 2 3 4 5)) in
  Json.to_string (M.Record.draft_to_json d)

let () =
  try
    while true do
      let line = input_line stdin in
      let kind, payload =
        match String.index_opt line ' ' with
        | Some i -> (String.sub line 0 i, String.sub line (i + 1) (String.length line - i - 1))
        | None -> (line, "")
      in
      print_endline
        (match kind with
        | "json" -> json payload
        | "time" -> time payload
        | "draft" -> draft payload
        | "id" -> id ()
        | "sample" -> sample ()
        | k -> "unknown kind " ^ k)
    done
  with End_of_file -> ()

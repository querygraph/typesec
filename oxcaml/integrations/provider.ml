(* Shared HTTP plumbing for provider-backed policy engines
   ([typesec_integrations::provider::ProviderHttpEngine]): a [Bearer]-token
   JSON POST shell used by WorkOS FGA and Arcade, plus the
   [serde_json::from_value] reading of their small response structs (whose
   error text ends up in the deny reasons). *)

open Typesec
module D = Serde_de
module F = Serde_fmt

type t = { api_key : string; base_url : string; http : Typesec_http.client }

let rec trim_end_slashes s =
  if s <> "" && s.[String.length s - 1] = '/' then trim_end_slashes (String.sub s 0 (String.length s - 1)) else s

let create ?http ~api_key ~base_url () =
  let http = match http with Some h -> h | None -> Typesec_http.curl_client () in
  { api_key; base_url = trim_end_slashes base_url; http }

let base_url t = t.base_url

type error = Transport of string | Parse of string

(* A derived struct read from a [serde_json::Value]. [fields] are in
   declaration order as (name, optional): an optional field ([Option] with
   [#[serde(default)]]) may be missing from a map and from a short array.
   [set] converts one present field. Errors carry no position. *)
let from_value_struct ~name ~(fields : (string * bool) list) (v : Json.t) (set : string -> D.content -> unit) :
    (unit, string) result =
  let present = Hashtbl.create 4 in
  let set k c = Hashtbl.replace present k (); set k c in
  try
    (match D.content_of_json v with
     | D.C_map entries ->
         List.iter (fun (k, c) -> if List.mem_assoc k fields then set k c) entries;
         List.iter (fun (f, optional) -> if (not optional) && not (Hashtbl.mem present f) then F.missing_field f) fields
     | D.C_seq items ->
         let n = List.length fields in
         let rec go i fs items =
           match (fs, items) with
           | [], _ -> ()
           | (f, _) :: fs, c :: items -> set f c; go (i + 1) fs items
           | (_, optional) :: fs, [] -> if optional then go (i + 1) fs [] else F.invalid_length i (F.struct_with name n)
         in
         go 0 fields items;
         if List.length items > n then F.invalid_length (List.length items) "fewer elements in array"
     | c -> F.invalid_type (D.unexpected c) ("struct " ^ name));
    Ok ()
  with Serde_read.Error e -> Error (Serde_read.to_string e)

let c_bool = function D.C_bool b -> b | c -> F.invalid_type (D.unexpected c) "a boolean"

(* [bearer_post]: POST [body] to [url] with [Authorization: Bearer <key>]
   and read the JSON response with [parse]. *)
let bearer_post t ~url (body : Json.t) ~(parse : Json.t -> ('a, string) result) : ('a, error) result =
  let headers = [ ("Authorization", "Bearer " ^ t.api_key) ] in
  match t.http.post_json ~url ~headers body with
  | Error e -> Error (Transport e)
  | Ok value -> Result.map_error (fun e -> Parse e) (parse value)

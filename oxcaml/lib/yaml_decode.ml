(* Typed decoding of [Yaml.node]s, mirroring how serde_norway deserializes the
   Rust policy structs: unknown fields are ignored, `#[serde(default)]` fields
   may be absent, a null sequence is empty, and a *plain* scalar deserializes
   into a `String` field as its raw text (`rightOperand: 5` is "5"). Errors
   read like serde_norway's: "path: message at line L column C". *)

open Yaml

exception Decode_error of string

let is_null_plain s = s = "" || s = "~" || s = "null" || s = "Null" || s = "NULL"

(* serde_norway omits a location at the very start of the input. *)
let at_pos (n : node) msg =
  if n.line = 0 || (n.line = 1 && n.col = 1) then msg else Printf.sprintf "%s at line %d column %d" msg n.line n.col

let fail_at ~path (n : node) msg =
  raise (Decode_error (at_pos n (if path = "" then msg else path ^ ": " ^ msg)))

let child path key = if path = "" then key else path ^ "." ^ key

(* Rust `{:?}` of a string, for "invalid type: string \"x\"". *)
let debug_string s =
  let b = Buffer.create (String.length s + 2) in
  Buffer.add_char b '"';
  String.iter
    (function
      | '"' -> Buffer.add_string b "\\\"" | '\\' -> Buffer.add_string b "\\\\" | '\n' -> Buffer.add_string b "\\n"
      | '\t' -> Buffer.add_string b "\\t" | '\r' -> Buffer.add_string b "\\r" | c -> Buffer.add_char b c)
    s;
  Buffer.add_char b '"';
  Buffer.contents b

(* ---- YAML 1.2 core schema, as serde_norway resolves untagged scalars --- *)

let is_int s =
  let n = String.length s in
  let start = if n > 0 && (s.[0] = '-' || s.[0] = '+') then 1 else 0 in
  n > start && String.for_all (fun c -> c >= '0' && c <= '9') (String.sub s start (n - start))

let is_float s =
  (match float_of_string_opt s with Some _ -> true | None -> false)
  && String.for_all (fun c -> String.contains "0123456789+-.eE" c) s
  && String.exists (fun c -> c >= '0' && c <= '9') s

let is_bool s = List.mem s [ "true"; "True"; "TRUE"; "false"; "False"; "FALSE" ]

let describe (n : node) =
  match n.v with
  | Null_node -> "unit value"
  | Scalar (s, Plain) when is_null_plain s -> "unit value"
  | Scalar (s, Plain) when is_bool s -> Printf.sprintf "boolean `%s`" (String.lowercase_ascii s)
  | Scalar (s, Plain) when is_int s -> Printf.sprintf "integer `%s`" s
  | Scalar (s, Plain) when is_float s ->
      let f = float_of_string s in
      Printf.sprintf "floating point `%s`" (if Float.is_integer f then Printf.sprintf "%.0f" f else Printf.sprintf "%g" f)
  | Scalar (s, _) -> "string " ^ debug_string s
  | Seq _ -> "sequence"
  | Map _ -> "map"

let fields ~path ~(what : string) (n : node) : (string * node) list =
  match n.v with
  | Map fs ->
      let rec dup = function [] -> () | (k, _) :: rest -> if List.mem_assoc k rest then fail_at ~path n (Printf.sprintf "duplicate field `%s`" k) else dup rest in
      dup fs;
      fs
  (* serde_norway reads a document with no content as an empty mapping
     (only the root can be an absent value; `~` is a scalar). *)
  | Null_node when path = "" -> []
  | _ -> fail_at ~path n (Printf.sprintf "invalid type: %s, expected struct %s" (describe n) what)

(* serde_norway hands a String field the raw text of any scalar, null-like
   ones included (`name: ~` is the string "~"); an empty value is "". *)
let string_of ~path (n : node) : string =
  match n.v with
  | Scalar (s, _) -> s
  | Null_node -> ""
  | _ -> fail_at ~path n (Printf.sprintf "invalid type: %s, expected a string" (describe n))

let missing ~path (parent : node) key = fail_at ~path parent (Printf.sprintf "missing field `%s`" key)

let required_string ~path parent fs key =
  match List.assoc_opt key fs with None -> missing ~path parent key | Some n -> string_of ~path:(child path key) n

let optional_string ~path fs key =
  match List.assoc_opt key fs with
  | None -> None
  | Some { v = Null_node; _ } -> None
  | Some { v = Scalar (s, Plain); _ } when is_null_plain s -> None
  | Some n -> Some (string_of ~path:(child path key) n)

let seq_of ~path (n : node) : node list =
  match n.v with
  | Seq items -> items
  | Null_node -> [] (* an empty value is an empty sequence; `~` is not *)
  | _ -> fail_at ~path n (Printf.sprintf "invalid type: %s, expected a sequence" (describe n))

let list_items ~path key n f = List.mapi (fun i item -> f ~path:(Printf.sprintf "%s[%d]" (child path key) i) item) (seq_of ~path:(child path key) n)

(* `#[serde(default)] Vec<T>`: absent means empty. *)
let default_list ~path fs key f = match List.assoc_opt key fs with None -> [] | Some n -> list_items ~path key n f

let required_list ~path parent fs key f =
  match List.assoc_opt key fs with None -> missing ~path parent key | Some n -> list_items ~path key n f

let string_list ~path fs key = default_list ~path fs key (fun ~path n -> string_of ~path n)

let rec to_json (n : node) : Json.t =
  match n.v with
  | Null_node -> Json.Null
  | Scalar (s, Quoted) -> Json.String s
  | Scalar (s, Plain) ->
      if is_null_plain s then Json.Null
      else if is_bool s then Json.Bool (String.lowercase_ascii s = "true")
      else if is_int s then
        let t = if s.[0] = '+' then String.sub s 1 (String.length s - 1) else s in
        match Json.parse t with Ok (Json.Number _ as v) -> v | _ -> Json.String s
      else if is_float s then Json.Number (Json.Float (float_of_string s))
      else Json.String s
  | Seq items -> Json.Array (List.map to_json items)
  | Map fs ->
      List.iteri
        (fun i (k, _) ->
          if List.exists (fun (k', _) -> k' = k) (List.filteri (fun j _ -> j < i) fs) then
            raise (Decode_error (at_pos n (Printf.sprintf "duplicate entry with key %s" (debug_string k)))))
        fs;
      Json.obj (List.map (fun (k, v) -> (k, to_json v)) fs)

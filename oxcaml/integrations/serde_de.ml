(* serde's visitor protocol over [Serde_read]: the [Deserializer] methods of
   serde_json 1.0.157 that jsonwebtoken's types reach, serde's private
   [Content] buffer (untagged enums, flattened structs) with its
   [ContentDeserializer] rules, and serde_derive's struct visitors.

   A visitor lists the [visit_*] methods it implements; a missing one is
   serde's default, an [invalid_type] error. Errors a visitor raises carry no
   position until the enclosing deserialize method fixes it, after any
   container end it reads, exactly as serde_json orders the two. *)

module R = Serde_read
module F = Serde_fmt

type seq = { sr : R.t; mutable sfirst : bool }
type map = { mr : R.t; mutable mfirst : bool }

type 'a visitor = {
  expecting : string;
  v_bool : (bool -> 'a) option;
  v_u64 : (int64 -> 'a) option;
  v_i64 : (int64 -> 'a) option;
  v_f64 : (float -> 'a) option;
  v_str : (string -> 'a) option;
  v_unit : (unit -> 'a) option;
  v_seq : (seq -> 'a) option;
  v_map : (map -> 'a) option;
}

let visitor expecting =
  { expecting; v_bool = None; v_u64 = None; v_i64 = None; v_f64 = None; v_str = None; v_unit = None; v_seq = None; v_map = None }

let visit (f : ('b -> 'a) option) (u : F.unexpected) (v : 'a visitor) (x : 'b) : 'a =
  match f with Some f -> f x | None -> F.invalid_type u v.expecting

let visit_number v = function
  | R.U64 x -> visit v.v_u64 (F.Unsigned x) v x
  | R.I64 x -> visit v.v_i64 (F.Signed x) v x
  | R.F64 f -> visit v.v_f64 (F.Float f) v f

let unexpected_of_number = function R.U64 x -> F.Unsigned x | R.I64 x -> F.Signed x | R.F64 f -> F.Float f

(* ---- serde_json Deserializer ------------------------------------------- *)

let peek_value r = match R.parse_whitespace r with Some c -> c | None -> raise (R.peek_error r "EOF while parsing a value")

let peek_invalid_type r expecting =
  let u =
    match R.peek_or_null r with
    | 'n' -> R.eat r; R.parse_ident r "ull"; F.Unit
    | 't' -> R.eat r; R.parse_ident r "rue"; F.Bool true
    | 'f' -> R.eat r; R.parse_ident r "alse"; F.Bool false
    | '-' -> R.eat r; unexpected_of_number (R.parse_integer r false)
    | '0' .. '9' -> unexpected_of_number (R.parse_integer r true)
    | '"' -> R.eat r; F.Str (R.parse_str r)
    | '[' -> F.Seq
    | '{' -> F.Map
    | _ -> raise (R.peek_error r "expected value")
  in
  R.fixing r (fun () -> F.invalid_type u expecting)

(* [check_recursion!] around a container body, then its end check; both
   always run, and the body's error wins. *)
let container r body end_ =
  r.R.remaining_depth <- r.R.remaining_depth - 1;
  if r.R.remaining_depth = 0 then raise (R.peek_error r "recursion limit exceeded");
  R.eat r;
  let ret = try Ok (body ()) with R.Error e -> Error e in
  r.R.remaining_depth <- r.R.remaining_depth + 1;
  let fin = try Ok (end_ r) with R.Error e -> Error e in
  match (ret, fin) with Ok v, Ok () -> v | Error e, _ | _, Error e -> raise (R.Error e)

let seq_body r v () = visit v.v_seq F.Seq v { sr = r; sfirst = true }
let map_body r v () = visit v.v_map F.Map v { mr = r; mfirst = true }

let deserialize_any r v =
  let c = peek_value r in
  R.fixing r (fun () ->
      match c with
      | 'n' -> R.eat r; R.parse_ident r "ull"; visit v.v_unit F.Unit v ()
      | 't' -> R.eat r; R.parse_ident r "rue"; visit v.v_bool (F.Bool true) v true
      | 'f' -> R.eat r; R.parse_ident r "alse"; visit v.v_bool (F.Bool false) v false
      | '-' -> R.eat r; visit_number v (R.parse_integer r false)
      | '0' .. '9' -> visit_number v (R.parse_integer r true)
      | '"' -> R.eat r; let s = R.parse_str r in visit v.v_str (F.Str s) v s
      | '[' -> container r (seq_body r v) R.end_seq
      | '{' -> container r (map_body r v) R.end_map
      | _ -> raise (R.peek_error r "expected value"))

let deserialize_str r v =
  let c = peek_value r in
  R.fixing r (fun () ->
      match c with '"' -> R.eat r; let s = R.parse_str r in visit v.v_str (F.Str s) v s | _ -> peek_invalid_type r v.expecting)

let deserialize_number r v =
  let c = peek_value r in
  R.fixing r (fun () ->
      match c with
      | '-' -> R.eat r; visit_number v (R.parse_integer r false)
      | '0' .. '9' -> visit_number v (R.parse_integer r true)
      | _ -> peek_invalid_type r v.expecting)

let deserialize_unit r v =
  let c = peek_value r in
  R.fixing r (fun () ->
      match c with 'n' -> R.eat r; R.parse_ident r "ull"; visit v.v_unit F.Unit v () | _ -> peek_invalid_type r v.expecting)

let deserialize_seq r v =
  let c = peek_value r in
  R.fixing r (fun () -> match c with '[' -> container r (seq_body r v) R.end_seq | _ -> peek_invalid_type r v.expecting)

let deserialize_map r v =
  let c = peek_value r in
  R.fixing r (fun () -> match c with '{' -> container r (map_body r v) R.end_map | _ -> peek_invalid_type r v.expecting)

let deserialize_struct r v =
  let c = peek_value r in
  R.fixing r (fun () ->
      match c with
      | '[' -> container r (seq_body r v) R.end_seq
      | '{' -> container r (map_body r v) R.end_map
      | _ -> peek_invalid_type r v.expecting)

let deserialize_option r ~none ~some =
  match R.parse_whitespace r with Some 'n' -> R.eat r; R.parse_ident r "ull"; none () | _ -> some r

let next_element s de =
  let r = s.sr in
  let c = match R.parse_whitespace r with Some c -> c | None -> raise (R.peek_error r "EOF while parsing a list") in
  let has =
    if c = ']' then false
    else if s.sfirst then (s.sfirst <- false; true)
    else if c = ',' then begin
      R.eat r;
      match R.parse_whitespace r with
      | Some ']' -> raise (R.peek_error r "trailing comma")
      | Some _ -> true
      | None -> raise (R.peek_error r "EOF while parsing a value")
    end
    else raise (R.peek_error r "expected `,` or `]`")
  in
  if has then Some (de r) else None

(* [next_key_seed] with serde_json's [MapKey]: the key string. *)
let next_key m =
  let r = m.mr in
  let c = match R.parse_whitespace r with Some c -> c | None -> raise (R.peek_error r "EOF while parsing an object") in
  let has =
    if c = '}' then false
    else if m.mfirst then (m.mfirst <- false; if c = '"' then true else raise (R.peek_error r "key must be a string"))
    else if c = ',' then begin
      R.eat r;
      match R.parse_whitespace r with
      | Some '"' -> true
      | Some '}' -> raise (R.peek_error r "trailing comma")
      | Some _ -> raise (R.peek_error r "key must be a string")
      | None -> raise (R.peek_error r "EOF while parsing a value")
    end
    else raise (R.peek_error r "expected `,` or `}`")
  in
  if has then (R.eat r; Some (R.parse_str r)) else None

let next_value m de = R.parse_object_colon m.mr; de m.mr

(* A derived unit-variant enum ([deserialize_enum]). *)
let deserialize_unit_enum r ~variants =
  let ident r =
    deserialize_str r
      { (visitor "variant identifier") with v_str = Some (fun s -> if List.mem s variants then s else F.unknown_variant s variants) }
  in
  match R.parse_whitespace r with
  | Some '{' ->
      r.R.remaining_depth <- r.R.remaining_depth - 1;
      if r.R.remaining_depth = 0 then raise (R.peek_error r "recursion limit exceeded");
      R.eat r;
      let ret =
        try
          let v = ident r in
          R.parse_object_colon r;
          deserialize_unit r { (visitor "unit") with v_unit = Some Fun.id };
          Ok v
        with R.Error e -> Error e
      in
      r.R.remaining_depth <- r.R.remaining_depth + 1;
      let v = match ret with Ok v -> v | Error e -> raise (R.Error e) in
      (match R.parse_whitespace r with
       | Some '}' -> R.eat r; v
       | Some _ -> raise (R.error r "expected value")
       | None -> raise (R.error r "EOF while parsing an object"))
  | Some '"' -> ident r
  | Some _ -> raise (R.peek_error r "expected value")
  | None -> raise (R.peek_error r "EOF while parsing a value")

(* ---- primitive visitors ------------------------------------------------- *)

let string r = deserialize_str r { (visitor "a string") with v_str = Some Fun.id }
let option f r = deserialize_option r ~none:(fun () -> None) ~some:(fun r -> Some (f r))

let vec f r =
  let rec all s acc = match next_element s f with Some x -> all s (x :: acc) | None -> List.rev acc in
  deserialize_seq r { (visitor "a sequence") with v_seq = Some (fun s -> all s []) }

(* [usize] on a 64-bit target: the unsigned value as an [int64]. *)
let usize r =
  deserialize_number r
    { (visitor "usize") with
      v_u64 = Some Fun.id;
      v_i64 = Some (fun x -> if Int64.compare x 0L >= 0 then x else F.invalid_value (F.Signed x) "usize") }

(* ---- serde_derive struct visitors -------------------------------------- *)

type field = { name : string; seq_default : bool; set : R.t -> unit }

let struct_visitor ~name (fields : field list) : unit visitor =
  let n = List.length fields in
  let visit_map m =
    let seen = Hashtbl.create 8 in
    let rec loop () =
      match next_key m with
      | None -> ()
      | Some k ->
          (match List.find_opt (fun f -> f.name = k) fields with
           | Some f ->
               if Hashtbl.mem seen k then F.duplicate_field k;
               Hashtbl.add seen k ();
               next_value m f.set
           | None -> next_value m R.ignore_value);
          loop ()
    in
    loop ()
  in
  let visit_seq s =
    List.iteri
      (fun i f -> match next_element s f.set with Some () -> () | None -> if not f.seq_default then F.invalid_length i (F.struct_with name n))
      fields
  in
  { (visitor ("struct " ^ name)) with v_map = Some visit_map; v_seq = Some visit_seq }

(* ---- serde's Content ---------------------------------------------------- *)

type content =
  | C_bool of bool
  | C_u64 of int64
  | C_i64 of int64
  | C_f64 of float
  | C_string of string
  | C_unit
  | C_seq of content list
  | C_map of (string * content) list (* JSON keys are always strings *)

let rec content r =
  let rec elems s acc = match next_element s content with Some x -> elems s (x :: acc) | None -> C_seq (List.rev acc) in
  let rec entries m acc =
    match next_key m with Some k -> let v = next_value m content in entries m ((k, v) :: acc) | None -> C_map (List.rev acc)
  in
  deserialize_any r
    { expecting = "any value";
      v_bool = Some (fun b -> C_bool b);
      v_u64 = Some (fun x -> C_u64 x);
      v_i64 = Some (fun x -> C_i64 x);
      v_f64 = Some (fun f -> C_f64 f);
      v_str = Some (fun s -> C_string s);
      v_unit = Some (fun () -> C_unit);
      v_seq = Some (fun s -> elems s []);
      v_map = Some (fun m -> entries m []) }

(* [serde_json::Value] seen through [Content] (from_value). *)
let rec content_of_json : Typesec.Json.t -> content = function
  | Typesec.Json.Null -> C_unit
  | Bool b -> C_bool b
  | Number (Int s) when s <> "" && s.[0] = '-' -> C_i64 (Int64.of_string s)
  | Number (Int s) -> C_u64 (Int64.of_string ("0u" ^ s))
  | Number (Float f) -> C_f64 f
  | String s -> C_string s
  | Array l -> C_seq (List.map content_of_json l)
  | Object l -> C_map (List.map (fun (k, v) -> (k, content_of_json v)) l)

let unexpected = function
  | C_bool b -> F.Bool b
  | C_u64 x -> F.Unsigned x
  | C_i64 x -> F.Signed x
  | C_f64 f -> F.Float f
  | C_string s -> F.Str s
  | C_unit -> F.Unit
  | C_seq _ -> F.Seq
  | C_map _ -> F.Map

(* ContentDeserializer rules. *)
let c_string ?(expecting = "a string") = function C_string s -> s | c -> F.invalid_type (unexpected c) expecting
let c_option f = function C_unit -> None | c -> Some (f c)
let c_seq f = function C_seq l -> List.map f l | c -> F.invalid_type (unexpected c) "a sequence"

(* A unit-variant enum. [by_ref]: through [ContentRefDeserializer] (an
   untagged variant attempt), whose unit check refuses an empty map. *)
let c_unit_enum ?(by_ref = false) ~variants c =
  let ident s = if List.mem s variants then s else F.unknown_variant s variants in
  match c with
  | C_string s -> ident s
  | C_map [ (k, v) ] -> (
      let s = ident k in
      match v with C_unit -> s | C_map [] when not by_ref -> s | other -> F.invalid_type (unexpected other) "unit")
  | C_map _ -> F.invalid_value F.Map "map with a single key"
  | other -> F.invalid_type (unexpected other) "string or map"

(* A derived struct's [visit_map] over buffered entries: each known field
   once, in entry order, its value handed to [set] before the next entry is
   looked at; unknown ones are skipped. *)
let c_struct ~(known : string list) (entries : (string * content) list) (set : string -> content -> unit) =
  let seen = Hashtbl.create 8 in
  List.iter
    (fun (k, v) -> if List.mem k known then (if Hashtbl.mem seen k then F.duplicate_field k; Hashtbl.add seen k (); set k v))
    entries

(* Run [f], turning any deserialization error into [None] (an untagged
   variant attempt). *)
let attempt f = try Some (f ()) with R.Error _ -> None

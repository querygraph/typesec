(* JSON Schema validation for tool `args_schema`s, matching the messages and
   keyword order of the Rust `jsonschema` 0.26 crate (draft 2020-12) for the
   keywords implemented here. A schema that uses a validation keyword this
   module does not implement is *refused at bind time*: an unchecked
   constraint must not pass as a checked one. Annotation-only keywords
   (title, description, default, examples, format, ...) are ignored, as the
   crate ignores them. *)

open Json

exception Invalid of string (* schema error, at bind time *)

let unsupported =
  [ "unevaluatedProperties"; "unevaluatedItems"; "dependentSchemas"; "dependencies"; "$dynamicRef";
    "$recursiveRef"; "minContains"; "maxContains"; "additionalItems"; "contentSchema" ]

type t = { root : Json.t; regexes : (string, Re.re) Hashtbl.t }

let show = Json.to_string
let plural n one many = Printf.sprintf "%s %s" (number_to_string n) (if n = Int "1" then one else many)

let to_float = function Int s -> float_of_string s | Float f -> f
let is_integer = function Int _ -> true | Float f -> Float.is_integer f

let rec equal a b =
  match (a, b) with
  | Number x, Number y -> to_float x = to_float y
  | Array xs, Array ys -> List.length xs = List.length ys && List.for_all2 equal xs ys
  | Object xs, Object ys ->
      List.length xs = List.length ys && List.for_all2 (fun (k, v) (k', v') -> k = k' && equal v v') xs ys
  | _ -> a = b

let type_matches t v =
  match (t, v) with
  | "null", Null | "boolean", Bool _ | "string", String _ | "array", Array _ | "object", Object _ -> true
  | "number", Number _ -> true
  | "integer", Number n -> is_integer n
  | _ -> false

let resolve (root : Json.t) (ref_ : string) : Json.t =
  match Utf8.strip_prefix ~prefix:"#" ref_ with
  | None -> raise (Invalid (Printf.sprintf "unsupported remote reference '%s'" ref_))
  | Some "" -> root
  | Some ptr ->
      let segs = match String.split_on_char '/' ptr with "" :: rest -> rest | _ -> raise (Invalid (Printf.sprintf "Pointer '%s' does not exist" ptr)) in
      let unescape s =
        let b = Buffer.create (String.length s) and i = ref 0 in
        while !i < String.length s do
          (if s.[!i] = '~' && !i + 1 < String.length s && s.[!i + 1] = '1' then (Buffer.add_char b '/'; incr i)
           else if s.[!i] = '~' && !i + 1 < String.length s && s.[!i + 1] = '0' then (Buffer.add_char b '~'; incr i)
           else Buffer.add_char b s.[!i]);
          incr i
        done;
        Buffer.contents b
      in
      List.fold_left
        (fun node seg ->
          let seg = unescape seg in
          match node with
          | Object _ -> ( match get seg node with Some v -> v | None -> raise (Invalid (Printf.sprintf "Pointer '%s' does not exist" ptr)))
          | Array items -> (
              match int_of_string_opt seg with
              | Some i when i >= 0 && i < List.length items -> List.nth items i
              | _ -> raise (Invalid (Printf.sprintf "Pointer '%s' does not exist" ptr)))
          | _ -> raise (Invalid (Printf.sprintf "Pointer '%s' does not exist" ptr)))
        root segs

(* ---- bind-time checks (the crate's meta-schema validation, in part) ---- *)

let rec check_schema t (s : Json.t) =
  match s with
  | Bool _ -> ()
  | Object fields ->
      List.iter
        (fun (k, v) ->
          if List.mem k unsupported then raise (Invalid (Printf.sprintf "unsupported keyword '%s'" k));
          let nonneg () =
            match v with
            | Number n when is_integer n && to_float n >= 0.0 -> ()
            | Number n when to_float n < 0.0 -> raise (Invalid (show v ^ " is less than the minimum of 0"))
            | _ -> raise (Invalid (show v ^ " is not of type \"integer\""))
          in
          match k with
          | "type" ->
              let ok n = List.mem n [ "null"; "boolean"; "object"; "array"; "number"; "string"; "integer" ] in
              let valid = match v with String n -> ok n | Array ts -> List.for_all (function String n -> ok n | _ -> false) ts | _ -> false in
              if not valid then raise (Invalid (show v ^ " is not valid under any of the schemas listed in the 'anyOf' keyword"))
          | "minLength" | "maxLength" | "minItems" | "maxItems" | "minProperties" | "maxProperties" -> nonneg ()
          | "pattern" -> ( match v with String p -> ignore (regex t p) | _ -> raise (Invalid (show v ^ " is not of type \"string\"")))
          | "required" -> ( match v with Array xs when List.for_all (function String _ -> true | _ -> false) xs -> () | _ -> raise (Invalid (show v ^ " is not of type \"array\"")))
          | "properties" | "$defs" | "definitions" | "patternProperties" | "dependentRequired" -> (
              match v with
              | Object kv ->
                  List.iter (fun (pk, sub) -> if k = "patternProperties" then ignore (regex t pk); if k <> "dependentRequired" then check_schema t sub) kv
              | _ -> raise (Invalid (show v ^ " is not of type \"object\"")))
          | "items" | "additionalProperties" | "not" | "if" | "then" | "else" | "contains" | "propertyNames" -> check_schema t v
          | "allOf" | "anyOf" | "oneOf" | "prefixItems" -> (
              match v with Array (_ :: _ as xs) -> List.iter (check_schema t) xs | _ -> raise (Invalid (show v ^ " is not of type \"array\"")))
          | "$ref" -> ( match v with String r -> ignore (resolve t.root r) | _ -> raise (Invalid (show v ^ " is not of type \"string\"")))
          | "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" | "multipleOf" -> (
              match v with Number _ -> () | _ -> raise (Invalid (show v ^ " is not of type \"number\"")))
          | _ -> ())
        fields
  | other -> raise (Invalid (show other ^ " is not of types \"boolean\", \"object\""))

and regex t p =
  match Hashtbl.find_opt t.regexes p with
  | Some r -> r
  | None -> (
      match Re.compile (Re.Perl.re p) with
      | r -> Hashtbl.replace t.regexes p r; r
      | exception _ -> raise (Invalid (Printf.sprintf "%s is not a \"regex\"" (show (String p)))))

let compile (schema : Json.t) : (t, string) result =
  let t = { root = schema; regexes = Hashtbl.create 4 } in
  match check_schema t schema with () -> Ok t | exception Invalid e -> Error e

(* ---- validation: the first error, keywords in key order ---------------- *)

exception Fail of string

let fail msg = raise (Fail msg)

let rec validate t (s : Json.t) (v : Json.t) : unit =
  match s with
  | Bool true -> ()
  | Bool false -> fail ("False schema does not allow " ^ show v)
  | Object fields ->
      let has k = List.mem_assoc k fields in
      let combined = has "additionalProperties" && (has "properties" || has "patternProperties") in
      List.iter (fun (k, kv) -> keyword t fields combined k kv v) fields
  | _ -> ()

and keyword t fields combined k kv v =
  let num = function Number n -> Some n | _ -> None in
  match (k, kv, v) with
  | "type", String ty, _ -> if not (type_matches ty v) then fail (Printf.sprintf "%s is not of type %s" (show v) (show kv))
  | "type", Array tys, _ ->
      let names = List.sort compare (List.filter_map as_string tys) in
      if not (List.exists (fun n -> type_matches n v) names) then
        fail (Printf.sprintf "%s is not of types %s" (show v) (String.concat ", " (List.map (fun n -> show (String n)) names)))
  | "enum", Array opts, _ -> if not (List.exists (equal v) opts) then fail (Printf.sprintf "%s is not one of %s" (show v) (show kv))
  | "const", _, _ -> if not (equal kv v) then fail (show kv ^ " was expected")
  | "minLength", Number n, String s ->
      if float_of_int (Array.length (Utf8.decode s)) < to_float n then fail (Printf.sprintf "%s is shorter than %s" (show v) (plural n "character" "characters"))
  | "maxLength", Number n, String s ->
      if float_of_int (Array.length (Utf8.decode s)) > to_float n then fail (Printf.sprintf "%s is longer than %s" (show v) (plural n "character" "characters"))
  | "pattern", String p, String s -> if not (Re.execp (regex t p) s) then fail (Printf.sprintf "%s does not match %s" (show v) (show kv))
  | "minimum", Number m, Number x -> if to_float x < to_float m then fail (Printf.sprintf "%s is less than the minimum of %s" (show v) (show kv))
  | "maximum", Number m, Number x -> if to_float x > to_float m then fail (Printf.sprintf "%s is greater than the maximum of %s" (show v) (show kv))
  | "exclusiveMinimum", Number m, Number x ->
      if to_float x <= to_float m then fail (Printf.sprintf "%s is less than or equal to the minimum of %s" (show v) (show kv))
  | "exclusiveMaximum", Number m, Number x ->
      if to_float x >= to_float m then fail (Printf.sprintf "%s is greater than or equal to the maximum of %s" (show v) (show kv))
  | "multipleOf", Number m, Number x ->
      let ok =
        match (m, x) with
        | Int a, Int b -> (match (Int64.of_string_opt a, Int64.of_string_opt b) with Some a, Some b when a <> 0L -> Int64.rem b a = 0L | _ -> Float.is_integer (to_float x /. to_float m))
        | _ -> Float.is_integer (to_float x /. to_float m)
      in
      if not ok then fail (Printf.sprintf "%s is not a multiple of %s" (show v) (show kv))
  | "minItems", Number n, Array xs -> if float_of_int (List.length xs) < to_float n then fail (Printf.sprintf "%s has less than %s" (show v) (plural n "item" "items"))
  | "maxItems", Number n, Array xs -> if float_of_int (List.length xs) > to_float n then fail (Printf.sprintf "%s has more than %s" (show v) (plural n "item" "items"))
  | "uniqueItems", Bool true, Array xs ->
      let rec dup = function [] -> false | x :: rest -> List.exists (equal x) rest || dup rest in
      if dup xs then fail (show v ^ " has non-unique elements")
  | "minProperties", Number n, Object kv ->
      if float_of_int (List.length kv) < to_float n then fail (Printf.sprintf "%s has less than %s" (show v) (plural n "property" "properties"))
  | "maxProperties", Number n, Object kv ->
      if float_of_int (List.length kv) > to_float n then fail (Printf.sprintf "%s has more than %s" (show v) (plural n "property" "properties"))
  | "required", Array names, Object kv ->
      List.iter (function String n when not (List.mem_assoc n kv) -> fail (show (String n) ^ " is a required property") | _ -> ()) names
  | "dependentRequired", Object deps, Object kv ->
      List.iter
        (fun (p, req) ->
          if List.mem_assoc p kv then
            match req with
            | Array names -> List.iter (function String n when not (List.mem_assoc n kv) -> fail (show (String n) ^ " is a required property") | _ -> ()) names
            | _ -> ())
        deps
  | "properties", Object props, Object kv when not combined ->
      List.iter (fun (p, sub) -> match List.assoc_opt p kv with Some x -> validate t sub x | None -> ()) props
  | "patternProperties", Object pats, Object kv when not combined ->
      List.iter (fun (key, x) -> List.iter (fun (p, sub) -> if Re.execp (regex t p) key then validate t sub x) pats) kv
  | "additionalProperties", extra, Object kv ->
      let props = match List.assoc_opt "properties" fields with Some (Object p) -> p | _ -> [] in
      let pats = match List.assoc_opt "patternProperties" fields with Some (Object p) -> p | _ -> [] in
      List.iter
        (fun (key, x) ->
          let matched_pats = List.filter (fun (p, _) -> Re.execp (regex t p) key) pats in
          (match List.assoc_opt key props with Some sub -> validate t sub x | None -> ());
          List.iter (fun (_, sub) -> validate t sub x) matched_pats;
          if (not (List.mem_assoc key props)) && matched_pats = [] then
            match extra with
            | Bool false when combined ->
                (* the crate reports the first unexpected key, in key order *)
                fail (Printf.sprintf "Additional properties are not allowed ('%s' was unexpected)" key)
            | _ -> validate t extra x)
        kv;
  | "propertyNames", sub, Object kv -> List.iter (fun (key, _) -> validate t sub (String key)) kv
  | "items", sub, Array xs ->
      let skip = match List.assoc_opt "prefixItems" fields with Some (Array p) -> List.length p | _ -> 0 in
      List.iteri (fun i x -> if i >= skip then validate t sub x) xs
  | "prefixItems", Array subs, Array xs -> List.iteri (fun i x -> if i < List.length subs then validate t (List.nth subs i) x) xs
  | "contains", sub, Array xs ->
      if not (List.exists (fun x -> valid t sub x) xs) then fail (Printf.sprintf "None of %s are valid under the given schema" (show v))
  | "allOf", Array subs, _ -> List.iter (fun sub -> validate t sub v) subs
  | "anyOf", Array subs, _ ->
      if not (List.exists (fun sub -> valid t sub v) subs) then
        fail (show v ^ " is not valid under any of the schemas listed in the 'anyOf' keyword")
  | "oneOf", Array subs, _ -> (
      match List.length (List.filter (fun sub -> valid t sub v) subs) with
      | 1 -> ()
      | 0 -> fail (show v ^ " is not valid under any of the schemas listed in the 'oneOf' keyword")
      | _ -> fail (show v ^ " is valid under more than one of the schemas listed in the 'oneOf' keyword"))
  | "not", sub, _ -> if valid t sub v then fail (Printf.sprintf "%s is not allowed for %s" (show sub) (show v))
  | "if", cond, _ ->
      let branch = if valid t cond v then List.assoc_opt "then" fields else List.assoc_opt "else" fields in
      Option.iter (fun sub -> validate t sub v) branch
  | "$ref", String r, _ -> validate t (resolve t.root r) v
  | _ -> ignore num

and valid t s v = match validate t s v with () -> true | exception Fail _ -> false

let check (t : t) (v : Json.t) : (unit, string) result =
  match validate t t.root v with () -> Ok () | exception Fail e -> Error e | exception Invalid e -> Error e

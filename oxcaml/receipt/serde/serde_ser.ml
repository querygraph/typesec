module Json = Typesec.Json

let str s =
  let b = Buffer.create (String.length s + 2) in
  Json.escape_into b s;
  Buffer.contents b

let u64 v = Printf.sprintf "%Lu" v
let int = string_of_int
let list f items = "[" ^ String.concat "," (List.map f items) ^ "]"

let obj fields =
  let b = Buffer.create 128 in
  Buffer.add_char b '{';
  let first = ref true in
  List.iter
    (fun (name, value) ->
      match value with
      | None -> ()
      | Some v ->
          if not !first then Buffer.add_char b ',';
          first := false;
          Json.escape_into b name;
          Buffer.add_char b ':';
          Buffer.add_string b v)
    fields;
  Buffer.add_char b '}';
  Buffer.contents b

let string_map pairs =
  let sorted = List.sort (fun (a, _) (b, _) -> String.compare a b) pairs in
  obj (List.map (fun (k, v) -> (k, Some (str v))) sorted)

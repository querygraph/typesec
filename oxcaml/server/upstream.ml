(* The proxy's upstream HTTP leg over libcurl: one buffered request, with
   the final response's status, headers and body. *)

type response = { status : int; headers : (string * string) list; body : string }

external perform : string -> string -> string array -> string -> int -> (int * string * string, string) result
  = "typesec_upstream_perform"

(* curl drops a header given as "name:" and sends an empty one as "name;";
   "Expect:" suppresses curl's own 100-continue handshake, which the Rust
   client (reqwest) never performs. *)
let header_lines headers =
  let line (k, v) = if v = "" then k ^ ";" else k ^ ": " ^ v in
  let has_expect = List.exists (fun (k, _) -> String.lowercase_ascii k = "expect") headers in
  Array.of_list (List.map line headers @ if has_expect then [] else [ "Expect:" ])

(* Header names are case-insensitive; like the `http` crate, keep them
   lowercase. Folded continuation lines are not produced by HTTP/1.1
   servers and are dropped. *)
let parse_headers (block : string) =
  String.split_on_char '\n' block
  |> List.filter_map (fun line ->
         let line = if String.ends_with ~suffix:"\r" line then String.sub line 0 (String.length line - 1) else line in
         if String.starts_with ~prefix:"HTTP/" line then None
         else
           match String.index_opt line ':' with
           | Some i when i > 0 ->
               Some
                 ( String.lowercase_ascii (String.sub line 0 i),
                   String.trim (String.sub line (i + 1) (String.length line - i - 1)) )
           | _ -> None)

let request ~timeout ~meth ~url ~headers ~body : (response, string) result =
  match perform meth url (header_lines headers) body timeout with
  | Ok (status, head, body) -> Ok { status; headers = parse_headers head; body }
  | Error e -> Error e

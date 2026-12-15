(* What every subcommand shares (`commands/engine.rs` plus anyhow's error
   report): format detection, engine loading, the request context, the
   verdict exit code, and Rust-shaped file IO errors. *)

open Typesec

(* An anyhow error: the outermost context first, then its causes. [main]
   prints it as Rust's `Error: {:?}` and exits 1. *)
exception Failed of string list

let fail msg = raise (Failed [ msg ])
let fail_ctx ctx cause = raise (Failed [ ctx; cause ])

(* `.with_context(..)` on a fallible step. *)
let context ctx = function Ok v -> v | Error cause -> fail_ctx ctx cause
let ok = function Ok v -> v | Error e -> fail e

let report (chain : string list) =
  match chain with
  | [] -> "Error: "
  | [ msg ] -> "Error: " ^ msg
  | top :: [ cause ] -> Printf.sprintf "Error: %s\n\nCaused by:\n    %s" top cause
  | top :: causes ->
      Printf.sprintf "Error: %s\n\nCaused by:\n%s" top
        (String.concat "\n" (List.mapi (fun i c -> Printf.sprintf "%5d: %s" i c) causes))

(* Rust's io::Error display: "<strerror> (os error N)". *)
let io_message (e : Unix.error) =
  let os code msg = Printf.sprintf "%s (os error %d)" msg code in
  match e with
  | Unix.ENOENT -> os 2 "No such file or directory"
  | Unix.EACCES -> os 13 "Permission denied"
  | Unix.EISDIR -> os 21 "Is a directory"
  | Unix.ENOTDIR -> os 20 "Not a directory"
  | Unix.EEXIST -> os 17 "File exists"
  | Unix.ENOSPC -> os 28 "No space left on device"
  | Unix.EROFS -> os 30 "Read-only file system"
  | Unix.EIO -> os 5 "Input/output error"
  | e -> Unix.error_message e

(* `std::fs::read_to_string`. *)
let read_file (path : string) : (string, string) result =
  match Unix.openfile path [ Unix.O_RDONLY; Unix.O_CLOEXEC ] 0 with
  | exception Unix.Unix_error (e, _, _) -> Error (io_message e)
  | fd when (Unix.fstat fd).st_kind = Unix.S_DIR ->
      (* open succeeds on a directory; Rust's read then fails *)
      Unix.close fd;
      Error (io_message Unix.EISDIR)
  | fd -> (
      let ic = Unix.in_channel_of_descr fd in
      match In_channel.input_all ic with
      | s ->
          close_in_noerr ic;
          if String.is_valid_utf_8 s then Ok s else Error "stream did not contain valid UTF-8"
      | exception Sys_error _ ->
          close_in_noerr ic;
          Error (io_message Unix.EIO))

let read_or_fail path = ok (read_file path)

(* ---- commands/engine.rs ------------------------------------------------ *)

let detect_format explicit yaml =
  let has s = Utf8.contains ~haystack:yaml ~needle:s in
  match explicit with
  | Some f -> Some f
  | None when has "graph_policy:" || has "\"graph_policy\"" -> Some "graph"
  | None when has "roles:" -> Some "rbac"
  | None when has "policies:" -> Some "odrl"
  | None -> None

let undetected = "Could not detect policy format. Use --format rbac, --format odrl, or --format graph"

let load_engine fmt yaml : (Policy.engine, string) result =
  match fmt with
  | Some "rbac" -> Result.map Rbac.engine (Rbac.of_yaml yaml)
  | Some "odrl" -> Result.map Odrl.engine (Odrl.of_yaml yaml)
  | Some "graph" -> Result.map Graph_policy.engine (Graph_policy.of_yaml yaml)
  | _ -> Error undetected

let request_context = function None -> Policy.empty_context | Some p -> Policy.with_purpose p Policy.empty_context
let code_for_result = function Policy.Allow -> 0 | Policy.Deny _ -> 1 | Policy.Delegate _ -> 2

(* Read a policy file, detect its format and load its engine, failing like
   the Rust commands; [ctx] is the `with_context` text of the read, if any. *)
let load_policy ?read_context ~format path =
  let yaml = match read_context with Some c -> context c (read_file path) | None -> read_or_fail path in
  let fmt = detect_format format yaml in
  (fmt, ok (load_engine fmt yaml))

let decode_yaml (src : string) (decode : Yaml.node -> 'a) : ('a, string) result =
  match Yaml.parse src with
  | Error e -> Error e
  | Ok root -> ( try Ok (decode root) with Yaml_decode.Decode_error e -> Error e)

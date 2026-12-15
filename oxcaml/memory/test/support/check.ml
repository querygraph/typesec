(* The test harness for the memory port: each Rust #[test] is a named
   function; a failure prints its name and the run exits 1 (no alcotest on
   the OxCaml switch). *)

let failures = ref 0

exception Failed of string

let fail fmt = Printf.ksprintf (fun s -> raise (Failed s)) fmt
let check name cond = if not cond then fail "%s" name

(* Unwrap an [Ok], failing the test with [to_string] of the error. *)
let ok ?(to_string = fun _ -> "<error>") name = function Ok v -> v | Error e -> fail "%s: unexpected error %s" name (to_string e)
let err name = function Error e -> e | Ok _ -> fail "%s: expected an error" name
let some name = function Some v -> v | None -> fail "%s: expected Some" name

let eq_str name ~expected actual =
  if expected <> actual then fail "%s: expected %S, got %S" name expected actual

let contains ~haystack ~needle =
  let n = String.length haystack and m = String.length needle in
  let rec go i = i + m <= n && (String.sub haystack i m = needle || go (i + 1)) in
  m = 0 || go 0

let run (suite : string) (tests : (string * (unit -> unit)) list) =
  let before = !failures in
  List.iter
    (fun (name, f) ->
      try f () with
      | Failed m -> incr failures; Printf.printf "FAIL %s/%s: %s\n%!" suite name m
      | e -> incr failures; Printf.printf "FAIL %s/%s: exception %s\n%!" suite name (Printexc.to_string e))
    tests;
  Printf.printf "%s: %d tests, %d failures\n%!" suite (List.length tests) (!failures - before)

let finish () = if !failures > 0 then exit 1

(* A minimal test harness (no alcotest on this switch): named tests, checks
   that count failures, and a process exit status for dune. Plus the fixture
   engines every ported Rust test module redefines (AllowAll, DenyAll,
   DelegateAll), kept in one place here. *)

open Typesec

let failures = ref 0
let passed = ref 0
let current = ref ""

let fail fmt =
  Printf.ksprintf
    (fun msg ->
      incr failures;
      Printf.printf "FAIL %s: %s\n%!" !current msg)
    fmt

let check what cond = if not cond then fail "%s" what
let eq_str what got expected = if got <> expected then fail "%s: got %S, expected %S" what got expected
let eq_int what got expected = if got <> expected then fail "%s: got %d, expected %d" what got expected
let contains ~sub s = Astring_like.contains ~sub s

let test name f =
  current := name;
  let before = !failures in
  (try f () with e -> fail "raised %s" (Printexc.to_string e));
  if !failures = before then incr passed

let finish suite =
  if !failures > 0 then begin
    Printf.printf "%s: %d failure(s), %d test(s) passed\n%!" suite !failures !passed;
    exit 1
  end
  else Printf.printf "%s: all %d tests passed\n%!" suite !passed

let get_ok what = function Ok v -> v | Error _ -> failwith (what ^ ": unexpected Error")
let get_error what = function Error e -> e | Ok _ -> failwith (what ^ ": unexpected Ok")

(* ---- fixture engines ---------------------------------------------------- *)

let allow_all = Policy.of_fun (fun ~subject:_ ~action:_ ~resource:_ _ -> Policy.Allow)
let deny_all reason = Policy.of_fun (fun ~subject:_ ~action:_ ~resource:_ _ -> Policy.Deny reason)
let delegate_all = Policy.of_fun (fun ~subject:_ ~action:_ ~resource:_ _ -> Policy.delegate "test" "abstain")

let rbac yaml = Rbac.engine (get_ok "rbac policy parses" (Rbac.of_yaml yaml))
let odrl yaml = Odrl.engine (get_ok "odrl policy parses" (Odrl.of_yaml yaml))

let is_allow = function Policy.Allow -> true | _ -> false
let is_deny = function Policy.Deny _ -> true | _ -> false
let is_delegate = function Policy.Delegate _ -> true | _ -> false

(* ---- Lean goldens -------------------------------------------------------- *)

let golden_dir () =
  let rec up dir n =
    let candidate = Filename.concat dir "proofs/lean/golden" in
    if Sys.file_exists candidate then candidate
    else if n = 0 then failwith "proofs/lean/golden not found"
    else up (Filename.dirname dir) (n - 1)
  in
  up (Sys.getcwd ()) 8

let golden_lines name =
  In_channel.with_open_bin (Filename.concat (golden_dir ()) name) In_channel.input_lines
  |> List.filter (fun l -> l <> "")

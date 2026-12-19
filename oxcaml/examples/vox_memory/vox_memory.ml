(* The store supplies the ranking, Vox selects the visible IDs and the
   vault returns the corresponding records after checking each one. *)
open Typesec
open Typesec_memory

let policy =
  {|
roles:
  - name: keeper
    permissions: [read, write]
    resources: ["memory/**"]
  - name: reader
    permissions: [read]
    resources: ["memory/user:alice/**"]
assignments:
  - subject: "agent:keeper"
    roles: [keeper]
  - subject: "agent:reader"
    roles: [reader]
|}

let require message value = if not value then failwith message
let ok = function Ok v -> v | Error e -> failwith (Error.to_string e)
let ids result = List.map (fun (hit : Recall.recalled) -> hit.id) result.Recall.hits

let () =
  let engine = Rbac.engine (Result.get_ok (Rbac.of_yaml policy)) in
  let space = Space.create "user:alice" "profile" in
  let resource = Space.resource_id space in
  let cap (type p) (perm : p Perm.t) subject : (p, Space.resource) Capability.t =
    match Capability.mint perm engine ~subject ~resource () with
    | Ok value -> value
    | Error e -> failwith (Capability.error_to_string e)
  in
  let write = cap Perm.write "agent:keeper" and read = cap Perm.read "agent:reader" in
  require "reader acquired write permission"
    (Result.is_error (Capability.mint Perm.write engine ~subject:"agent:reader" ~resource ()));
  print_endline "Reader write denied";
  let store, _ = Store.in_memory () in
  let queries = ref 0 and reads = ref [] in
  let query (q : Store.query) =
    incr queries;
    require "limit reached storage before disclosure" (q.limit = None);
    store.query q
  in
  let store = { store with query } in
  Vault.add_audit_sink (fun event ->
      match event.action with
      | "memory:read" | "memory:read_candidates" -> reads := event.action :: !reads
      | _ -> ());
  let serial = Vault.create store |> Vault.with_policy engine in
  let parallel ?pool ~jobs ~grain () =
    Typesec_vox.create_vault ?pool ~jobs ~grain store |> Vault.with_policy engine
  in
  let vault = parallel ~jobs:2 ~grain:1 () in
  let ctx = Policy.empty_context in
  let elsewhere = Space.create "user:bob" "profile" in
  require "wrong-space read reached the store"
    (Result.is_error (Vault.recall vault elsewhere read (Recall.text "Espresso") ctx Label.public)
     && !queries = 0 && !reads = []);
  let remember label text =
    let draft = Record.draft Space.Profile (Record.text text) Record.Operator in
    ok (Vault.remember vault space write (Record.with_label label draft))
  in
  let c = remember Label.Public "C. Espresso roast" in
  let b = remember Label.Public "B. Espresso beans" in
  let audited action run =
    reads := [];
    let result = ok (run ()) in
    require "expected one audit event for this read" (!reads = [action]);
    result
  in
  let recall backend request clearance =
    audited "memory:read" (fun () -> Vault.recall backend space read request ctx clearance)
  in
  let exercise first =
    let check backend ceiling limit expected =
      let request = { (Recall.text "Espresso") with limit } in
      let answer = recall backend request ceiling in
      require "wrong visible prefix or leaked stub"
        (ids answer = expected && answer.redacted = []);
      require "serial and parallel vaults disagree" (answer = recall serial request ceiling)
    in
    let compare backend =
      List.iter (fun (limit, expected) -> check backend Label.public limit expected)
        [Some 0, []; Some 1, [b]; Some 2, [b; c]; Some 4, [b; c]; None, [b; c]];
      check backend Label.internal (Some 1) [first]
    in
    compare (parallel ~jobs:1 ~grain:1 ());
    compare vault;
    Aurox.Parallel.with_pool (fun pool ->
        compare (parallel ~pool ~jobs:2 ~grain:2 ());
        compare (parallel ~pool ~jobs:3 ~grain:1 ()))
  in
  exercise b;
  let a = remember Label.Internal "A. Espresso preference" in
  let listing = recall vault Recall.all Label.public in
  require "the listing must account for the hidden record"
    (ids listing = [b; c] && List.map (fun r -> r.Recall.r_id) listing.redacted = [a]);
  print_endline "Public listing returned B, C and one redacted stub";
  (* Knowing A's ID permits a stub. Searching for a word must hide even the match. *)
  let hits, stubs =
    audited "memory:read_candidates" (fun () ->
        Vault.recall_ids_at vault space read [a] (Time.now ()) Label.Public ctx)
  in
  require "a public lookup of A must return only its stub" (hits = [] && stubs = listing.redacted);
  exercise a;
  print_endline "Public text search returned B, with or without A";
  print_endline "Internal text search returned A";
  print_endline "Inline, fresh and pooled searches agree"

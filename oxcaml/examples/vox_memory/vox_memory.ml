(* A trusted in-memory store records one authorized, ranked candidate
   list for the demonstration. The public caller sees only the vault's
   reply. Do not return the captured records through an agent tool. *)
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
  let latest = ref None in
  let query q =
    let result = store.query q in
    Result.iter (fun rows -> latest := Some (q, rows)) result;
    result
  in
  let vault = Vault.create { store with query } |> Vault.with_policy engine in
  let ctx = Policy.empty_context in
  let elsewhere = Space.create "user:bob" "profile" in
  require "wrong-space read reached the store"
    (Result.is_error (Vault.recall vault elsewhere read Recall.all ctx Label.public) && !latest = None);
  let remember label text =
    let draft = Record.draft Space.Profile (Record.text text) Record.Operator in
    ok (Vault.remember vault space write (Record.with_label label draft))
  in
  let c = remember Label.Public "C. Espresso roast" in
  let b = remember Label.Public "B. Espresso beans" in
  let content () =
    latest := None;
    let request = { (Recall.text "Espresso") with limit = Some 1 } in
    let result = ok (Vault.recall vault space read request ctx Label.public) in
    let q, rows = Option.get !latest in
    require "vault cut off candidates or disclosed a stub"
      (q.limit = None && result.redacted = [] && ids result = [b]);
    (* No retention deadlines in this fixture. Freeze the vault's
       actual query time for both clocks. *)
    let at = Option.get q.valid_at in
    let visibility =
      Visibility.create ~space_id:resource ~purpose:ctx.purpose ~valid_at:at ~retention_at:at
        ~include_quarantined:q.include_quarantined
    in
    (rows, Typesec_vox.freeze visibility rows)
  in
  let before, plain = content () in
  let a = remember Label.Internal "A. Espresso preference" in
  let direct = ok (Vault.recall vault space read Recall.all ctx Label.public) in
  require "direct lookup should account for the hidden record"
    (ids direct = [b; c] && List.map (fun r -> r.Recall.r_id) direct.redacted = [a]);
  print_endline "Public listing returned B, C and one redacted stub";
  let after, ranked = content () in
  require "unexpected store order"
    (List.map Record.id before = [b; c] && List.map Record.id after = [a; b; c]);
  let request = { (Recall.text "Espresso") with limit = Some 1 } in
  let internal = ok (Vault.recall vault space read request ctx Label.internal) in
  require "internal vault search" (ids internal = [a] && internal.redacted = []);
  let exercise ?pool ~jobs ~grain () =
    let search ~limit ~ceiling rows = Typesec_vox.search ?pool ~jobs ~grain ~limit ~ceiling rows in
    List.iter (fun (limit, expected) ->
        List.iter (fun rows ->
            require "hidden match changed the public prefix"
              (search ~limit ~ceiling:Label.public rows = expected))
          [plain; ranked])
      [0, []; 1, [b]; 2, [b; c]; 4, [b; c]];
    require "wrong first match at internal clearance"
      (search ~limit:1 ~ceiling:Label.internal ranked = ids internal)
  in
  exercise ~jobs:1 ~grain:1 ();
  exercise ~jobs:2 ~grain:1 ();
  Aurox.Parallel.with_pool (fun pool ->
      exercise ~pool ~jobs:2 ~grain:2 ();
      exercise ~pool ~jobs:3 ~grain:1 ());
  print_endline "Public text search returned B, with or without A";
  print_endline "Internal text search returned A";
  print_endline "Inline, fresh and pooled searches agree"

(* Exercise the adapter from real stored metadata, including cases the
   store normally filters out before returning a candidate list. *)
open Typesec
open Typesec_memory

let space = Space.create "user:alice" "profile"
let other = Space.create "user:bob" "profile"
let store = fst (Store.in_memory ())
let vault = Vault.create store

let engine =
  Rbac.engine
    (Result.get_ok (Rbac.of_yaml {|
roles:
  - name: writer
    permissions: [read, write]
    resources: ["memory/**"]
assignments:
  - subject: agent
    roles: [writer]
|}))

let add ?(where = space) ?(origin = Record.Operator) ?(edit = Fun.id) label =
  let write =
    Result.get_ok (Capability.mint Perm.write engine ~subject:"agent" ~resource:(Space.resource_id where) ())
  in
  let draft =
    Record.draft Space.Profile (Record.text "match") origin
    |> Record.with_label label |> Record.valid_from Time.unix_epoch |> edit
  in
  let id = Result.get_ok (Vault.remember vault where write draft) in
  Option.get (Result.get_ok (store.get id))

let () =
  let at = Time.of_seconds 10L and later = Time.of_seconds 11L in
  let ready = add Public and secret = add Secret in
  let blocked =
    [ add ~where:other Public; add ~origin:Record.Model_text Internal;
      add ~edit:(Record.valid_from later) Public;
      Record.with_invalid_at (Some at) ready;
      add ~edit:(Record.expires_at at) Public;
      add ~edit:(Record.for_purposes ["research"]) Public ]
  in
  let vis ~purpose ~include_quarantined =
    Visibility.create ~space_id:(Space.resource_id space) ~purpose ~valid_at:at
      ~retention_at:at ~include_quarantined
  in
  let rows = secret :: blocked @ [ready; ready] in
  let freeze view = Typesec_vox.freeze view rows in
  let standard = freeze (vis ~purpose:None ~include_quarantined:false) in
  let check msg ceiling snapshot expected =
    let result = Typesec_vox.search ~jobs:4 ~grain:2 ~limit:16 ~ceiling snapshot in
    if result <> List.map Record.id expected then failwith msg
  in
  check "public order and duplicates" Label.public standard [ready; ready];
  check "all five refusal conditions" Label.secret standard [secret; ready; ready];
  let expanded = freeze (vis ~purpose:(Some "research") ~include_quarantined:true) in
  check "purpose and quarantine" Label.internal expanded
    [List.nth blocked 1; List.nth blocked 5; ready; ready];
  check "stable snapshot" Label.public standard [ready; ready];

  (* Supply a ranking with duplicates, including an invalidated record
     with exactly the same ID as a later valid one. *)
  let last = add Public in
  let read =
    Result.get_ok (Capability.mint Perm.read engine ~subject:"agent" ~resource:(Space.resource_id space) ())
  in
  let request = { Recall.all with entity = Some "tea"; valid_at = Some at } in
  let ranked rows = { store with query = (fun _ -> Ok rows) } in
  let compare rows =
    let store = ranked rows in
    let serial = Vault.create store in
    let parallel = Typesec_vox.create_vault ~jobs:3 ~grain:2 store in
    let queries = [request; { request with include_quarantined = true }; Recall.all] in
    List.iter (fun (q : Recall.query) ->
        List.iter (fun limit ->
            let run v ceiling =
              Result.get_ok (Vault.recall v space read { q with limit } Policy.empty_context ceiling)
            in
            let equal ceiling =
              if run serial ceiling <> run parallel ceiling then failwith "different vault responses"
            in
            equal Label.public;
            equal Label.internal;
            equal Label.secret)
          [Some (-1); Some 0; Some 1; Some 2; Some max_int; None])
      queries
  in
  compare [];
  compare (rows @ [last]);

  let reject rows limit ids =
    let select _ _ ~ceiling:_ ~limit:_ = ids in
    let vault = Vault.create_with_content_search select (ranked rows) in
    match Vault.recall vault space read { request with limit } Policy.empty_context Label.public with
    | Error (Store (Backend "invalid content search result")) -> ()
    | _ -> failwith "a faulty selector escaped the vault check"
  in
  List.iter (fun r -> reject [r] None [Record.id r]) (secret :: blocked);
  let first = Record.id ready and final = Record.id last in
  reject [ready] None ["missing"];
  reject [ready] None [first; first];
  reject [ready; last] None [final; first];
  reject [ready; last] (Some 1) [first; final];
  reject [ready] (Some 0) [first];
  (* A selector may omit a hit. This distinguishes a live selection from
     an implementation that silently recomputes the full serial result. *)
  let only_last _ _ ~ceiling:_ ~limit:_ = [final] in
  let vault = Vault.create_with_content_search only_last (ranked [ready; last]) in
  let result = Result.get_ok (Vault.recall vault space read request Policy.empty_context Label.public) in
  if List.map (fun (h : Recall.recalled) -> h.id) result.hits <> [final] then failwith "ignored selector"

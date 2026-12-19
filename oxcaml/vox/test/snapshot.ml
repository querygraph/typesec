(* Exercise the adapter from real stored metadata, including cases the
   store normally filters out before returning a candidate list. *)
open Typesec
open Typesec_memory

let space = Space.create "user:alice" "profile"
let other = Space.create "user:bob" "profile"
let store = fst (Store.in_memory ())
let vault = Vault.create store

let add ?(where = space) ?(origin = Record.Operator) ?(edit = Fun.id) label =
  let engine =
    Rbac.engine
      (Result.get_ok (Rbac.of_yaml {|
roles:
  - name: writer
    permissions: [write]
    resources: ["memory/**"]
assignments:
  - subject: agent
    roles: [writer]
|}))
  in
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
  check "stable snapshot" Label.public standard [ready; ready]

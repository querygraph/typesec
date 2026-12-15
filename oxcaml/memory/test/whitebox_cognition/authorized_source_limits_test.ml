(* `cognition/tests/authorized_source_limits.rs`. *)

open Typesec
open Check
open Fixture

type source_payload = Metadata | Entity | Provenance

let payload_name = function Metadata -> "Metadata" | Entity -> "Entity" | Provenance -> "Provenance"

(* `Map::insert` on the sorted attribute map. *)
let insert_attribute k v attrs =
  List.sort (fun (a, _) (b, _) -> String.compare a b) ((k, v) :: List.remove_assoc k attrs)

let set_source_payload (r : Record.stored) payload value : Record.stored =
  match payload with
  | Metadata -> { r with content = { r.content with attributes = insert_attribute "padding" (Json.String value) r.content.attributes } }
  | Entity -> { r with entities = [ Record.entity value "test" ] }
  | Provenance -> { r with provenance = Record.Guarded_tool { tool = value; call_id = None } }

let authorized_projection_bytes r = Limits.authorized_source_projection_bytes r

let assert_authorized_record_boundary payload =
  let name = payload_name payload in
  let f = create () in
  let r = set_source_payload (record f.store f.source) payload "" in
  let base = authorized_projection_bytes r in
  let padding = Limits.max_source_bytes - base in
  check "fixture projection fits source budget" (padding >= 0);
  let r = set_source_payload r payload (String.make padding 'x') in
  eq_int ("exact " ^ name ^ " projection envelope") ~expected:Limits.max_source_bytes (authorized_projection_bytes r);
  let exact = Limits.new_budget () in
  check ("exact " ^ name) (Result.is_ok (Limits.try_add_record exact r));
  let r = set_source_payload r payload (String.make (padding + 1) 'x') in
  eq_int ("over-limit " ^ name ^ " projection envelope") ~expected:(Limits.max_source_bytes + 1) (authorized_projection_bytes r);
  let over = Limits.new_budget () in
  expect_apply_err ("over " ^ name) (Error.Limit_exceeded "source bytes") (Limits.try_add_record over r)

let authorized_record_metadata_bytes_are_fully_bounded () = assert_authorized_record_boundary Metadata
let authorized_record_entity_bytes_are_fully_bounded () = assert_authorized_record_boundary Entity
let authorized_record_provenance_bytes_are_fully_bounded () = assert_authorized_record_boundary Provenance

let oversized_authorized_record_stops_before_loading_another_clone () =
  let f = create () in
  let r = record f.store f.source in
  Hashtbl.replace f.store.records f.source
    { r with provenance = Record.Guarded_tool { tool = String.make (Limits.max_source_bytes + 1) 'x'; call_id = None } };
  let never_read = "mem-never-read" in
  let before_gets = f.store.get_calls in
  expect_cognition "source bytes" (Error.Limit_exceeded "source bytes")
    (Validate.load_sources f.vault f.space [ f.source; never_read ] "research" (Time.now ()));
  eq_int "gets" ~expected:(before_gets + 1) f.store.get_calls

let source_loading_stops_at_the_first_aggregate_byte_overflow () =
  let f = create () in
  let template = some "source record" (ok "store" (f.cs.base.get f.source)) in
  let source_ids = List.init 3 (fun i -> Printf.sprintf "mem-large-%d" i) in
  List.iter
    (fun id ->
      let r = { template with id; content = { template.content with text = String.make (Limits.max_source_bytes / 2) 'x' } } in
      ignore (ok "large source" (f.cs.base.put r)))
    source_ids;
  let read : Perm.read Vault.cap = mint Perm.read f.space f.context in
  let before = f.store.get_calls in
  expect_cognition "source bytes" (Error.Limit_exceeded "source bytes")
    (Apply.cognition_source_manifest f.vault f.space read source_ids f.context);
  eq_int "gets" ~expected:2 (f.store.get_calls - before)

let tests =
  [ ("authorized_record_metadata_bytes_are_fully_bounded", authorized_record_metadata_bytes_are_fully_bounded);
    ("authorized_record_entity_bytes_are_fully_bounded", authorized_record_entity_bytes_are_fully_bounded);
    ("authorized_record_provenance_bytes_are_fully_bounded", authorized_record_provenance_bytes_are_fully_bounded);
    ("oversized_authorized_record_stops_before_loading_another_clone", oversized_authorized_record_stops_before_loading_another_clone);
    ("source_loading_stops_at_the_first_aggregate_byte_overflow", source_loading_stops_at_the_first_aggregate_byte_overflow) ]

(* store.rs, store/grust.rs, index.rs and conformance.rs tests. *)

open Check

let jan1 = Time.ymd_hms 2024 1 1 0 0 0

let rec_ ?(space_id = "memory/user:alice/profile") ?(entities = []) id label text =
  Record.assemble ~id ~space_id ~kind:Space.Semantic ~label ~quarantined:false
    ~entities:(List.map (fun (n, k) -> Record.entity n k) entities)
    ~provenance:Record.Operator ~governed_source_scope:None ~observed_at:jan1 ~valid_from:jan1 ~expires_at:None
    ~purposes:[] ~content:(Record.text text)

let q = Store.empty_query
let get_ok name r = ok ~to_string:Error.store_to_string name r

let max_label_filters_out_hotter_records () =
  let q = { q with max_label = Some Label.Internal } in
  check "public" (Store.matches q (rec_ "m1" Label.Public "x"));
  check "internal" (Store.matches q (rec_ "m1" Label.Internal "x"));
  check "sensitive" (not (Store.matches q (rec_ "m1" Label.Sensitive "x")));
  check "secret" (not (Store.matches q (rec_ "m1" Label.Secret "x")))

let text_and_quarantine_filters () =
  let t = { q with text_contains = Some "VENICE" } in
  check "case-insensitive" (Store.matches t (rec_ "m1" Label.Public "Alice lives in Venice"));
  check "no match" (not (Store.matches t (rec_ "m1" Label.Public "Bob lives in Rome")));
  let quarantined = { (rec_ "m2" Label.Public "injected") with quarantined = true } in
  check "quarantine excluded by default" (not (Store.matches q quarantined));
  check "included when asked" (Store.matches { q with include_quarantined = true } quarantined)

let text_filter_preserves_unicode_lowercase_semantics () =
  check "unicode" (Store.matches { q with text_contains = Some "CAF\xc3\x89" } (rec_ "m1" Label.Public "Rendez-vous au caf\xc3\xa9"));
  check "empty needle" (Store.matches { q with text_contains = Some "" } (rec_ "m2" Label.Public "anything"))

let purpose_filter_allows_untagged_and_overlapping () =
  let p = { q with any_purpose = [ "support" ] } in
  let tagged = { (rec_ "m1" Label.Public "x") with purposes = [ "support" ] } in
  let other = { (rec_ "m2" Label.Public "y") with purposes = [ "analytics" ] } in
  check "purpose overlaps" (Store.matches p tagged);
  check "purpose disjoint" (not (Store.matches p other));
  check "untagged serves any purpose" (Store.matches p (rec_ "m3" Label.Public "z"))

let in_memory_store_roundtrips_and_invalidates () =
  let store, len = Store.in_memory () in
  get_ok "put" (store.put (rec_ "m1" Label.Internal "Alice in Venice"));
  get_ok "put" (store.put (rec_ "m2" Label.Sensitive "SSN 123"));
  check "len" (len () = 2);
  let hits = get_ok "query" (store.query { q with max_label = Some Label.Internal }) in
  check "only the Internal record is at/below ceiling" (List.length hits = 1);
  get_ok "invalidate" (store.invalidate "m1" (Time.now ()));
  let live = get_ok "query" (store.query q) in
  check "invalidated records are excluded by default" (List.for_all (fun (r : Record.stored) -> r.id <> "m1") live);
  check "tombstone existing" (get_ok "tombstone" (store.tombstone "m2"));
  check "tombstone unknown" (not (get_ok "tombstone" (store.tombstone "nope")))

let in_memory_store_limit_preserves_rank_order () =
  let store, _ = Store.in_memory () in
  List.iter (fun id -> get_ok "put" (store.put (rec_ id Label.Public id))) [ "m1"; "m4"; "m2"; "m3" ];
  let limited = get_ok "query" (store.query { q with limit = Some 2 }) in
  check "rank order" (List.map (fun (r : Record.stored) -> r.id) limited = [ "m4"; "m3" ]);
  check "limit 0" (get_ok "query" (store.query { q with limit = Some 0 }) = [])

(* Port-only: invalidation is history, a repeat never rewrites it. *)
let reinvalidation_keeps_the_first_instant () =
  let store, _ = Store.in_memory () in
  get_ok "put" (store.put (rec_ "m1" Label.Public "x"));
  get_ok "first" (store.invalidate "m1" jan1);
  get_ok "second" (store.invalidate "m1" (Time.now ()));
  let r = some "record" (get_ok "get" (store.get "m1")) in
  check "first invalid_at stands" (r.invalid_at = Some jan1);
  check "unknown id is a backend error" (store.invalidate "nope" jan1 = Error (Error.Backend "no record nope"))

(* ---- graph store -------------------------------------------------------- *)

let grec id text entities = rec_ ~space_id:"memory/user:alice/semantic" ~entities id Label.Internal text
let ids_mem id ids = List.mem id ids

let crud_and_query_match_the_in_memory_semantics () =
  let store = Graph_store.create () in
  get_ok "put" (store.put (grec "m1" "Alice works at ACME" [ ("Alice", "person"); ("ACME", "org") ]));
  get_ok "put" (store.put (grec "m2" "unrelated" []));
  check "all" (List.length (get_ok "query" (store.query q)) = 2);
  let by_entity = get_ok "query" (store.query { q with entity = Some "ACME" }) in
  check "by entity" (List.map (fun (r : Record.stored) -> r.id) by_entity = [ "m1" ]);
  check "get" (get_ok "get" (store.get "m1") <> None);
  check "tombstone" (get_ok "tombstone" (store.tombstone "m1"));
  check "gone" (get_ok "get" (store.get "m1") = None)

let neighborhood_walks_the_entity_graph_to_records () =
  let store = Graph_store.create () in
  get_ok "put" (store.put (grec "m1" "Alice works at ACME" [ ("Alice", "person"); ("ACME", "org") ]));
  get_ok "put" (store.put (grec "m2" "ACME is based in Venice" [ ("ACME", "org"); ("Venice", "place") ]));
  get_ok "put" (store.put (grec "m3" "Venice hosts the Biennale" [ ("Venice", "place") ]));
  get_ok "put" (store.put (grec "m4" "totally unrelated" [ ("Zeta", "thing") ]));
  get_ok "link" (store.link ~from:"ACME" ~rel:"based_in" ~to_:"Venice" "m2");
  let direct = get_ok "hood" (store.neighborhood "ACME" 0) in
  check "m1" (ids_mem "m1" direct);
  check "m2" (ids_mem "m2" direct);
  check "Venice not reached at 0 hops" (not (ids_mem "m3" direct));
  let one_hop = get_ok "hood" (store.neighborhood "ACME" 1) in
  check "Venice records reached at 1 hop" (ids_mem "m3" one_hop);
  check "Zeta never reached" (not (ids_mem "m4" one_hop))

let tombstone_prunes_relations () =
  let store = Graph_store.create () in
  get_ok "put" (store.put (grec "m2" "ACME in Venice" [ ("ACME", "org") ]));
  get_ok "link" (store.link ~from:"ACME" ~rel:"based_in" ~to_:"Venice" "m2");
  ignore (get_ok "tombstone" (store.tombstone "m2"));
  check "ACME reaches nothing" (get_ok "hood" (store.neighborhood "Venice" 1) = [])

(* Port-only: flat stores have no graph. *)
let flat_store_has_no_graph () =
  let store, _ = Store.in_memory () in
  check "link" (store.link ~from:"a" ~rel:"r" ~to_:"b" "m" = Error Error.Unsupported);
  check "neighborhood" (store.neighborhood "a" 1 = Error Error.Unsupported)

(* ---- keyword index ------------------------------------------------------ *)

let index_ok name r = ok ~to_string:Index.error_to_string name r

let keyword_index_ranks_by_overlap_and_breaks_ties_by_id () =
  let ix = Index.keyword () in
  index_ok "m1" (ix.index "m1" Label.Internal "Alice lives in Venice");
  index_ok "m2" (ix.index "m2" Label.Internal "Venice hosts the Biennale");
  index_ok "m3" (ix.index "m3" Label.Internal "Bob likes tea");
  let hits = index_ok "search" (ix.search "where in Venice does Alice live" 10) in
  check "two overlapping tokens beats one" (List.nth hits 0 = "m1");
  check "then m2" (List.nth hits 1 = "m2");
  check "no overlap, no hit" (not (List.mem "m3" hits));
  check "limit respected" (List.length (index_ok "search" (ix.search "venice" 1)) = 1);
  check "empty query, no hits" (index_ok "search" (ix.search "" 10) = [])

let remove_prunes_and_reindex_replaces () =
  let ix = Index.keyword () in
  index_ok "m1" (ix.index "m1" Label.Secret "hunter2 password");
  check "found" (List.length (index_ok "search" (ix.search "hunter2" 10)) = 1);
  index_ok "remove" (ix.remove "m1");
  check "removed" (index_ok "search" (ix.search "hunter2" 10) = []);
  index_ok "remove unknown" (ix.remove "m1");
  index_ok "m2" (ix.index "m2" Label.Public "old text");
  index_ok "m2" (ix.index "m2" Label.Public "new words entirely");
  check "reindex replaces" (index_ok "search" (ix.search "old" 10) = []);
  check "new tokens" (List.length (index_ok "search" (ix.search "entirely" 10)) = 1)

(* Port-only: the outbox coalesces by id and acks exactly. *)
let outbox_coalesces_by_record_id () =
  let o = Index.in_memory_outbox () in
  index_ok "push" (o.push (Index.Upsert "a"));
  index_ok "push" (o.push (Index.Upsert "b"));
  index_ok "push" (o.push (Index.Remove "a"));
  check "coalesced" (index_ok "pending" (o.pending ()) = [ Index.Upsert "b"; Index.Remove "a" ]);
  index_ok "ack" (o.ack (Index.Upsert "b"));
  check "acked" (index_ok "pending" (o.pending ()) = [ Index.Remove "a" ])

(* ---- conformance -------------------------------------------------------- *)

let in_memory_store_conforms () =
  ok ~to_string:Fun.id "conforms" (Conformance.run_store_conformance (fst (Store.in_memory ())) ~graph:false)

let grust_store_conforms_including_graph_cases () =
  ok ~to_string:Fun.id "conforms" (Conformance.run_store_conformance (Graph_store.create ()) ~graph:true)

let corpus_is_versioned_and_parses () =
  let c = Conformance.parse_corpus () in
  check "version" (c.c_schema_version = Conformance.schema_version);
  check "records" (List.length c.records >= 7);
  check "queries" (c.queries <> []);
  check "neighborhoods" (c.neighborhoods <> [])

(* Port-only: a store that widens a filter fails loudly, naming the case. *)
let widening_store_fails_conformance () =
  let base, _ = Store.in_memory () in
  let leaky = { base with query = (fun q -> base.query { q with Store.max_label = None }) } in
  match Conformance.run_store_conformance leaky ~graph:false with
  | Ok () -> fail "a label-widening store passed"
  | Error m -> check m (contains ~haystack:m ~needle:"label_ceiling_internal")

let tests =
  [ ("max_label_filters_out_hotter_records", max_label_filters_out_hotter_records);
    ("text_and_quarantine_filters", text_and_quarantine_filters);
    ("text_filter_preserves_unicode_lowercase_semantics", text_filter_preserves_unicode_lowercase_semantics);
    ("purpose_filter_allows_untagged_and_overlapping", purpose_filter_allows_untagged_and_overlapping);
    ("in_memory_store_roundtrips_and_invalidates", in_memory_store_roundtrips_and_invalidates);
    ("in_memory_store_limit_preserves_rank_order", in_memory_store_limit_preserves_rank_order);
    ("reinvalidation_keeps_the_first_instant", reinvalidation_keeps_the_first_instant);
    ("crud_and_query_match_the_in_memory_semantics", crud_and_query_match_the_in_memory_semantics);
    ("neighborhood_walks_the_entity_graph_to_records", neighborhood_walks_the_entity_graph_to_records);
    ("tombstone_prunes_relations", tombstone_prunes_relations);
    ("flat_store_has_no_graph", flat_store_has_no_graph);
    ("keyword_index_ranks_by_overlap_and_breaks_ties_by_id", keyword_index_ranks_by_overlap_and_breaks_ties_by_id);
    ("remove_prunes_and_reindex_replaces", remove_prunes_and_reindex_replaces);
    ("outbox_coalesces_by_record_id", outbox_coalesces_by_record_id);
    ("in_memory_store_conforms", in_memory_store_conforms);
    ("grust_store_conforms_including_graph_cases", grust_store_conforms_including_graph_cases);
    ("corpus_is_versioned_and_parses", corpus_is_versioned_and_parses);
    ("widening_store_fails_conformance", widening_store_fails_conformance) ]

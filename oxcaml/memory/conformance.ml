(* The backend conformance harness (`conformance.rs`): "Marciana-compatible"
   as a test, not a claim. A store runs through the embedded, versioned
   fixture corpus (the Rust crate's own `corpus.json`, embedded at build
   time); expectations compare as sets. Passing is not a security
   attestation for untrusted storage. *)

let schema_version = 1

type query_case = { name : string; query : Store.query; expect : string list }
type link_case = { from : string; rel : string; to_ : string; record : string }
type neighborhood_case = { n_name : string; entity : string; hops : int; n_expect : string list }

type corpus = {
  c_schema_version : int;
  records : Record.stored list;
  queries : query_case list;
  links : link_case list;
  neighborhoods : neighborhood_case list;
}

let query_case v =
  let fs = Serde.fields ~known:[] "QueryCase" v in
  { name = Serde.req fs "name" Serde.string;
    expect = Serde.req fs "expect" (Serde.list Serde.string);
    query =
      { Store.empty_query with
        space_id = Serde.opt fs "space_id" Serde.string; kind = Serde.opt fs "kind" Record.kind_of_json;
        max_label = Serde.opt fs "max_label" Record.label_of_json; valid_at = Serde.opt fs "valid_at" Serde.time;
        entity = Serde.opt fs "entity" Serde.string; text_contains = Serde.opt fs "text_contains" Serde.string;
        any_purpose = Serde.with_default fs "any_purpose" [] (Serde.list Serde.string);
        include_quarantined = Serde.with_default fs "include_quarantined" false Serde.bool } }

let link_case v =
  let fs = Serde.fields ~known:[] "LinkCase" v in
  let s k = Serde.req fs k Serde.string in
  { from = s "from"; rel = s "rel"; to_ = s "to"; record = s "record" }

let neighborhood_case v =
  let fs = Serde.fields ~known:[] "NeighborhoodCase" v in
  { n_name = Serde.req fs "name" Serde.string; entity = Serde.req fs "entity" Serde.string; hops = Serde.req fs "hops" Serde.u8;
    n_expect = Serde.req fs "expect" (Serde.list Serde.string) }

let corpus_of_json v =
  let fs = Serde.fields ~known:[] "Corpus" v in
  { c_schema_version = Serde.req fs "schema_version" Serde.u32;
    records = Serde.req fs "records" (Serde.list Record.stored_of_json);
    queries = Serde.req fs "queries" (Serde.list query_case); links = Serde.req fs "links" (Serde.list link_case);
    neighborhoods = Serde.req fs "neighborhoods" (Serde.list neighborhood_case) }

let parse_corpus () : corpus =
  match Serde.of_string corpus_of_json Conformance_corpus.json with
  | Ok c ->
      if c.c_schema_version <> schema_version then failwith "corpus schema version drifted from the constant";
      c
  | Error e -> failwith ("embedded corpus parses: " ^ e)

exception Deviation of string

let fail fmt = Printf.ksprintf (fun s -> raise (Deviation s)) fmt
let ok what = function Ok v -> v | Error e -> fail "conformance: %s: %s" what (Error.store_to_string e)
let set ids = List.sort_uniq String.compare ids

(* Run [store] through the corpus; [graph] makes the link/neighborhood
   cases mandatory. Returns the first deviation, naming its fixture case. *)
let run_store_conformance (store : Store.t) ~graph : (unit, string) result =
  try
    let c = parse_corpus () in
    List.iter (fun r -> ok "put must succeed" (store.put r)) c.records;
    if graph then
      List.iter (fun l -> ok "link must succeed on a graph store" (store.link ~from:l.from ~rel:l.rel ~to_:l.to_ l.record)) c.links;
    List.iter
      (fun q ->
        let got = set (List.map (fun (r : Record.stored) -> r.id) (ok "query must succeed" (store.query q.query))) in
        if got <> set q.expect then fail "conformance query case '%s' deviated" q.name)
      c.queries;
    if graph then
      List.iter
        (fun n ->
          let got = set (ok "neighborhood must succeed on a graph store" (store.neighborhood n.entity n.hops)) in
          if got <> set n.n_expect then fail "conformance neighborhood case '%s' deviated" n.n_name)
        c.neighborhoods;
    let venice = "fx-venice" in
    ok "invalidate must succeed" (store.invalidate venice (Time.now ()));
    let after = List.map (fun (r : Record.stored) -> r.id) (ok "query after invalidate" (store.query (Store.in_space "memory/user:alice/profile"))) in
    if List.mem venice after then fail "conformance: invalidated record must be hidden by default";
    if ok "get after invalidate" (store.get venice) = None then fail "conformance: invalidate must not destroy the record";
    if not (ok "tombstone" (store.tombstone venice)) then fail "conformance: tombstone must report the record existed";
    if ok "get after tombstone" (store.get venice) <> None then fail "conformance: tombstoned record must be gone";
    if ok "tombstone of unknown id" (store.tombstone "fx-never-existed") then
      fail "conformance: tombstoning an unknown id must report false";
    Ok ()
  with Deviation m | Failure m -> Error m


let corpus_counts () =
  let c = parse_corpus () in
  (List.length c.records, List.length c.queries, List.length c.neighborhoods)

(* `GrustMemoryStore` (`store/grust.rs`): records in an indexed map plus an
   in-process typed entity graph for neighborhood recall.

   The Rust store projects records and relations into a Grust graph

     (:Record {id, label, valid_from, invalid_at})-[:MENTIONS]->(:Entity {name, kind})
     (:Entity)-[:RELATES {rel, fact_id}]->(:Entity)

   and runs a BFS over it. Grust is not available here, so the same typed
   projection is built as plain node and edge lists; the traversal and its
   output order are the Rust ones (records in MENTIONS-edge order, which
   follows record-table iteration order, deduplicated). *)

type node_id = Rec of Space.id | Ent of string
type edge_label = Mentions | Relates
type edge = { label : edge_label; from : node_id; to_ : node_id; rel : string option; fact_id : Space.id option }

type node = {
  node_id : node_id;
  node_label : string; (* "Record" | "Entity" *)
  props : (string * string) list;
}

type graph = { nodes : node list; edges : edge list }

type inner = {
  records : (Space.id, Record.stored) Hashtbl.t;
  mutable relations : (string * string * string * Space.id) list; (* in link order *)
  lock : Mutex.t;
}

let build_graph (inner : inner) : graph =
  let nodes = ref [] and edges = ref [] in
  let entities = Hashtbl.create 16 in
  let entity_node name props =
    if not (Hashtbl.mem entities name) then begin
      Hashtbl.add entities name ();
      nodes := { node_id = Ent name; node_label = "Entity"; props } :: !nodes
    end
  in
  Hashtbl.iter
    (fun _ (r : Record.stored) ->
      let props =
        [ ("id", r.id); ("label", Label.name r.label); ("valid_from", Time.to_rfc3339 r.valid_from) ]
        @ match r.invalid_at with Some e -> [ ("invalid_at", Time.to_rfc3339 e) ] | None -> []
      in
      nodes := { node_id = Rec r.id; node_label = "Record"; props } :: !nodes;
      List.iter
        (fun (e : Record.entity) ->
          entity_node e.name [ ("name", e.name); ("kind", e.entity_kind) ];
          edges := { label = Mentions; from = Rec r.id; to_ = Ent e.name; rel = None; fact_id = None } :: !edges)
        r.entities)
    inner.records;
  List.iter
    (fun (from, rel, to_, fact) ->
      List.iter (fun n -> entity_node n [ ("name", n) ]) [ from; to_ ];
      edges := { label = Relates; from = Ent from; to_ = Ent to_; rel = Some rel; fact_id = Some fact } :: !edges)
    inner.relations;
  { nodes = List.rev !nodes; edges = List.rev !edges }

let neighborhood_of (inner : inner) entity hops : Space.id list =
  let graph = build_graph inner in
  let start = Ent entity in
  let reachable = Hashtbl.create 16 in
  Hashtbl.replace reachable start ();
  let frontier = Queue.create () in
  Queue.push (start, 0) frontier;
  while not (Queue.is_empty frontier) do
    let node, depth = Queue.pop frontier in
    if depth < hops then
      List.iter
        (fun e ->
          if e.label = Relates then
            let next = if e.from = node then Some e.to_ else if e.to_ = node then Some e.from else None in
            match next with
            | Some n when not (Hashtbl.mem reachable n) ->
                Hashtbl.replace reachable n ();
                Queue.push (n, depth + 1) frontier
            | _ -> ())
        graph.edges
  done;
  let seen = Hashtbl.create 16 in
  List.filter_map
    (fun e ->
      match (e.label, e.from) with
      | Mentions, Rec id when Hashtbl.mem reachable e.to_ && not (Hashtbl.mem seen id) ->
          Hashtbl.replace seen id ();
          Some id
      | _ -> None)
    graph.edges

let create () : Store.t =
  let inner = { records = Hashtbl.create 64; relations = []; lock = Mutex.create () } in
  let locked f = Store.locked inner.lock f in
  Store.make
    ~put:(fun r -> locked (fun () -> Hashtbl.replace inner.records r.id r); Ok ())
    ~get:(fun id -> Ok (locked (fun () -> Hashtbl.find_opt inner.records id)))
    ~query:(fun q -> Ok (Store.query_records (locked (fun () -> Store.values inner.records)) q))
    ~invalidate:(fun id at -> locked (fun () -> Store.invalidate_in inner.records id at))
    ~tombstone:(fun id ->
      Ok
        (locked (fun () ->
             let had = Hashtbl.mem inner.records id in
             Hashtbl.remove inner.records id;
             inner.relations <- List.filter (fun (_, _, _, fact) -> fact <> id) inner.relations;
             had)))
    ~link:(fun ~from ~rel ~to_ id ->
      locked (fun () -> inner.relations <- inner.relations @ [ (from, rel, to_, id) ]);
      Ok ())
    ~neighborhood:(fun entity hops -> Ok (locked (fun () -> neighborhood_of inner entity hops)))
    ()

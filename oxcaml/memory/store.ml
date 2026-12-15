(* The storage contract and its query model (`store.rs`, `store/memory.rs`).

   A store is a trusted persistence seam, not an authorization boundary:
   direct calls bypass the vault. It is a record of closures (the
   [MemoryStore] trait object); [make] fills the trait's default methods. *)

open Typesec

type query = {
  space_id : string option;
  kind : Space.kind option;
  max_label : Label.t option;
  valid_at : Time.t option;
  entity : string option;
  text_contains : string option;
  any_purpose : string list;
  include_quarantined : bool;
  include_invalidated : bool;
  limit : int option;
}

let empty_query =
  { space_id = None; kind = None; max_label = None; valid_at = None; entity = None; text_contains = None;
    any_purpose = []; include_quarantined = false; include_invalidated = false; limit = None }

let in_space space_id = { empty_query with space_id = Some space_id }

(* Unicode lowercase containment with an ASCII fast path. *)
let contains_case_insensitive ~haystack ~needle =
  if needle = "" then true
  else if Utf8.is_ascii haystack && Utf8.is_ascii needle then
    Utf8.contains ~haystack:(String.lowercase_ascii haystack) ~needle:(String.lowercase_ascii needle)
  else Utf8.contains ~haystack:(Utf8.lowercase haystack) ~needle:(Utf8.lowercase needle)

(* Whether [r] satisfies [q]; shared by every store so filter semantics
   cannot drift between backends. *)
let matches (q : query) (r : Record.stored) =
  (match q.space_id with Some s -> r.space_id = s | None -> true)
  && (match q.kind with Some k -> r.kind = k | None -> true)
  && (match q.max_label with Some m -> Label.le r.label m | None -> true)
  && ((not r.quarantined) || q.include_quarantined)
  && (match q.valid_at with
      | Some at -> Record.is_valid_at r at
      | None -> r.invalid_at = None || q.include_invalidated)
  && (match q.entity with Some e -> List.exists (fun (x : Record.entity) -> x.name = e) r.entities | None -> true)
  && (match q.text_contains with Some n -> contains_case_insensitive ~haystack:r.content.text ~needle:n | None -> true)
  && (q.any_purpose = [] || r.purposes = [] || List.exists (fun p -> List.mem p q.any_purpose) r.purposes)

(* Newest first, ties by id descending. *)
let recent_order (a : Record.stored) (b : Record.stored) =
  match Time.compare b.observed_at a.observed_at with 0 -> String.compare b.id a.id | c -> c

let query_records (records : Record.stored list) (q : query) : Record.stored list =
  if q.limit = Some 0 then []
  else
    let sorted = List.sort recent_order (List.filter (matches q) records) in
    match q.limit with Some n -> List.filteri (fun i _ -> i < n) sorted | None -> sorted

type batch_op = Put of Record.stored | Invalidate of { id : Space.id; at : Time.t }

let batch_op_to_json = function
  | Put r -> Json.Object [ ("Put", Record.stored_to_json r) ]
  | Invalidate { id; at } -> Json.Object [ ("Invalidate", Json.Object [ ("id", Json.String id); ("at", Time.to_json at) ]) ]

type 'a res = ('a, Error.store) result

type t = {
  put : Record.stored -> unit res;
  get : Space.id -> Record.stored option res;
  query : query -> Record.stored list res;
  invalidate : Space.id -> Time.t -> unit res;
  tombstone : Space.id -> bool res;
  apply_batch : batch_op list -> unit res;
  link : from:string -> rel:string -> to_:string -> Space.id -> unit res;
  neighborhood : string -> int -> Space.id list res;
}

(* The trait defaults: a sequential, non-atomic batch, and no graph. *)
let make ~put ~get ~query ~invalidate ~tombstone ?apply_batch ?link ?neighborhood () : t =
  let sequential ops =
    List.fold_left
      (fun acc op ->
        Result.bind acc (fun () -> match op with Put r -> put r | Invalidate { id; at } -> invalidate id at))
      (Ok ()) ops
  in
  { put; get; query; invalidate; tombstone;
    apply_batch = Option.value apply_batch ~default:sequential;
    link = Option.value link ~default:(fun ~from:_ ~rel:_ ~to_:_ _ -> Error Error.Unsupported);
    neighborhood = Option.value neighborhood ~default:(fun _ _ -> Error Error.Unsupported) }

(* ---- the in-memory reference store ------------------------------------- *)

type in_memory = { records : (Space.id, Record.stored) Hashtbl.t; lock : Mutex.t }

let locked m f = Mutex.lock m; Fun.protect ~finally:(fun () -> Mutex.unlock m) f
let values tbl = Hashtbl.fold (fun _ r acc -> r :: acc) tbl []

(* Keep the first recorded [invalid_at]: invalidation is history. *)
let invalidate_in tbl id at =
  match Hashtbl.find_opt tbl id with
  | Some (r : Record.stored) ->
      if r.invalid_at = None then Hashtbl.replace tbl id { r with invalid_at = Some at };
      Ok ()
  | None -> Error (Error.Backend ("no record " ^ id))

let in_memory_with (m : in_memory) : t =
  make
    ~put:(fun r -> locked m.lock (fun () -> Hashtbl.replace m.records r.id r); Ok ())
    ~get:(fun id -> Ok (locked m.lock (fun () -> Hashtbl.find_opt m.records id)))
    ~query:(fun q -> Ok (query_records (locked m.lock (fun () -> values m.records)) q))
    ~invalidate:(fun id at -> locked m.lock (fun () -> invalidate_in m.records id at))
    ~tombstone:(fun id ->
      Ok (locked m.lock (fun () -> let had = Hashtbl.mem m.records id in Hashtbl.remove m.records id; had)))
    ()

let create_in_memory () = { records = Hashtbl.create 64; lock = Mutex.create () }

(* An empty [InMemoryStore] and its length probe. *)
let in_memory () : t * (unit -> int) =
  let m = create_in_memory () in
  (in_memory_with m, fun () -> locked m.lock (fun () -> Hashtbl.length m.records))

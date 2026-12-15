(* `SemanticIndex`, the repair outbox and the reference keyword index
   (`index.rs`). An index ranks ids; only the vault turns ids into content.

   Embedding-privacy contract: [index] receives each record's label, and an
   implementation must not send content labeled above [Internal] to a remote
   embedding service. *)

open Typesec

type mutation = Upsert of Space.id | Remove of Space.id

let mutation_id = function Upsert id | Remove id -> id

let mutation_to_json = function
  | Upsert id -> Json.Object [ ("Upsert", Json.String id) ]
  | Remove id -> Json.Object [ ("Remove", Json.String id) ]

let mutation_of_json v =
  match Serde.tagged v with
  | "Upsert", id -> Upsert (Serde.string id)
  | "Remove", id -> Remove (Serde.string id)
  | other, _ -> Serde.fail "unknown variant `%s`" other

type error = Index_backend of string

let error_to_string (Index_backend m) = "semantic index error: " ^ m

type outbox = {
  push : mutation -> (unit, error) result;
  pending : unit -> (mutation list, error) result;
  ack : mutation -> (unit, error) result;
}

(* Process-local outbox; a newer mutation for an id replaces the queued one. *)
let in_memory_outbox () : outbox =
  let pending = ref [] and lock = Mutex.create () in
  let locked f = Store.locked lock f in
  { push =
      (fun m ->
        locked (fun () -> pending := List.filter (fun q -> mutation_id q <> mutation_id m) !pending @ [ m ]);
        Ok ());
    pending = (fun () -> Ok (locked (fun () -> !pending)));
    ack =
      (fun m ->
        locked (fun () ->
            let rec drop = function [] -> [] | q :: rest -> if q = m then rest else q :: drop rest in
            pending := drop !pending);
        Ok ()) }

type t = {
  index : Space.id -> Label.t -> string -> (unit, error) result;
  remove : Space.id -> (unit, error) result;
  search : string -> int -> (Space.id list, error) result;
}

module SS = Set.Make (String)

(* Rust `char::is_alphanumeric` over the scripts [Utf8] decodes: ASCII
   letters and digits, and any non-ASCII letter (approximated as every
   non-ASCII code point that is not whitespace, punctuation or a symbol in
   the Latin-1 block). *)
let is_alnum cp =
  (cp >= 0x30 && cp <= 0x39) || (cp >= 0x41 && cp <= 0x5A) || (cp >= 0x61 && cp <= 0x7A)
  || cp = 0xAA || cp = 0xB5 || cp = 0xBA || cp = 0xB2 || cp = 0xB3 || cp = 0xB9 || (cp >= 0xBC && cp <= 0xBE)
  || (cp >= 0xC0 && cp <> 0xD7 && cp <> 0xF7 && not (Utf8.is_white cp) && not (cp >= 0x2000 && cp <= 0x206F))

let tokens (text : string) : SS.t =
  let cps = Utf8.decode text in
  let set = ref SS.empty and cur = ref [] in
  let flush () =
    if !cur <> [] then set := SS.add (Utf8.lowercase (Utf8.of_cps (List.rev !cur))) !set;
    cur := []
  in
  Array.iter (fun cp -> if is_alnum cp then cur := cp :: !cur else flush ()) cps;
  flush ();
  !set

(* The deterministic keyword index: lowercase-token overlap scoring, best
   score first, ties by id. *)
let keyword () : t =
  let docs : (Space.id, SS.t) Hashtbl.t = Hashtbl.create 64 and lock = Mutex.create () in
  let locked f = Store.locked lock f in
  { index = (fun id _label text -> locked (fun () -> Hashtbl.replace docs id (tokens text)); Ok ());
    remove = (fun id -> locked (fun () -> Hashtbl.remove docs id); Ok ());
    search =
      (fun query limit ->
        let needle = tokens query in
        if SS.is_empty needle then Ok []
        else
          let scored =
            locked (fun () ->
                Hashtbl.fold
                  (fun id toks acc ->
                    let score = SS.cardinal (SS.inter needle toks) in
                    if score > 0 then (score, id) :: acc else acc)
                  docs [])
          in
          let sorted = List.sort (fun (sa, ia) (sb, ib) -> match Int.compare sb sa with 0 -> String.compare ia ib | c -> c) scored in
          Ok (List.filteri (fun i _ -> i < limit) (List.map snd sorted))) }

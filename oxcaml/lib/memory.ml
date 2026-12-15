(* Marciana capability-secured memory: the part of `typesec_memory` that the
   tool router (`MemoryToolRouter`) and the Python `MemoryGate` reach —
   labeled records in an in-memory store, a vault whose every operation takes
   a capability for exactly one space, clearance-ceiling recall (records above
   the ceiling are redacted or, for content queries, suppressed), and
   tombstoning forget. *)

type label = Public | Internal | Sensitive | Secret

let label_rank = function Public -> 0 | Internal -> 1 | Sensitive -> 2 | Secret -> 3
let label_name = function Public -> "public" | Internal -> "internal" | Sensitive -> "sensitive" | Secret -> "secret"

let label_parse = function
  | "public" -> Some Public | "internal" -> Some Internal | "sensitive" -> Some Sensitive | "secret" -> Some Secret
  | _ -> None

let label_min a b = if label_rank a <= label_rank b then a else b

type kind = Semantic | Episodic | Procedural | Profile

let kind_name = function Semantic -> "semantic" | Episodic -> "episodic" | Procedural -> "procedural" | Profile -> "profile"
let kind_parse = function "episodic" -> Episodic | "procedural" -> Procedural | "profile" -> Profile | _ -> Semantic

type space (* phantom resource kind for capabilities *)

type record = {
  id : string;
  space_id : string;
  kind : kind;
  label : label;
  quarantined : bool;
  text : string;
  observed_at : float;
  valid_from : float;
  invalid_at : float option;
  expires_at : float option;
  purposes : string list;
}

type error =
  | Space_mismatch of { capability_space : string; target_space : string }
  | Capability_unusable of Capability.use_error
  | Policy_denied of { action : string; detail : string }
  | Store of string

let error_to_string = function
  | Space_mismatch { capability_space; target_space } ->
      Printf.sprintf "capability covers space '%s', not '%s'" capability_space target_space
  | Capability_unusable e -> "capability is not usable: " ^ Capability.use_error_to_string e
  | Policy_denied { action; detail } -> Printf.sprintf "policy denied '%s' at use time: %s" action detail
  | Store msg -> "store backend error: " ^ msg

(* PermissionError on the Python side; everything else is a ValueError. *)
let is_permission_error = function Space_mismatch _ | Capability_unusable _ | Policy_denied _ -> true | Store _ -> false

(* ---- ids: unique across processes (`MemoryId::next`) ------------------ *)

let counter = Atomic.make 0

let random64 () =
  let ic = open_in_bin "/dev/urandom" in
  let b = really_input_string ic 8 in
  close_in ic;
  b

let next_id () =
  let micros = Int64.of_float (Float.max 0.0 (Unix.gettimeofday () *. 1e6)) in
  let n = Atomic.fetch_and_add counter 1 land 0xFFFFFFFF in
  let r = random64 () in
  let hex = String.concat "" (List.init 8 (fun i -> Printf.sprintf "%02x" (Char.code r.[i]))) in
  Printf.sprintf "mem-%016Lx%08x%s" micros n hex

(* ---- vault ------------------------------------------------------------- *)

type vault = { records : (string, record) Hashtbl.t; lock : Mutex.t }

let create_vault () = { records = Hashtbl.create 64; lock = Mutex.create () }
let locked v f = Mutex.lock v.lock; Fun.protect ~finally:(fun () -> Mutex.unlock v.lock) f

let authorize space (cap : ('p, space) Capability.t) =
  if Capability.resource_id cap <> space then
    Error (Space_mismatch { capability_space = Capability.resource_id cap; target_space = space })
  else Result.map_error (fun e -> Capability_unusable e) (Capability.ensure_active cap)

(* Tool-originated writes have Conversation provenance: born Internal,
   trusted (not quarantined), no purpose restriction, no expiry. *)
let remember v space (cap : (Perm.write, space) Capability.t) ~kind ~text : (string, error) result =
  Result.map
    (fun () ->
      let now = Unix.gettimeofday () in
      let id = next_id () in
      locked v (fun () ->
          Hashtbl.replace v.records id
            { id; space_id = space; kind; label = Internal; quarantined = false; text; observed_at = now;
              valid_from = now; invalid_at = None; expires_at = None; purposes = [] });
      id)
    (authorize space cap)

let contains_ci ~haystack ~needle =
  if needle = "" then true
  else if Utf8.is_ascii haystack && Utf8.is_ascii needle then
    Utf8.contains ~haystack:(String.lowercase_ascii haystack) ~needle:(String.lowercase_ascii needle)
  else Utf8.contains ~haystack:(Utf8.lowercase haystack) ~needle:(Utf8.lowercase needle)

type hit = { h_id : string; h_text : string; h_label : label; h_kind : kind }
type redacted = { r_id : string; r_label : label }

let recall_at v space (cap : (Perm.read, space) Capability.t) ~(query : string option) ~(purpose : string option)
    ~(ceiling : label) : (hit list * redacted list, error) result =
  Result.map
    (fun () ->
      let now = Unix.gettimeofday () in
      let purpose = match purpose with Some p when String.trim p <> "" -> Some p | _ -> None in
      let candidates =
        locked v (fun () -> Hashtbl.fold (fun _ r acc -> r :: acc) v.records [])
        |> List.filter (fun r ->
               r.space_id = space && (not r.quarantined)
               && r.valid_from <= now
               && (match r.invalid_at with Some e -> now < e | None -> true)
               && (match query with Some q -> contains_ci ~haystack:r.text ~needle:q | None -> true)
               && (match r.expires_at with Some d -> d > now | None -> true)
               && (r.purposes = [] || match purpose with Some p -> List.mem p r.purposes | None -> false))
        |> List.sort (fun a b ->
               match compare b.observed_at a.observed_at with 0 -> compare b.id a.id | c -> c)
      in
      (* a content query suppresses records above the ceiling; listing
         reports them as redacted stubs *)
      let suppress = query <> None in
      let above r = label_rank r.label > label_rank ceiling in
      let visible = List.filter (fun r -> not (suppress && above r)) candidates in
      ( List.filter_map (fun r -> if above r then None else Some { h_id = r.id; h_text = r.text; h_label = r.label; h_kind = r.kind }) visible,
        List.filter_map (fun r -> if above r then Some { r_id = r.id; r_label = r.label } else None) visible ))
    (authorize space cap)

let forget v space (cap : (Perm.delete, space) Capability.t) (ids : string list) : (string list, error) result =
  Result.map
    (fun () ->
      locked v (fun () ->
          List.filter
            (fun id ->
              match Hashtbl.find_opt v.records id with
              | Some r when r.space_id = space -> Hashtbl.remove v.records id; true
              | _ -> false)
            ids))
    (authorize space cap)

(* ---- the tool router (`MemoryToolRouter`) ------------------------------ *)

type router = { vault : vault; engine : Policy.engine; max_clearance : label }

let router ?(max_clearance = Internal) engine = { vault = create_vault (); engine; max_clearance }

(* The `space` argument must be exactly `memory/<owner>/<name>`. *)
let parse_space (arg : string) : (string, error) result =
  let malformed = Error (Store (Printf.sprintf "memory space must be 'memory/<owner>/<name>', got '%s'" arg)) in
  match Utf8.strip_prefix ~prefix:"memory/" arg with
  | None -> malformed
  | Some rest -> (
      match Utf8.rsplit_once_char ~sep:'/' rest with
      | None -> malformed
      | Some (owner, name) ->
          let bad s = s = "" || s = "." || s = ".." in
          if List.exists bad (String.split_on_char '/' owner) || bad name then malformed else Ok arg)

let mint perm r ~subject ~space =
  Capability.mint perm r.engine ~subject ~resource:space ()
  |> Result.map_error (fun e -> Policy_denied { action = Perm.name perm; detail = Capability.error_to_string e })

let ( let* ) = Result.bind

let handle_remember r ~subject ~space ~text ~kind =
  let* space = parse_space space in
  let* cap = mint Perm.write r ~subject ~space in
  remember r.vault space cap ~kind:(match kind with Some k -> kind_parse k | None -> Semantic) ~text

let handle_recall r ~subject ~space ~query ~clearance ~purpose =
  let* space = parse_space space in
  let* cap = mint Perm.read r ~subject ~space in
  let ceiling =
    match clearance with
    | Some name -> label_min (Option.value (label_parse name) ~default:Public) r.max_clearance
    | None -> r.max_clearance
  in
  let query = match query with Some q when q <> "" -> Some q | _ -> None in
  recall_at r.vault space cap ~query ~purpose ~ceiling

let handle_forget r ~subject ~space ~ids =
  let* space = parse_space space in
  let* cap = mint Perm.delete r ~subject ~space in
  forget r.vault space cap ids

let recall_json (hits, redacted) =
  Json.obj
    [
      ("hits", Json.Array (List.map (fun h -> Json.obj [ ("id", Json.String h.h_id); ("text", Json.String h.h_text); ("label", Json.String (label_name h.h_label)); ("kind", Json.String (kind_name h.h_kind)) ]) hits));
      ("redacted", Json.Array (List.map (fun x -> Json.obj [ ("id", Json.String x.r_id); ("label", Json.String (label_name x.r_label)) ]) redacted));
    ]

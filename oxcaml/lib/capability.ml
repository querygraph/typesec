(* Unforgeable capabilities (`typesec_core::capability`, `capability/revocation`
   and the terminal step of `policy/mint`). The record is abstract in the
   .mli, so the mint functions below are the only constructors. *)

type id = int

let next_id = Atomic.make 1
let id_to_string n = "cap-" ^ string_of_int n
let id_equal = Int.equal

module Epoch = struct
  type t = int Atomic.t

  let create () = Atomic.make 0
  let revoke_all t = Atomic.incr t
  let current t = Atomic.get t
end

module Revocation_list = struct
  type t = { lock : Mutex.t; revoked : (id, unit) Hashtbl.t }

  let create () = { lock = Mutex.create (); revoked = Hashtbl.create 8 }
  let revoke t id = Mutex.protect t.lock (fun () -> Hashtbl.replace t.revoked id ())
  let is_revoked t id = Mutex.protect t.lock (fun () -> Hashtbl.mem t.revoked id)
end

type ('p, 'r) t = {
  id : id;
  perm : 'p Perm.t;
  subject : string;
  resource : string;
  issued_at : float;
  expires_at : float;
  revocation : (Epoch.t * int) option;  (* the epoch and its value at mint time *)
  revocation_list : Revocation_list.t option;
}

type error = Denied of string | Unhandled_delegation | Engine_error of string

let error_to_string = function
  | Denied reason -> "access denied: " ^ reason
  | Unhandled_delegation -> "policy delegation without an upstream engine"
  | Engine_error message -> "policy engine error: " ^ message

let default_ttl = 300.0

type options = {
  ttl : float;
  revocation : Epoch.t option;
  revocation_list : Revocation_list.t option;
  context : Policy.context;
}

let default_options = { ttl = default_ttl; revocation = None; revocation_list = None; context = Policy.empty_context }
let with_revocation_list list o = { o with revocation_list = Some list }

(* `finish_mint`: only Allow yields a proof. The audit event is recorded
   before, for every decision. *)
let mint_for_id perm (engine : Policy.engine) (o : options) ~subject ~resource =
  let action = Perm.name perm in
  let result = Policy.check engine ~subject ~action ~resource o.context in
  let now = Unix.gettimeofday () in
  Audit.record { subject; action; resource; result; timestamp = now };
  match result with
  | Policy.Allow ->
      Ok
        {
          id = Atomic.fetch_and_add next_id 1;
          perm;
          subject;
          resource;
          issued_at = now;
          (* Rust `checked_add(ttl).unwrap_or(issued_at)`: an unrepresentable
             lease collapses to an already-expired one. *)
          expires_at = (if Float.is_finite (now +. o.ttl) && o.ttl >= 0. then now +. o.ttl else now);
          revocation = Option.map (fun e -> (e, Epoch.current e)) o.revocation;
          revocation_list = o.revocation_list;
        }
  | Policy.Deny reason -> Error (Denied reason)
  | Policy.Delegate _ -> Error Unhandled_delegation

let mint perm engine ?(context = Policy.empty_context) ?(ttl = default_ttl) ~subject ~resource () =
  mint_for_id perm engine { default_options with context; ttl } ~subject ~resource

let mint_capability_with perm engine o ~subject resource =
  mint_for_id perm engine o ~subject ~resource:(Resource.id resource)

let mint_capability perm engine ~subject resource = mint_capability_with perm engine default_options ~subject resource

let id c = c.id
let subject c = c.subject
let resource_id c = c.resource
let permission c = c.perm
let permission_name c = Perm.name c.perm
let issued_at c = c.issued_at
let expires_at c = c.expires_at

(* `elapsed()` fails for a future issue time, which is never fresh. *)
let is_fresh c ~max_age =
  let age = Unix.gettimeofday () -. c.issued_at in
  age >= 0. && age <= max_age

let is_expired c = Unix.gettimeofday () >= c.expires_at

let is_revoked (c : (_, _) t) =
  (match c.revocation with Some (epoch, minted) -> Epoch.current epoch > minted | None -> false)
  || match c.revocation_list with Some list -> Revocation_list.is_revoked list c.id | None -> false

type use_error = Expired | Revoked of { minted_epoch : int; current_epoch : int } | Revoked_by_id of id

let use_error_to_string = function
  | Expired -> "capability expired"
  | Revoked { minted_epoch; current_epoch } ->
      Printf.sprintf "capability revoked (minted at epoch %d, current epoch %d)" minted_epoch current_epoch
  | Revoked_by_id id -> Printf.sprintf "capability revoked by id (%s)" (id_to_string id)

let ensure_active (c : (_, _) t) =
  if is_expired c then Error Expired
  else
    let epoch_revoked =
      match c.revocation with
      | Some (epoch, minted) ->
          let current = Epoch.current epoch in
          if current > minted then Some (Revoked { minted_epoch = minted; current_epoch = current }) else None
      | None -> None
    in
    match epoch_revoked with
    | Some e -> Error e
    | None -> (
        match c.revocation_list with
        | Some list when Revocation_list.is_revoked list c.id -> Error (Revoked_by_id c.id)
        | _ -> Ok ())

let to_string c = Printf.sprintf "Capability(%s %s on %s)" c.subject (Perm.name c.perm) c.resource

(* The derived capability keeps the whole lease: never fresher or longer-lived
   than its source. *)
let weaken (_ : ('hi, 'lo) Perm.implies) lo c = { c with perm = lo }

let attenuated c ~max_remaining =
  let capped = Unix.gettimeofday () +. max_remaining in
  let capped = if Float.is_nan capped then c.expires_at else capped in
  { c with expires_at = Float.min c.expires_at capped }

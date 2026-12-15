(* `SecureAgent` over the core typestate agent. *)

open Typesec

type 's t = 's Typestate.agent

let create = Typestate.create
let authenticate_with = Typestate.authenticate_with
let authenticate_unverified = Typestate.authenticate_unverified
let subject = Typestate.subject
let engine = Typestate.engine

let request_capability_with agent perm resource options =
  Capability.mint_capability_with perm (engine agent) options ~subject:(subject agent) resource

let request_capability agent perm resource = request_capability_with agent perm resource Capability.default_options

let execute agent cap resource action =
  match Executor.check_capability ~subject:(subject agent) ~resource_id:(Resource.id resource) cap with
  | Error e -> Error e
  | Ok () -> action resource

let to_string a = Printf.sprintf "SecureAgent(%s)" (Typestate.to_string a)

type builder = { engine : Policy.engine option }

let builder () = { engine = None }
let with_engine e _ = { engine = Some e }

let with_composed_engine_strategy ~primary ~fallback strategy _ =
  { engine = Some Combinator.(builder () |> add_engine primary |> add_engine fallback |> with_strategy strategy |> build) }

let with_composed_engine ~primary ~fallback b =
  with_composed_engine_strategy ~primary ~fallback Combinator.Priority_order b

let build b = match b.engine with Some e -> Ok (create e) | None -> Error "no policy engine configured"

(* The shared policy contract (`typesec_core::policy`): every engine maps a
   (subject, action, resource, context) request to Allow, Deny or Delegate. *)

type delegation = { engine : string; reason : string; context : string option }

type result = Allow | Deny of string | Delegate of delegation

let delegate ?context engine reason = Delegate { engine; reason; context }

(* `impl Display for DelegationReason` / `for PolicyResult`. *)
let delegation_to_string d =
  match d.context with
  | Some c -> Printf.sprintf "%s: %s (%s)" d.engine d.reason c
  | None -> Printf.sprintf "%s: %s" d.engine d.reason

let to_string = function
  | Allow -> "allow"
  | Deny r -> "deny: " ^ r
  | Delegate d -> "delegate: " ^ delegation_to_string d

(* `RequestContext`: a purpose plus string facts known only at request time. *)
type context = { purpose : string option; custom : (string * string) list }

let empty_context = { purpose = None; custom = [] }

(* `RequestContext::with_purpose` / `with`: the custom map is keyed, so a
   repeated key replaces the earlier value (a HashMap insert). *)
let with_purpose purpose ctx = { ctx with purpose = Some purpose }
let with_custom key value ctx = { ctx with custom = (key, value) :: List.remove_assoc key ctx.custom }
let custom key ctx = List.assoc_opt key ctx.custom

(* A policy engine. Engines that ignore context (RBAC, graph) implement
   [check_with_context] by dropping it, exactly as the Rust trait default. *)
type engine = { check_with_context : subject:string -> action:string -> resource:string -> context -> result }

let check (e : engine) ~subject ~action ~resource ctx = e.check_with_context ~subject ~action ~resource ctx

(* An engine from a plain decision function. *)
let of_fun f = { check_with_context = f }

(* `FallbackEngine` / `PolicyEngine::with_fallback`: try [primary]; on
   Delegate, ask [fallback]. Allow and Deny from the primary are final. *)
let with_fallback (primary : engine) (fallback : engine) : engine =
  {
    check_with_context =
      (fun ~subject ~action ~resource ctx ->
        match primary.check_with_context ~subject ~action ~resource ctx with
        | Delegate _ -> fallback.check_with_context ~subject ~action ~resource ctx
        | other -> other);
  }

(* The async policy surface (`check_async`, `check_with_context_async`,
   `AsyncPolicyEngine`) has no counterpart: the port has no async runtime.
   Every Rust default async method runs the sync check, which is what
   [check] does here. *)

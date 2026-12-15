(* The agent surface (`agent.rs`, the `agent` feature): memory as guarded
   tool calls. [bindings] declares the tool -> (action, resource) mapping
   for a [Tool_guard], and [t] executes an *authorized* call by minting the
   matching capability through a policy engine, then calling the vault.

   Bindings and requests are the [Typesec.Tool_guard] types, which the
   OxCaml typesec-agent port (oxcaml/agent, [Typesec_agent.Interop]) also
   uses, so these bindings register on either. *)

open Typesec
module VT = Vault_types

let tool_recall = "memory.recall"
let tool_remember = "memory.remember"
let tool_forget = "memory.forget"

(* Resource-scoped by the `space` argument; `remember` also needs `text`. *)
let bindings () : Tool_guard.binding list =
  let b tool action = { (Tool_guard.binding ~tool ~action ~resource:"memory/unspecified") with resource_arg = Some "space" } in
  [ b tool_recall "read"; { (b tool_remember "write") with required_args = [ "text" ] }; b tool_forget "delete" ]

type 'k t = { vault : 'k Vault.t; engine : Policy.engine; max_clearance : Label.t }

(* Recall clearance is capped at [Internal] unless raised. *)
let create ?(max_clearance = Label.Internal) vault engine = { vault; engine; max_clearance }
let with_max_clearance max_clearance r = { r with max_clearance }
let vault r = r.vault
let ( let* ) = Result.bind
let backend m = Error (Error.Store (Error.Backend m))

(* The `space` argument must be exactly `memory/<owner>/<name>`, the
   resource the guard authorized; anything else is refused, not guessed. *)
let parse_space (arg : string) : (Space.t, Error.t) result =
  let malformed = backend (Printf.sprintf "memory space must be 'memory/<owner>/<name>', got '%s'" arg) in
  match Utf8.strip_prefix ~prefix:"memory/" arg with
  | None -> malformed
  | Some rest -> (
      match Utf8.rsplit_once_char ~sep:'/' rest with
      | None -> malformed
      | Some (owner, name) ->
          let bad s = s = "" || s = "." || s = ".." in
          if List.exists bad (String.split_on_char '/' owner) || bad name then malformed
          else
            let space = Space.create owner name in
            if Space.resource_id space <> arg then malformed else Ok space)

let mint (type p) (perm : p Perm.t) r ~subject space : (p Vault.cap, Error.t) result =
  Result.map_error
    (fun e -> Error.Policy_denied { action = Perm.name perm; detail = Capability.error_to_string e })
    (Capability.mint perm r.engine ~subject ~resource:(Space.resource_id space) ())

(* ---- the typed operations (also the Python MemoryGate surface) --------- *)

(* Tool writes have Conversation provenance: born Internal, not quarantined. *)
let remember r ~subject space ~text ~kind =
  let* cap = mint Perm.write r ~subject space in
  Vault.remember r.vault space cap (Record.draft kind (Record.text text) Record.Conversation)

(* The model's `clearance` may only narrow the deployment maximum; an
   unrecognized name narrows to [Public]. *)
let ceiling r clearance =
  match clearance with
  | Some name -> Label.min (Option.value (Label.parse name) ~default:Label.Public) r.max_clearance
  | None -> r.max_clearance

let recall r ~subject space ~query ~clearance ctx =
  let* cap = mint Perm.read r ~subject space in
  let q = match query with Some q when q <> "" -> VT.text q | _ -> VT.all in
  Vault.recall_at r.vault space cap q ctx (ceiling r clearance)

let forget r ~subject space ids =
  let* cap = mint Perm.delete r ~subject space in
  let* tomb = Lifecycle.forget r.vault space cap (VT.Ids ids) in
  Ok tomb.forgotten

let recall_json ((hits : VT.recalled list), (redacted : VT.redacted list)) =
  Json.obj
    [ ( "hits",
        Json.Array
          (List.map
             (fun (h : VT.recalled) ->
               Json.obj
                 [ ("id", Json.String h.id); ("text", Json.String h.content.text); ("label", Json.String (Label.name h.label));
                   ("kind", Json.String (Space.kind_name h.kind)) ])
             hits) );
      ( "redacted",
        Json.Array
          (List.map (fun (x : VT.redacted) -> Json.obj [ ("id", Json.String x.r_id); ("label", Json.String (Label.name x.r_label)) ]) redacted) ) ]

(* ---- the normalized tool-call dispatcher (`MemoryToolRouter::handle`) -- *)

let arg_str (call : Tool_guard.request) key =
  match Tool_guard.arg_string call.arguments key with
  | Some s -> Ok s
  | None -> backend (Printf.sprintf "memory tool call is missing string argument '%s'" key)

let handle r ~subject (call : Tool_guard.request) (ctx : Policy.context) : (Json.t, Error.t) result =
  let* space_arg = arg_str call "space" in
  let* space = parse_space space_arg in
  let opt key = Result.to_option (arg_str call key) in
  if call.tool_name = tool_remember then
    let* cap = mint Perm.write r ~subject space in
    let* text = arg_str call "text" in
    let kind = match opt "kind" with Some k -> Space.kind_of_tool_arg k | None -> Space.Semantic in
    let* id = Vault.remember r.vault space cap (Record.draft kind (Record.text text) Record.Conversation) in
    Ok (Json.obj [ ("id", Json.String id) ])
  else if call.tool_name = tool_recall then
    let* result = recall r ~subject space ~query:(opt "query") ~clearance:(opt "clearance") ctx in
    Ok (recall_json result)
  else if call.tool_name = tool_forget then
    let ids =
      match Json.get "ids" call.arguments with Some (Json.Array xs) -> List.filter_map Json.as_string xs | _ -> []
    in
    let* forgotten = forget r ~subject space ids in
    Ok (Json.obj [ ("forgotten", Serde.strings forgotten) ])
  else backend (Printf.sprintf "unknown memory tool '%s'" call.tool_name)

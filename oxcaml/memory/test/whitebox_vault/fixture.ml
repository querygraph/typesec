(* Shared fixtures of vault/tests.rs: the RBAC policy, minting, drafts. *)

open Typesec

let policy =
  {|
roles:
  - name: keeper
    permissions: [read, write, delete, read_sensitive, read_secret]
    resources: ["memory/**"]
  - name: reader
    permissions: [read]
    resources: ["memory/user:alice/**"]
assignments:
  - subject: "agent:keeper"
    roles: [keeper]
  - subject: "agent:reader"
    roles: [reader]
|}

let engine () = match Rbac.of_yaml policy with Ok t -> Rbac.engine t | Error e -> failwith ("policy parses: " ^ e)

let cap (type p) (perm : p Perm.t) subject space : (p, Space.resource) Capability.t =
  match Capability.mint perm (engine ()) ~subject ~resource:(Space.resource_id space) () with
  | Ok c -> c
  | Error e -> failwith ("mint: " ^ Capability.error_to_string e)

let vault () = Vault.create (fst (Store.in_memory ()))
let draft text prov = Record.draft Space.Semantic (Record.text text) prov
let ctx = Policy.empty_context
let with_purpose p = { Policy.purpose = Some p; custom = [] }
let estr = Error.to_string
let ok name r = Check.ok ~to_string:estr name r

let odrl yaml = match Odrl.of_yaml yaml with Ok t -> Odrl.engine t | Error e -> failwith ("odrl parses: " ^ e)

let is_policy_denied = function Error (Error.Policy_denied _) -> true | _ -> false

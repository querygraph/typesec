(* Fixture helpers shared by the black-box tests. *)

open Typesec
open Typesec_memory

let rbac yaml = Rbac.engine (Result.get_ok (Rbac.of_yaml yaml))
let odrl yaml = match Odrl.of_yaml yaml with Ok t -> Odrl.engine t | Error e -> failwith e
let ctx ?purpose () = { Policy.purpose; custom = [] }

(* [mint_capability_for_id] with default options (and a context). *)
let mint perm engine ?(context = Policy.empty_context) ?ttl ~subject space : ('p, Space.resource) Capability.t =
  match Capability.mint perm engine ~context ?ttl ~subject ~resource:(Space.resource_id space) () with
  | Ok c -> c
  | Error e -> failwith (Capability.error_to_string e)

let draft ?(provenance = Record.Operator) text = Record.draft Space.Semantic (Record.text text) provenance
let ok name r = Check.ok ~to_string:Error.to_string name r
let get_record (store : Store.t) id = Check.some "record present" (Check.ok "store get" (store.get id))
let in_memory_vault () = Vault.create (fst (Store.in_memory ()))

let in_memory_vault_len () =
  let store, len = Store.in_memory () in
  (Vault.create store, len)

let texts (hits : Recall.recalled list) = List.sort compare (List.map (fun (h : Recall.recalled) -> h.content.text) hits)
let digest value = "sha256:" ^ Sha256.digest_hex value
let allow_governed : Governed.verifier = { verify = (fun _ -> Ok ()) }

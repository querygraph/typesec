(* WorkOS Fine-Grained Authorization ([typesec_integrations::workos]). *)

open Typesec

(** A WorkOS resource reference parsed from a TypeSec resource id. *)
module Resource = struct
  type t = { resource_type_slug : string; resource_external_id : string }

  (* [split_once('/')], else [split_once(':')]; both halves non-empty. *)
  let parse resource =
    let split c = match String.index_opt resource c with
      | Some i -> Some (String.sub resource 0 i, String.sub resource (i + 1) (String.length resource - i - 1))
      | None -> None
    in
    match (match split '/' with Some p -> Some p | None -> split ':') with
    | Some (ty, id) when ty <> "" && id <> "" -> Some { resource_type_slug = ty; resource_external_id = id }
    | _ -> None
end

(** The JSON body sent to the WorkOS authorization check endpoint. *)
type request = { permission_slug : string; resource_type_slug : string; resource_external_id : string }

let request_to_json r =
  Json.obj
    [ ("permission_slug", Json.String r.permission_slug); ("resource_type_slug", Json.String r.resource_type_slug);
      ("resource_external_id", Json.String r.resource_external_id) ]

let permission_slug action resource_type = if String.contains action ':' then action else resource_type ^ ":" ^ action

let request_for action resource =
  match Resource.parse resource with
  | None -> Error (Printf.sprintf "resource '%s' is not formatted as type/id" resource)
  | Some r ->
      Ok
        { permission_slug = permission_slug action r.resource_type_slug; resource_type_slug = r.resource_type_slug;
          resource_external_id = r.resource_external_id }

(* Percent-encode everything but RFC 3986 unreserved characters, so the
   value stays one path segment; "." and ".." are encoded too. *)
let encode_path_segment value =
  if value = "." || value = ".." then String.concat "%2E" (List.init (String.length value + 1) (fun _ -> ""))
  else begin
    let b = Buffer.create (String.length value) in
    String.iter
      (fun c ->
        match c with
        | 'A' .. 'Z' | 'a' .. 'z' | '0' .. '9' | '-' | '.' | '_' | '~' -> Buffer.add_char b c
        | c -> Buffer.add_string b (Printf.sprintf "%%%02X" (Char.code c)))
      value;
    Buffer.contents b
  end

let parse_response v =
  let authorized = ref false in
  Result.map
    (fun () -> !authorized)
    (Provider.from_value_struct ~name:"WorkOsFgaResponse" ~fields:[ ("authorized", false) ] v (fun _ c ->
         authorized := Provider.c_bool c))

let check (p : Provider.t) ~subject ~action ~resource : Policy.result =
  match request_for action resource with
  | Error reason -> Policy.delegate "workos" reason
  | Ok request -> (
      (* The subject is caller-influenced: one encoded path segment, so
         `../`, `?` or `#` cannot redirect the check to another endpoint. *)
      let url =
        Printf.sprintf "%s/authorization/organization_memberships/%s/check" (Provider.base_url p) (encode_path_segment subject)
      in
      match Provider.bearer_post p ~url (request_to_json request) ~parse:parse_response with
      | Ok true -> Policy.Allow
      | Ok false -> Policy.Deny (Printf.sprintf "WorkOS denied '%s' permission '%s' on '%s'" subject action resource)
      | Error (Provider.Parse e) -> Policy.Deny ("WorkOS response parse error: " ^ e)
      | Error (Provider.Transport e) -> Policy.Deny ("WorkOS FGA check failed: " ^ e))

(** [WorkOsFgaEngine]: defaults to [https://api.workos.com] and libcurl. *)
let engine ?http ?(base_url = "https://api.workos.com") ~api_key () : Policy.engine =
  let p = Provider.create ?http ~api_key ~base_url () in
  Policy.of_fun (fun ~subject ~action ~resource _ctx -> check p ~subject ~action ~resource)

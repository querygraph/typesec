(* Pydantic AI capability metadata for TypeSec-protected tools
   ([typesec_integrations::pydantic_ai]): the framework-neutral descriptor a
   Python adapter turns into a [pydantic_ai.capabilities.Capability], each
   tool naming the permission and resource checked before it runs. *)

open Typesec

type tool = {
  name : string;  (** tool name exposed to the agent *)
  description : string;  (** shown to the model *)
  required_permission : string;  (** TypeSec action checked before the tool runs *)
  resource_id : string;  (** resource the permission applies to *)
}

let tool ~name ~description ~required_permission ~resource_id = { name; description; required_permission; resource_id }

type t = {
  id : string;
  cap_description : string;
  instructions : string;
  defer_loading : bool;  (** expose through on-demand loading *)
  tools : tool list;
}

(** An eager capability descriptor with no tools. *)
let create ~id ~description ~instructions = { id; cap_description = description; instructions; defer_loading = false; tools = [] }

let defer_loading defer_loading t = { t with defer_loading }
let with_tool tool t = { t with tools = t.tools @ [ tool ] }

(* serde's struct serialization: fields in declaration order. *)
let tool_to_json (x : tool) =
  Json.Object
    [ ("name", Json.String x.name); ("description", Json.String x.description);
      ("required_permission", Json.String x.required_permission); ("resource_id", Json.String x.resource_id) ]

let to_json_value t =
  Json.Object
    [ ("id", Json.String t.id); ("description", Json.String t.cap_description); ("instructions", Json.String t.instructions);
      ("defer_loading", Json.Bool t.defer_loading); ("tools", Json.Array (List.map tool_to_json t.tools)) ]

(** [PydanticAiCapability::to_json]: compact JSON for the Python adapter. *)
let to_json t = Json.to_string (to_json_value t)

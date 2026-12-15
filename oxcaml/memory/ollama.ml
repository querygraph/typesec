(* `OllamaExtractor` (`extract/ollama.rs`): extraction against a local
   Ollama model, so raw episodes never leave the box. Untrusted like every
   extractor: drafts carry the *episode's* provenance, so a model-text
   episode still quarantines whatever the model says.

   The HTTP dependency is an argument, the [post_json] half of the
   [HttpClient] contract. `Typesec_http.curl_client ()` (oxcaml/http, over
   libcurl) and its static/recording test clients have exactly this shape:
   pass [{ post_json = c.Typesec_http.post_json }]. This library does not
   link libcurl itself; [Typesec_memory_ollama.create] (oxcaml/integrations/
   ollama) is the curl-backed [OllamaExtractor::new]. *)

open Typesec

type http = { post_json : url:string -> headers:(string * string) list -> Json.t -> (Json.t, string) result }

let system_prompt =
  "You extract durable memories from an episode. Respond with ONLY a JSON array; each element is an object with a \
   \"text\" field (one self-contained fact) and an optional \"kind\" field, one of \"episodic\", \"semantic\", \
   \"procedural\", \"profile\". Do not repeat facts already known. No prose, no code fences."

type t = { base_url : string; model : string; http : http }

let rec trim_trailing_slashes s =
  if s <> "" && s.[String.length s - 1] = '/' then trim_trailing_slashes (String.sub s 0 (String.length s - 1)) else s

let create ~base_url ~model http = { base_url = trim_trailing_slashes base_url; model; http }
let chat_endpoint t = t.base_url ^ "/api/chat"

let request_body t (ep : Extract.episode) (existing : Extract.summary list) =
  let known = if existing = [] then "(none)" else String.concat "\n" (List.map (fun (m : Extract.summary) -> "- " ^ m.gist) existing) in
  Json.obj
    [ ("model", Json.String t.model); ("stream", Json.Bool false); ("format", Json.String "json");
      ( "messages",
        Json.Array
          [ Json.obj [ ("role", Json.String "system"); ("content", Json.String system_prompt) ];
            Json.obj
              [ ("role", Json.String "user");
                ("content", Json.String (Printf.sprintf "Already known:\n%s\n\nEpisode:\n%s" known ep.text)) ] ] ) ]

let backend m = Error (Extract.Extract_backend m)

(* The output contract: a JSON array of [{"text": .., "kind"?: ..}]. *)
let parse_drafts (response : Json.t) (ep : Extract.episode) =
  match Option.bind (Json.get "message" response) (Json.get_string "content") with
  | None -> backend "ollama response has no message.content"
  | Some content -> (
      match Json.parse content with
      | Error e -> backend ("model output is not a JSON array: " ^ e)
      | Ok (Json.Array items) ->
          List.fold_left
            (fun acc item ->
              Result.bind acc (fun drafts ->
                  match Json.get_string "text" item with
                  | None -> backend "extracted item is missing string 'text'"
                  | Some text ->
                      let kind = Space.kind_of_tool_arg (Option.value (Json.get_string "kind" item) ~default:"") in
                      Ok (Record.draft kind (Record.text text) ep.provenance :: drafts)))
            (Ok []) items
          |> Result.map List.rev
      | Ok _ -> backend "model output is not a JSON array: invalid type: expected a sequence")

let extractor (t : t) : Extract.t =
  { extract =
      (fun ep existing ->
        match t.http.post_json ~url:(chat_endpoint t) ~headers:[] (request_body t ep existing) with
        | Error e -> backend ("ollama request failed: " ^ e)
        | Ok response -> parse_drafts response ep);
    plan = Extract.no_plan }

(** Ollama client for verified DID prompts ([DidOllamaClient]). Plaintext
    leaves the process only after it is revealed with the caller's typed
    capabilities. *)

type t

val create : ?http:Typesec_http.client -> base_url:string -> model:string -> unit -> t
(** Trailing ['/'] are trimmed from [base_url]; the default client is
    libcurl ({!Typesec_http.curl_client}). *)

val chat_verified_prompt :
  t ->
  Gateway.verified_prompt ->
  infer:(Typesec.Perm.ai_infer, Typesec.Resource.generic) Typesec.Capability.t ->
  read:(Typesec.Perm.read_sensitive, Typesec.Resource.generic) Typesec.Capability.t ->
  (Typesec.Json.t, Did_error.t) result
(** POST [<base>/api/chat] with the revealed prompt as one user turn. *)

val chat_verified_prompt_bound :
  t ->
  Gateway.verified_prompt ->
  reply_from:Did.t ->
  Document.resolver ->
  Keystore.t ->
  infer:(Typesec.Perm.ai_infer, Typesec.Resource.generic) Typesec.Capability.t ->
  read:(Typesec.Perm.read_sensitive, Typesec.Resource.generic) Typesec.Capability.t ->
  (Envelope.t, Did_error.t) result
(** Chat, then seal the assistant's [message.content] as a reply envelope
    bound to the prompt, addressed to the prompt's sender. *)

val chat_wrapped_prompt : t -> Envelope.t -> (Typesec.Json.t, Did_error.t) result
(** Forward an already sealed envelope to a DID-aware Ollama fork. *)

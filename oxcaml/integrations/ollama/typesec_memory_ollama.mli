(** [OllamaExtractor::new]: a Marciana extractor against a local Ollama
    server, over [Typesec_http.curl_client] ([ReqwestHttpClient::new], 30 s
    timeout by default). [Typesec_memory.Ollama.create] with any other
    [post_json] is [OllamaExtractor::with_http]. *)

val create : ?timeout:int -> base_url:string -> model:string -> unit -> Typesec_memory.Ollama.t
val extractor : ?timeout:int -> base_url:string -> model:string -> unit -> Typesec_memory.Extract.t

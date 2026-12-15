let create ?timeout ~base_url ~model () =
  let c = Typesec_http.curl_client ?timeout () in
  Typesec_memory.Ollama.create ~base_url ~model { post_json = c.post_json }

let extractor ?timeout ~base_url ~model () = Typesec_memory.Ollama.extractor (create ?timeout ~base_url ~model ())

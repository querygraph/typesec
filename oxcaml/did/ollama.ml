module Json = Typesec.Json
module SV = Typesec.Secure_value

type t = { base_url : string; model : string; http : Typesec_http.client }

let rec trim_slashes s =
  if s <> "" && s.[String.length s - 1] = '/' then trim_slashes (String.sub s 0 (String.length s - 1)) else s

let create ?http ~base_url ~model () =
  let http = match http with Some h -> h | None -> Typesec_http.curl_client () in
  { base_url = trim_slashes base_url; model; http }

let ( let* ) = Result.bind

let post t body =
  Result.map_error (fun e -> Did_error.Http e) (t.http.post_json ~url:(t.base_url ^ "/api/chat") ~headers:[] body)

let chat_body t content =
  Json.obj
    [
      ("model", Json.String t.model);
      ("stream", Json.Bool false);
      ("messages", Json.Array [ Json.obj [ ("role", Json.String "user"); ("content", Json.String content) ] ]);
    ]

let reveal p read =
  Result.map_error (fun e -> Did_error.Capability e) (SV.reveal SV.read_sensitive_sensitive read (Gateway.prompt p))

let chat_verified_prompt t p ~infer ~read =
  ignore infer;
  let* plaintext = reveal p read in
  post t (chat_body t plaintext)

let reply_content response =
  match Option.bind (Json.get "message" response) (Json.get "content") with
  | Some (Json.String s) -> Ok s
  | _ -> Error Did_error.Missing_ollama_reply

let chat_verified_prompt_bound t p ~reply_from resolver keys ~infer ~read =
  ignore infer;
  let reply_to = Gateway.prompt_subject p in
  let binding = Seal.binding_for_prompt p in
  let* plaintext = reveal p read in
  let* response = post t (chat_body t plaintext) in
  let* reply = reply_content response in
  let reply_did =
    Did.key (Crypto.sha256_tagged "typesec-did-ollama-reply" (binding.prompt_ref.digest ^ "\n" ^ reply))
  in
  Seal.reply reply_did ~from:reply_from ~to_:reply_to binding reply resolver keys

let chat_wrapped_prompt t envelope =
  let env = Result.get_ok (Json.parse (Envelope.to_json envelope)) in
  post t (Json.obj [ ("model", Json.String t.model); ("stream", Json.Bool false); ("did_envelope", env) ])

(* Differential replay: every line of the corpus holds a request and the
   answer the Rust crate gave (the throwaway oracle links
   typesec-integrations, jsonwebtoken 9.3.1 and serde_json 1.0.157 from the
   workspace Cargo.lock). The OxCaml answer must be identical: decision,
   verified identity, error string, and for providers every recorded HTTP
   request (method, URL, headers, JSON body). Set TYPESEC_JWT_DIFF to replay
   another corpus. *)

open Typesec
open Typesec_integrations
module A = Jwt.Authenticator

let failures = ref 0
let shown = ref 0
let by_tag = Hashtbl.create 32
let get k v = match Json.get k v with Some x -> x | None -> failwith ("missing " ^ k)
let str k v = match Json.get_string k v with Some s -> s | None -> failwith ("missing string " ^ k)
let opt_s = function None -> Json.Null | Some s -> Json.String s
let strings l = Json.Array (List.map (fun s -> Json.String s) l)

let verify_case q =
  let out = get "out" q in
  let cfg = get "config" q in
  let algorithms = List.map (fun a -> Option.get (Jwt.Alg.alg_of_string (Option.get (Json.as_string a)))) (Option.get (Json.as_array (get "algorithms" cfg))) in
  let config =
    { (Jwt.Config.create ~issuer:(str "issuer" cfg) ~audience:(str "audience" cfg) ~jwks_url:"https://issuer.example/jwks") with algorithms }
  in
  let responses = match Json.get "jwks" q with Some j -> [ ("https://issuer.example/jwks", j) ] | None -> [] in
  let auth = A.create ~http:(Typesec_http.static_client responses) config in
  let now_v = Int64.of_string (Json.number_to_string (match get "now" out with Json.Number n -> n | _ -> failwith "now")) in
  let now () = now_v in
  let token = str "token" q in
  let verify =
    match A.verify ~now auth token with
    | Ok v ->
        Json.obj
          [ ( "ok",
              Json.obj
                [ ("subject", Json.String v.subject); ("org_id", opt_s v.org_id);
                  ("organization_membership_id", opt_s v.organization_membership_id); ("roles", strings v.roles);
                  ("permissions", strings v.permissions) ] ) ]
    | Error e -> Json.obj [ ("err", Json.String (A.error_to_string e)) ]
  in
  let creds =
    match A.authenticator ~now auth (Typestate.credentials ~subject:(str "claimed" q) ~token) with
    | Ok s -> Json.obj [ ("ok", Json.String s) ]
    | Error e -> Json.obj [ ("err", Json.String (Typestate.error_to_string e)) ]
  in
  if get "stable" out <> Json.Bool true then None
  else Some (Json.obj [ ("verify", verify); ("credentials", creds) ], Json.obj [ ("verify", get "verify" out); ("credentials", get "credentials" out) ])

let decision_json = function
  | Policy.Allow -> Json.obj [ ("allow", Json.Bool true) ]
  | Policy.Deny r -> Json.obj [ ("deny", Json.String r) ]
  | Policy.Delegate d -> Json.obj [ ("delegate", Json.String (Policy.delegation_to_string d)) ]

let provider_case q =
  let responses = match get "responses" q with Json.Object l -> l | _ -> [] in
  let http, requests = Typesec_http.recording_client responses in
  let base_url = str "base_url" q and api_key = str "api_key" q in
  let engine =
    if str "engine" q = "workos" then Workos.engine ~http ~base_url ~api_key ()
    else
      let t = Arcade.create ~http ~base_url ~api_key () in
      let t =
        List.fold_left
          (fun t m -> match Json.as_array m with Some [ Json.String r; Json.String tool ] -> Arcade.with_tool_mapping ~resource:r ~tool t | _ -> t)
          t (Option.get (Json.as_array (get "tool_map" q)))
      in
      Arcade.engine t
  in
  let d = Policy.check engine ~subject:(str "subject" q) ~action:(str "action" q) ~resource:(str "resource" q) Policy.empty_context in
  let reqs =
    List.map
      (fun (r : Typesec_http.recorded) ->
        Json.obj
          [ ("method", Json.String r.meth); ("url", Json.String r.url);
            ("headers", Json.Array (List.map (fun (k, v) -> Json.Array [ Json.String k; Json.String v ]) r.headers));
            ("body", Option.value r.body ~default:Json.Null) ])
      (requests ())
  in
  Some (Json.obj [ ("decision", decision_json d); ("requests", Json.Array reqs) ], get "out" q)

let () =
  let path = Option.value (Sys.getenv_opt "TYPESEC_JWT_DIFF") ~default:"data/jwt_diff.jsonl" in
  let lines = In_channel.with_open_bin path In_channel.input_lines in
  let total = ref 0 and skipped = ref 0 in
  List.iteri
    (fun i line ->
      if line <> "" then begin
        let q = match Json.parse line with Ok v -> v | Error e -> failwith e in
        let tag = match Json.get_string "tag" q with Some t -> t | None -> str "engine" q in
        let r = if str "op" q = "verify" then verify_case q else provider_case q in
        match r with
        | None -> incr skipped
        | Some (got, expected) ->
            incr total;
            let n, bad = Option.value (Hashtbl.find_opt by_tag tag) ~default:(0, 0) in
            let ok = Json.to_string got = Json.to_string expected in
            Hashtbl.replace by_tag tag (n + 1, if ok then bad else bad + 1);
            if not ok then begin
              incr failures;
              if !shown < 25 then begin
                incr shown;
                Printf.printf "DIFF line %d (%s)\n  ocaml: %s\n  rust:  %s\n%!" (i + 1) tag (Json.to_string got) (Json.to_string expected)
              end
            end
      end)
    lines;
  let tags = List.sort compare (Hashtbl.fold (fun k v acc -> (k, v) :: acc) by_tag []) in
  List.iter (fun (k, (n, bad)) -> Printf.printf "  %-18s %5d%s\n" k n (if bad > 0 then Printf.sprintf "  (%d differ)" bad else "")) tags;
  Printf.printf "jwt/provider differential (%s): %d cases, %d skipped (clock ticked during the Rust run), %d differences\n" path !total !skipped !failures;
  if !failures > 0 then exit 1

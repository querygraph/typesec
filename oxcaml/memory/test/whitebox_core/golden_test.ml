(* Byte-level parity with the Rust crate: serde JSON and every canonical
   digest below were produced by typesec-memory itself (a throwaway cargo
   program over the same inputs), so a drift in field order, timestamp
   formatting, escaping or domain tags fails here. *)

open Typesec
open Check

let record_wire = {golden|{"id":"mem-0001","space_id":"memory/tenant:acme/research","kind":"profile","label":"sensitive","quarantined":false,"entities":[{"name":"Alice","kind":"person"}],"provenance":{"source":"guarded_tool","tool":"search","call_id":null},"governed_source_scope":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observed_at":"2024-06-01T12:00:00.123456789Z","valid_from":"2024-01-01T00:00:00Z","invalid_at":null,"expires_at":"2030-01-01T00:00:00.5Z","purposes":["research"],"content":{"text":"Café \"quote\" \n line","attributes":{"z":1,"a":[true,null,2.5]}}}|golden}
let draft_wire = {golden|{"kind":"semantic","content":{"text":"governed fact"},"provenance":{"source":"cognition","job_id":"j","source_ids":["b","a"],"source_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","algorithm":"x","algorithm_version":"1"},"label":"public","entities":[],"valid_from":"2024-02-03T04:05:06.007Z","expires_at":null,"purposes":["p"]}|golden}

let d c = "sha256:" ^ String.make 64 c
let decode name f s = ok ~to_string:Fun.id name (Serde.of_string f s)

let binding : Cognition_types.binding =
  { space_id = "memory/tenant:acme/research"; subject = "did:key:researcher"; purpose = "research";
    governed_source_scope = Some (Result.get_ok (Scope.of_digest (d 'a'))); governed_scan_digest = d '1';
    snapshot_digest = d '2'; plan_task_digest = d '3'; authorization_receipt_digest = d '4';
    effective_projection = [ "text"; "id"; "valid_from" ]; source_manifest_digest = d '5'; typedid_request_digest = d '6' }

let serde_and_digests_match_the_rust_crate () =
  let record = decode "record" Record.stored_of_json record_wire in
  eq_str "record json" ~expected:{golden|{"id":"mem-0001","space_id":"memory/tenant:acme/research","kind":"profile","label":"sensitive","quarantined":false,"entities":[{"name":"Alice","kind":"person"}],"provenance":{"source":"guarded_tool","tool":"search","call_id":null},"governed_source_scope":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observed_at":"2024-06-01T12:00:00.123456789Z","valid_from":"2024-01-01T00:00:00Z","invalid_at":null,"expires_at":"2030-01-01T00:00:00.500Z","purposes":["research"],"content":{"text":"Café \"quote\" \n line","attributes":{"a":[true,null,2.5],"z":1}}}|golden} (Json.to_string (Record.stored_to_json record));
  eq_str "precondition" ~expected:"sha256:240934511d04b16b1d08e4bf73fd4b63a36fc6aa365609e2ac2c0a22e495b10c" (Apply.source_precondition_for_record record).record_digest;
  let draft = decode "draft" Record.draft_of_json draft_wire in
  eq_str "draft digest" ~expected:"sha256:fd49a364611e0f552abc81d1a2507aa652bffb2eb7d1fb294da469cc8cce195f" (Governed.draft_digest draft);
  eq_str "binding digest" ~expected:"sha256:1c8ea61181b08564d23abf9f4ee94a61c22c73e0251584fdebbcdc12d423af94"
    (ok ~to_string:Error.apply_to_string "binding" (Apply.binding_canonical_digest binding));
  let proposal =
    Proposal.create ~job_id:"job-42" ~input_snapshot:(d '2') ~source_digest:(d '5') ~algorithm:"marciana.summarize"
      ~algorithm_version:"1" ~source_ids:[ "mem-0001" ] ~joined_label:Label.Sensitive
    |> Proposal.with_drafts [ draft ]
    |> Proposal.with_plan (Vault_types.then_ (Vault_types.Supersede { superseded = [ "mem-0001" ]; replacement = draft }) Vault_types.empty_plan)
    |> Proposal.with_binding binding
  in
  let proposal = { proposal with evidence = [ "e1" ]; created_at = Option.get (Time.parse "2025-05-05T05:05:05.000005Z") } in
  eq_str "proposal json" ~expected:{golden|{"schema_version":4,"effect":"mutated","job_id":"job-42","input_snapshot":"sha256:2222222222222222222222222222222222222222222222222222222222222222","source_digest":"sha256:5555555555555555555555555555555555555555555555555555555555555555","algorithm":"marciana.summarize","algorithm_version":"1","source_ids":["mem-0001"],"joined_label":"sensitive","drafts":[{"kind":"semantic","content":{"text":"governed fact"},"provenance":{"source":"cognition","job_id":"j","source_ids":["b","a"],"source_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","algorithm":"x","algorithm_version":"1"},"label":"public","entities":[],"valid_from":"2024-02-03T04:05:06.007Z","expires_at":null,"purposes":["p"]}],"plan":{"steps":[{"Supersede":{"superseded":["mem-0001"],"replacement":{"kind":"semantic","content":{"text":"governed fact"},"provenance":{"source":"cognition","job_id":"j","source_ids":["b","a"],"source_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","algorithm":"x","algorithm_version":"1"},"label":"public","entities":[],"valid_from":"2024-02-03T04:05:06.007Z","expires_at":null,"purposes":["p"]}}}]},"evidence":["e1"],"created_at":"2025-05-05T05:05:05.000005Z","binding":{"spaceId":"memory/tenant:acme/research","subject":"did:key:researcher","purpose":"research","governedSourceScope":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","governedScanDigest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","snapshotDigest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","planTaskDigest":"sha256:3333333333333333333333333333333333333333333333333333333333333333","authorizationReceiptDigest":"sha256:4444444444444444444444444444444444444444444444444444444444444444","effectiveProjection":["text","id","valid_from"],"sourceManifestDigest":"sha256:5555555555555555555555555555555555555555555555555555555555555555","typedidRequestDigest":"sha256:6666666666666666666666666666666666666666666666666666666666666666"}}|golden} (Json.to_string (Proposal.to_json proposal));
  eq_str "proposal digest" ~expected:"sha256:5e4062d402f22dc2fa69713ad7c62cfc5feba10a791007791306f93638a672fb"
    (ok ~to_string:Error.apply_to_string "proposal" (Apply.proposal_canonical_digest proposal));
  let key =
    ok ~to_string:Error.apply_to_string "key"
      (Identity.key_for_authority ~space_id:"memory/tenant:acme/research" ~subject:"did:key:researcher" ~purpose:"research" ~job_id:"job-42")
  in
  eq_str "key json" ~expected:{golden|{"spaceId":"memory/tenant:acme/research","authorityScopeDigest":"sha256:89b1dce072fbbed5d357ff59ccc7d8b0cb1963b4c46d7738257fac6eef85adf9","jobId":"job-42"}|golden} (Json.to_string (Cognition_types.key_to_json key))

let tests = [ ("serde_and_digests_match_the_rust_crate", serde_and_digests_match_the_rust_crate) ]

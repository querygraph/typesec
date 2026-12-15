(* The Rust pydantic_ai/tests.rs and otel/tests.rs. *)

open Typesec
open Typesec_integrations
module Th = Th

let pydantic () =
  let cap =
    Pydantic_ai.create ~id:"typesec_reports" ~description:"Use for governed report access."
      ~instructions:"Check Typesec policy before using protected report data."
    |> Pydantic_ai.defer_loading true
    |> Pydantic_ai.with_tool
         (Pydantic_ai.tool ~name:"summarize_report" ~description:"Summarize a sensitive report."
            ~required_permission:"read_sensitive" ~resource_id:"reports/q1")
  in
  (* Byte-identical to serde_json::to_string of the Rust struct. *)
  Th.eq "capability json"
    ~expected:
      {|{"id":"typesec_reports","description":"Use for governed report access.","instructions":"Check Typesec policy before using protected report data.","defer_loading":true,"tools":[{"name":"summarize_report","description":"Summarize a sensitive report.","required_permission":"read_sensitive","resource_id":"reports/q1"}]}|}
    (Pydantic_ai.to_json cap)

let otel () =
  let exporter, finished = Otel.in_memory () in
  let sink = Otel.sink exporter in
  let ts = 1783080000.0 (* 2026-07-03T12:00:00Z *) in
  let event result = { Audit.subject = "agent:analyst"; action = "read"; resource = "reports/q1"; result; timestamp = ts } in
  sink (event Policy.Allow);
  sink (event (Policy.Deny "no grant"));
  sink (event (Policy.delegate "rbac" "uncovered"));
  let spans = finished () in
  Th.check "three spans" (List.length spans = 3);
  List.iter
    (fun (s : Otel.span) ->
      Th.eq "span name" ~expected:"typesec.decision" s.name;
      Th.check "timestamps" (s.start_time = ts && s.end_time = ts);
      Th.check "subject" (List.assoc_opt "typesec.subject" s.attributes = Some "agent:analyst");
      Th.check "resource" (List.assoc_opt "typesec.resource" s.attributes = Some "reports/q1"))
    spans;
  Th.check "verdicts" (List.map (fun (s : Otel.span) -> List.assoc "typesec.verdict" s.attributes) spans = [ "allow"; "deny"; "delegate" ]);
  Th.check "deny reason" (List.assoc_opt "typesec.reason" (List.nth spans 1).attributes = Some "no grant");
  Th.check "delegate reason" (List.assoc_opt "typesec.reason" (List.nth spans 2).attributes = Some "rbac: uncovered");
  Th.check "allow has no reason" (List.assoc_opt "typesec.reason" (List.hd spans).attributes = None);
  (* Installed as the process audit sink, minting emits a span. *)
  let exporter, finished = Otel.in_memory () in
  Audit.set_sink (Otel.sink exporter);
  let engine = Policy.of_fun (fun ~subject:_ ~action:_ ~resource:_ _ -> Policy.Allow) in
  ignore (Capability.mint Perm.read engine ~subject:"s" ~resource:"r" ());
  Audit.clear_sinks ();
  Th.check "mint emits a span" (List.length (finished ()) = 1)

let run () = pydantic (); otel ()

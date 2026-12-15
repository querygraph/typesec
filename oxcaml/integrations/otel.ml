(* OpenTelemetry audit sink ([typesec_integrations::otel], feature [otel]):
   one [typesec.decision] span per policy decision, with [typesec.subject] /
   [typesec.action] / [typesec.resource] / [typesec.verdict] (and
   [typesec.reason] on deny and delegate) string attributes, started and
   ended at the decision time.

   There is no OpenTelemetry SDK for OCaml here, so the tracer is a small
   exporter interface; the Rust module ships no exporter of its own either
   (the application supplies the tracer). *)

open Typesec

let decision_span_name = "typesec.decision"

type span = {
  name : string;
  start_time : float;  (** seconds since the epoch *)
  end_time : float;
  attributes : (string * string) list;  (** in the order Rust adds them *)
}

type exporter = { export : span -> unit }

let span_of_event (e : Audit.event) : span =
  let verdict, reason =
    match e.result with
    | Policy.Allow -> ("allow", None)
    | Policy.Deny r -> ("deny", Some r)
    | Policy.Delegate d -> ("delegate", Some (Policy.delegation_to_string d))
  in
  let attributes =
    [ ("typesec.subject", e.subject); ("typesec.action", e.action); ("typesec.resource", e.resource);
      ("typesec.verdict", verdict) ]
    @ match reason with Some r -> [ ("typesec.reason", r) ] | None -> []
  in
  { name = decision_span_name; start_time = e.timestamp; end_time = e.timestamp; attributes }

(** [OtelAuditSink::new(tracer)]: install with [Audit.add_sink] or
    [Audit.set_sink]. *)
let sink (x : exporter) : Audit.event -> unit = fun e -> x.export (span_of_event e)

(** An in-memory exporter ([InMemorySpanExporter]) and its finished spans. *)
let in_memory () : exporter * (unit -> span list) =
  let spans = ref [] and lock = Mutex.create () in
  ( { export = (fun s -> Mutex.protect lock (fun () -> spans := s :: !spans)) },
    fun () -> Mutex.protect lock (fun () -> List.rev !spans) )

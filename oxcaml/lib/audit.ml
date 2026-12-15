(* Structured audit events (`typesec_core::policy::audit`). Every mint emits
   one, allow or deny. Sinks are process-wide; with none installed the event
   is dropped, as the Rust `tracing` default subscriber does. *)

type event = { subject : string; action : string; resource : string; result : Policy.result; timestamp : float }

let sinks : (event -> unit) list Atomic.t = Atomic.make []

let add_sink f =
  let rec go () =
    let cur = Atomic.get sinks in
    if not (Atomic.compare_and_set sinks cur (f :: cur)) then go ()
  in
  go ()

let record (e : event) = List.iter (fun f -> f e) (Atomic.get sinks)

(* `set_audit_sink`: replace every installed sink with [f]. *)
let set_sink f = Atomic.set sinks [ f ]
let clear_sinks () = Atomic.set sinks []

(* `format_audit_timestamp`: RFC 3339, UTC, millisecond precision, `Z`
   suffix (chrono `to_rfc3339_opts(SecondsFormat::Millis, true)`). *)
let format_timestamp (t : float) : string =
  let secs = Float.floor t in
  let ms = truncate ((t -. secs) *. 1000.) in
  let tm = Unix.gmtime secs in
  Printf.sprintf "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ" (tm.tm_year + 1900) (tm.tm_mon + 1) tm.tm_mday tm.tm_hour
    tm.tm_min tm.tm_sec (min ms 999)

(* The structured fields `AuditEvent::log` emits, in its order. A delegation's
   context is rendered as Rust's `{:?}` of an `Option<String>`. *)
let fields (e : event) : (string * string) list =
  let base = [ ("subject", e.subject); ("action", e.action); ("resource", e.resource) ] in
  let ts = [ ("ts", format_timestamp e.timestamp) ] in
  match e.result with
  | Policy.Allow -> base @ [ ("verdict", "allow") ] @ ts
  | Policy.Deny reason -> base @ [ ("verdict", "deny"); ("reason", reason) ] @ ts
  | Policy.Delegate d ->
      let context = match d.context with Some c -> Printf.sprintf "Some(%S)" c | None -> "None" in
      base @ [ ("verdict", "delegate"); ("engine", d.engine); ("reason", d.reason); ("context", context) ] @ ts

let to_string (e : event) = String.concat ";" (List.map (fun (k, v) -> k ^ "=" ^ v) (fields e))

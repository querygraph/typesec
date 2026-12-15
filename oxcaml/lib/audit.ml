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

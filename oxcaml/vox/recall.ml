(* The vault computes these facts from a single snapshot. Candidate
   order, time, scope and policy are inputs to this example. *)
type row = {
  id : string;
  level : Verified.level;
  inside : bool;
  unrestricted : bool;
  valid : bool;
  expired : bool;
  allowed : bool;
}

let decide ceiling r =
  match Verified.verdict r.inside r.unrestricted r.valid r.expired r.allowed with
  | Outside | Quarantined | Invalid | Expired | Denied -> None
  | Visible ->
      let within, _ = Verified.labels r.level ceiling in
      (* Content-selected searches must suppress, even if reporting
         an above-clearance stub would be legal for a direct lookup. *)
      match Verified.disclosure within false with
      | Reveal -> Some r.id
      | Suppress | Redact -> None

let search ?pool ~jobs ~grain ~limit ~ceiling rows =
  Aurox.Ordered.filter_map ?pool ~jobs ~grain ~limit (decide ceiling) rows

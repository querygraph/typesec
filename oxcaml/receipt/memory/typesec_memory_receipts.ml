module M = Typesec_memory
module R = Typesec_receipt

let decision (d : M.Receipt.decision) =
  let now =
    match R.Time.of_unix ~sec:(Int64.to_int d.decided_at.sec) ~nsec:d.decided_at.nsec with
    | Some t -> t
    | None -> invalid_arg "deletion receipt time is outside chrono's range"
  in
  let r = R.Decision.make ~subject:d.subject ~action:d.action ~resource:d.resource ~now ~ttl:(R.Time.seconds d.ttl_seconds) in
  match d.tool with Some tool -> R.Decision.for_tool_call tool d.call_id r | None -> r

let issuer i = { M.Receipt.issue = (fun d -> R.Issuer.issue i (decision d)) }

let issue_receipt tomb i ~subject space ~ttl_seconds =
  M.Receipt.issue_receipt tomb (issuer i) ~subject space ~ttl_seconds

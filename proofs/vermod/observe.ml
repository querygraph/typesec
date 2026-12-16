open Visibility

let () =
  for i = 0 to 3 do
    for j = 0 to 3 do
      let a = Z.of_int i and b = Z.of_int j in
      Printf.printf "%b %s\n" (Labels.lean_withinLimit a b) (Z.to_string (Labels.lean_joinLabel a b))
    done
  done;
  for mask = 0 to 31 do
    let bit n = mask land (1 lsl n) <> 0 in
    print_endline
      (match lean_checkRecord (bit 4) (bit 3) (bit 2) (bit 1) (bit 0) with
       | Outside -> "Outside" | Quarantined -> "Quarantined" | Invalid -> "Invalid"
       | Expired -> "Expired" | Denied -> "Denied" | Visible -> "Visible")
  done;
  for mask = 0 to 3 do
    print_endline
      (match lean_disclose (mask land 2 <> 0) (mask land 1 <> 0) with
       | Suppress -> "Suppress" | Redact -> "Redact" | Reveal -> "Reveal")
  done

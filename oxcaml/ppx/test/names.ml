(* stdin: one identifier per line -> Typesec_ppx.pascal_to_snake (for
   macro_differential.py). *)
let () = In_channel.input_lines stdin |> List.iter (fun l -> print_endline (Typesec_ppx.pascal_to_snake l))

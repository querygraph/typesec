(* JSON-lines driver for differential.py: each request line carries "op"
   and is answered by Typesec_wasm.Dispatch, the code the JS host calls. *)

let () =
  try
    while true do
      let line = input_line stdin in
      let op = match Typesec.Json.parse line with Ok v -> Option.value (Typesec.Json.get_string "op" v) ~default:"" | Error _ -> "" in
      print_endline (Typesec_wasm.Dispatch.call op line)
    done
  with End_of_file -> ()

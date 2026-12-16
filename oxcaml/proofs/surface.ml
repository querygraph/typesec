(* Compiled observations for scripts/verify_lean.py --oxcaml. Use the public
   witnesses and zip, including its runtime output label. *)
open Typesec
open Secure_value

let row left pub internal_w sensitive_w secret_w =
  let combine right witness =
    let value label = wrap label ~resource:"r" () in
    let result = Result.get_ok (zip witness (value left) (value right)) in
    Json.string (label_name (label result))
  in
  Json.Array
    [ combine public pub; combine internal internal_w; combine sensitive sensitive_w; combine secret secret_w ]

let joins =
  Json.Array
    [
      row public Public_public Public_internal Public_sensitive Public_secret;
      row internal Internal_public Internal_internal Internal_sensitive Internal_secret;
      row sensitive Sensitive_public Sensitive_internal Sensitive_sensitive Sensitive_secret;
      row secret Secret_public Secret_internal Secret_sensitive Secret_secret;
    ]

let () =
  let labels = [ label_name public; label_name internal; label_name sensitive; label_name secret ] in
  let authorities = [ read_authority public; read_authority internal; read_authority sensitive; read_authority secret ] in
  let strings xs = Json.Array (List.map Json.string xs) in
  let matrix rows entries =
    (* A projection onto known names alone could silently hide a new witness. *)
    List.iter
      (fun (r, p) ->
        if not (List.mem r rows && List.mem p Perm.names) then
          failwith (Printf.sprintf "unregistered witness (%s, %s)" r p))
      entries;
    let row r = Json.Array (List.map (fun p -> Json.Bool (List.mem (r, p) entries)) Perm.names) in
    Json.Array (List.map row rows)
  in
  Json.obj
    [
      ("permissions", strings Perm.names);
      ("labels", strings labels);
      ("authorities", strings authorities);
      ("implies", matrix Perm.names Perm.edges);
      ("joins", joins);
      ("reveals", matrix labels reveals_table);
    ]
  |> Json.to_string |> print_endline

(* `typesec generate --policy <yaml> --out <file>` minus the argument parsing
   and the reading of <yaml> (which the CLI shares with check/validate):
   parse, validate, generate, write, and return the line the Rust CLI prints.
   Errors are the message the Rust CLI prints after "Error: ". *)

(* Rust's io::Error display for the errors `std::fs::write` commonly hits
   (macOS errno numbers, as the CLI's reader reports them). *)
let os_error (e : Unix.error) =
  let code = function
    | Unix.ENOENT -> Some 2 | Unix.EACCES -> Some 13 | Unix.EISDIR -> Some 21 | Unix.ENOTDIR -> Some 20
    | Unix.EROFS -> Some 30 | Unix.ENOSPC -> Some 28 | Unix.EEXIST -> Some 17 | _ -> None
  in
  match code e with
  | Some n -> Printf.sprintf "%s (os error %d)" (Unix.error_message e) n
  | None -> Unix.error_message e

let write_file path contents : (unit, string) result =
  match Unix.openfile path [ Unix.O_WRONLY; Unix.O_CREAT; Unix.O_TRUNC; Unix.O_CLOEXEC ] 0o666 with
  | exception Unix.Unix_error (e, _, _) -> Error (os_error e)
  | fd ->
      Fun.protect ~finally:(fun () -> Unix.close fd) (fun () ->
          let len = String.length contents in
          let rec go off =
            if off >= len then Ok ()
            else match Unix.write_substring fd contents off (len - off) with
              | n -> go (off + n)
              | exception Unix.Unix_error (e, _, _) -> Error (os_error e)
          in
          go 0)

type target = Rust | Ocaml

let run ?(target = Rust) ~(yaml : string) ~(out : string) () : (string, string) result =
  let ( let* ) = Result.bind in
  let* policy = Typesec.Rbac.policy_of_yaml yaml in
  let* () = Typesec.Rbac.validate policy in
  let* code = match target with Rust -> Ok (Rust_gen.generate policy) | Ocaml -> Ocaml_gen.generate policy in
  let* () = write_file out code in
  let what = match target with Rust -> "role structs" | Ocaml -> "role modules" in
  Ok (Printf.sprintf "\xe2\x9c\x93 Generated %d %s \xe2\x86\x92 %s" (List.length policy.roles) what out)

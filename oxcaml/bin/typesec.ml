(* `typesec`: the OxCaml port of crates/typesec-cli. Parsing, help and usage
   errors follow clap (exit 2); a failed command prints Rust's anyhow report
   ("Error: <message>", then any "Caused by:" chain) on stderr and exits 1;
   `check` and `run` exit 0 / 1 / 2 for allow / deny / delegate. *)

open Typesec_cli

let () =
  (* Rust ignores SIGPIPE: a closed pipe is a write error, not a kill. *)
  Sys.Safe.set_signal Sys.sigpipe Sys.Signal_ignore;
  let code =
    match Clap.parse Commands.all (List.tl (Array.to_list Sys.argv)) with
    | exception Clap.Exit_with code -> code
    | command, parsed -> (
        match Commands.dispatch command parsed with
        | code -> code
        | exception Common.Failed chain ->
            flush stdout;
            prerr_endline (Common.report chain);
            1)
  in
  flush stdout;
  exit code

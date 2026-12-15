(* The clap emulation: help text and the usage-error contract (first line,
   exit 2) that cli_differential.py checks against the Rust binary. *)

open Test_harness
open Typesec_cli

let parse argv = Clap.parse Commands.all argv

(* Run [f] with stdout and stderr captured; returns (exit code, out, err). *)
let captured f =
  let tmp_out = Filename.temp_file "clap" ".out" and tmp_err = Filename.temp_file "clap" ".err" in
  let save_out = Unix.dup Unix.stdout and save_err = Unix.dup Unix.stderr in
  let redirect path fd = let f = Unix.openfile path [ Unix.O_WRONLY; Unix.O_TRUNC ] 0 in Unix.dup2 f fd; Unix.close f in
  flush stdout; flush stderr;
  redirect tmp_out Unix.stdout;
  redirect tmp_err Unix.stderr;
  let code = match f () with () -> -1 | exception Clap.Exit_with c -> c in
  flush stdout; flush stderr;
  Unix.dup2 save_out Unix.stdout;
  Unix.dup2 save_err Unix.stderr;
  let read p = In_channel.with_open_bin p In_channel.input_all in
  (code, read tmp_out, read tmp_err)

let first_line s = match String.split_on_char '\n' s with l :: _ -> l | [] -> ""

let run () =
  test "version" (fun () ->
      let code, out, _ = captured (fun () -> ignore (parse [ "--version" ])) in
      eq_int "exit" code 0;
      eq_str "text" out "typesec 0.14.0\n");
  test "check_help_layout" (fun () ->
      let help = Clap.command_help Commands.check in
      check "usage" (contains ~sub:"Usage: typesec check [OPTIONS] --policy <POLICY> --subject <SUBJECT> --action <ACTION> --resource <RESOURCE>" help);
      check "verbose second" (contains ~sub:"      --policy <POLICY>        Path to the policy YAML file\n  -v, --verbose " help);
      check "default shown" (contains ~sub:"[default: 127.0.0.1:8095]" (Clap.command_help Commands.proxy)));
  test "usage_errors_exit_2" (fun () ->
      let cases =
        [ ([ "foo" ], "error: unrecognized subcommand 'foo'");
          ([ "check" ], "error: the following required arguments were not provided:");
          ([ "check"; "--policy" ], "error: a value is required for '--policy <POLICY>' but none was supplied");
          ([ "check"; "--json=true" ], "error: unexpected value 'true' for '--json' found; no more were expected");
          ([ "check"; "--subject"; "-v" ], "error: a value is required for '--subject <SUBJECT>' but none was supplied");
          ([ "check"; "--subject"; "-5" ], "error: unexpected argument '-5' found");
          ([ "check"; "-v"; "-v" ], "error: the argument '--verbose' cannot be used multiple times");
          ([ "memory-serve"; "--max-clearance"; "top" ], "error: invalid value 'top' for '--max-clearance <MAX_CLEARANCE>': unknown clearance 'top'");
          ([ "-v" ], "error: 'typesec' requires a subcommand but one was not provided") ]
      in
      List.iter
        (fun (argv, expected) ->
          let code, _, err = captured (fun () -> ignore (parse argv)) in
          eq_int (String.concat " " argv) code 2;
          eq_str (String.concat " " argv) (first_line err) expected)
        cases);
  test "values_and_defaults" (fun () ->
      let _, p = parse [ "proxy"; "--policy"; "p"; "--subject"; "s"; "--bindings"; "b"; "--upstream"; "u"; "--filter-tools" ] in
      check "default listen" (Clap.get p "listen" = Some "127.0.0.1:8095");
      check "flag" (Clap.has p "filter-tools");
      let _, p = parse [ "mcp-gate"; "--policy=p"; "--subject"; ""; "--bindings"; "b"; "--"; "srv"; "--x" ] in
      check "empty separate value allowed" (Clap.get p "subject" = Some "");
      check "trailing args" (p.trailing_args = [ "srv"; "--x" ]))

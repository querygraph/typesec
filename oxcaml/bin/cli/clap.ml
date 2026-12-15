(* The observable command-line behaviour of the Rust CLI's clap 4 derive
   parser: help and version output, and usage errors (first line
   "error: ...", exit code 2). Only what a script can see is reproduced: the
   help text byte for byte, the first error line and the exit code. The
   "Usage:" line printed under an error is clap's general usage, which can
   differ from clap's context-dependent one. *)

type arg = {
  long : string;
  value_name : string option; (* None: a boolean flag *)
  help : string;
  required : bool;
  default : string option;
  check : (string -> (unit, string) result) option; (* clap value_parser *)
}

type positional = { pname : string; phelp : string } (* `last = true, required = true` *)

type command = { name : string; about : string; args : arg list; trailing : positional option }

let opt ?(required = false) ?default ?check long help =
  { long; value_name = Some (String.uppercase_ascii (String.map (function '-' -> '_' | c -> c) long)); help; required; default; check }

let req long help = opt ~required:true long help
let flag long help = { long; value_name = None; help; required = false; default = None; check = None }

let version = "typesec 0.14.0"
let about = "Type-level AI security policy enforcement CLI"
let verbose_help = "Enable verbose logging (set RUST_LOG=debug for full detail)"

(* ---- help text --------------------------------------------------------- *)

let arg_display a = match a.value_name with Some v -> Printf.sprintf "--%s <%s>" a.long v | None -> "--" ^ a.long

let usage (c : command) =
  let req = List.filter_map (fun a -> if a.required then Some (arg_display a) else None) c.args in
  let trailing = match c.trailing with Some p -> [ Printf.sprintf "-- <%s>..." p.pname ] | None -> [] in
  (* -h/--help is always optional, so clap always shows [OPTIONS]. *)
  String.concat " " (("typesec " ^ c.name) :: "[OPTIONS]" :: (req @ trailing))

(* Rows of the Options table: (left column, help). Clap lists the global
   --verbose right after the command's first argument. *)
let option_rows (c : command) =
  let with_default a =
    match a.default with Some d -> Printf.sprintf "%s [default: %s]" a.help d | None -> a.help
  in
  let own = List.map (fun a -> ("    " ^ arg_display a, with_default a)) c.args in
  let verbose = ("-v, --verbose", verbose_help) in
  let rows = match own with first :: rest -> first :: verbose :: rest | [] -> [ verbose ] in
  rows @ [ ("-h, --help", "Print help") ]

let table rows =
  let width = List.fold_left (fun w (l, _) -> max w (String.length l)) 0 rows in
  String.concat "" (List.map (fun (l, h) -> Printf.sprintf "  %s%s  %s\n" l (String.make (width - String.length l) ' ') h) rows)

let command_help (c : command) =
  let args =
    match c.trailing with
    | Some p -> Printf.sprintf "Arguments:\n%s\n" (table [ (Printf.sprintf "<%s>..." p.pname, p.phelp) ])
    | None -> ""
  in
  Printf.sprintf "%s\n\nUsage: %s\n\n%sOptions:\n%s" c.about (usage c) args (table (option_rows c))

let help_about = "Print this message or the help of the given subcommand(s)"

let main_help (commands : command list) =
  let rows = List.map (fun c -> (c.name, c.about)) commands @ [ ("help", help_about) ] in
  Printf.sprintf "%s\n\nUsage: typesec [OPTIONS] <COMMAND>\n\nCommands:\n%s\nOptions:\n%s" about (table rows)
    (table [ ("-v, --verbose", verbose_help); ("-h, --help", "Print help"); ("-V, --version", "Print version") ])

let help_help = Printf.sprintf "%s\n\nUsage: typesec help [COMMAND]...\n\nArguments:\n  [COMMAND]...  Print help for the subcommand(s)\n" help_about

(* ---- errors ------------------------------------------------------------ *)

exception Exit_with of int

let usage_error ?usage_line msg =
  let tail =
    match usage_line with
    | Some u -> Printf.sprintf "\nUsage: %s\n\nFor more information, try '--help'.\n" u
    | None -> "\nFor more information, try '--help'.\n"
  in
  prerr_string ("error: " ^ msg ^ "\n" ^ tail);
  raise (Exit_with 2)

let print_and_exit text = print_string text; raise (Exit_with 0)

(* ---- parsing ----------------------------------------------------------- *)

type parsed = { values : (string * string) list; flags : string list; trailing_args : string list; verbose : bool }

let get p long = List.assoc_opt long p.values
let has p long = List.mem long p.flags

let is_flag_like tok = String.length tok > 1 && tok.[0] = '-'

let parse_command ~verbose (c : command) (tokens : string list) : parsed =
  let u = usage c in
  let err msg = usage_error ~usage_line:u msg in
  let values = ref [] and flags = ref [] and trailing = ref [] and verbose_here = ref false in
  let find long = List.find_opt (fun a -> a.long = long) c.args in
  let set_verbose () =
    if !verbose_here then err "the argument '--verbose' cannot be used multiple times";
    verbose_here := true
  in
  let set_value a v =
    if List.mem_assoc a.long !values then err (Printf.sprintf "the argument '%s' cannot be used multiple times" (arg_display a));
    (match a.check with
    | Some f -> (
        match f v with
        | Ok () -> ()
        | Error e -> usage_error (Printf.sprintf "invalid value '%s' for '%s': %s" v (arg_display a) e))
    | None -> ());
    values := (a.long, v) :: !values
  in
  let set_flag a =
    if List.mem a.long !flags then err (Printf.sprintf "the argument '%s' cannot be used multiple times" (arg_display a));
    flags := a.long :: !flags
  in
  (* Is [tok] (flag-like) an argument this command knows? *)
  let known tok =
    if String.length tok > 2 && tok.[1] = '-' then
      let body = String.sub tok 2 (String.length tok - 2) in
      let name = match String.index_opt body '=' with Some i -> String.sub body 0 i | None -> body in
      name = "help" || name = "verbose" || find name <> None
    else tok = "--" || tok.[1] = 'v' || tok.[1] = 'h'
  in
  let rec go dashdash = function
    | [] -> ()
    | tok :: rest when dashdash -> (
        match c.trailing with
        | Some _ -> trailing := tok :: !trailing; go true rest
        | None -> err (Printf.sprintf "unexpected argument '%s' found" tok))
    | "--" :: rest -> go true rest
    | tok :: rest when String.length tok > 2 && String.sub tok 0 2 = "--" ->
        let body = String.sub tok 2 (String.length tok - 2) in
        let name, inline =
          match String.index_opt body '=' with
          | Some i -> (String.sub body 0 i, Some (String.sub body (i + 1) (String.length body - i - 1)))
          | None -> (body, None)
        in
        let flag_value_error v =
          err (Printf.sprintf "unexpected value '%s' for '--%s' found; no more were expected" v name)
        in
        (match (name, inline) with
        | "help", None -> print_and_exit (command_help c)
        | "verbose", None -> set_verbose ()
        | ("help" | "verbose"), Some v -> flag_value_error v
        | _ -> ());
        if name = "help" || name = "verbose" then go false rest
        else begin
          match find name with
          | None -> err (Printf.sprintf "unexpected argument '--%s' found" name)
          | Some ({ value_name = None; _ } as a) -> (
              match inline with Some v -> flag_value_error v | None -> set_flag a; go false rest)
          | Some a -> (
              match (inline, rest) with
              | Some "", _ -> usage_error (Printf.sprintf "a value is required for '%s' but none was supplied" (arg_display a))
              | Some v, _ -> set_value a v; go false rest
              | None, v :: rest' when not (is_flag_like v) -> set_value a v; go false rest'
              | None, v :: _ when not (known v) -> err (Printf.sprintf "unexpected argument '%s' found" (if String.length v > 1 && v.[1] = '-' then v else String.sub v 0 2))
              | None, _ -> usage_error (Printf.sprintf "a value is required for '%s' but none was supplied" (arg_display a)))
        end
    | tok :: rest when is_flag_like tok ->
        String.iteri
          (fun i ch ->
            if i > 0 then
              match ch with
              | 'v' -> set_verbose ()
              | 'h' -> print_and_exit (command_help c)
              | ch -> err (Printf.sprintf "unexpected argument '-%c' found" ch))
          tok;
        go false rest
    | tok :: _ -> err (Printf.sprintf "unexpected argument '%s' found" tok)
  in
  go false tokens;
  let missing =
    List.filter_map (fun a -> if a.required && not (List.mem_assoc a.long !values) then Some (arg_display a) else None) c.args
    @ (match c.trailing with Some p when !trailing = [] -> [ Printf.sprintf "<%s>..." p.pname ] | _ -> [])
  in
  if missing <> [] then
    usage_error ~usage_line:u
      ("the following required arguments were not provided:\n" ^ String.concat "\n" (List.map (fun m -> "  " ^ m) missing));
  let defaults = List.filter_map (fun a -> match a.default with Some d when not (List.mem_assoc a.long !values) -> Some (a.long, d) | _ -> None) c.args in
  { values = List.rev !values @ defaults; flags = !flags; trailing_args = List.rev !trailing; verbose = verbose || !verbose_here }

(* Top level: [typesec [-v] <COMMAND> ...]. Returns the command and its
   parsed arguments, or raises [Exit_with] after printing what clap prints. *)
let parse (commands : command list) (argv : string list) : command * parsed =
  let main_usage = "typesec [OPTIONS] <COMMAND>" in
  let err msg = usage_error ~usage_line:main_usage msg in
  let find name = List.find_opt (fun c -> c.name = name) commands in
  let verbose = ref false in
  let set_verbose () =
    if !verbose then err "the argument '--verbose' cannot be used multiple times";
    verbose := true
  in
  let rec go = function
    | [] ->
        if argv = [] then (prerr_string (main_help commands); raise (Exit_with 2));
        err
          (Printf.sprintf "'typesec' requires a subcommand but one was not provided\n  [subcommands: %s]"
             (String.concat ", " (List.map (fun c -> c.name) commands @ [ "help" ])))
    | ("--help" | "-h") :: _ -> print_and_exit (main_help commands)
    | ("--version" | "-V") :: _ -> print_endline version; raise (Exit_with 0)
    | "--verbose" :: rest -> set_verbose (); go rest
    | "--" :: tok :: _ -> err (Printf.sprintf "unexpected argument '%s' found" tok)
    | [ "--" ] -> go []
    | tok :: _ when String.length tok > 2 && String.sub tok 0 2 = "--" ->
        let name = match String.index_opt tok '=' with Some i -> String.sub tok 0 i | None -> tok in
        (match name with
        | "--help" | "--version" | "--verbose" ->
            err (Printf.sprintf "unexpected value '%s' for '%s' found; no more were expected"
                   (String.sub tok (String.length name + 1) (String.length tok - String.length name - 1)) name)
        | _ -> err (Printf.sprintf "unexpected argument '%s' found" name))
    | tok :: rest when is_flag_like tok ->
        let stop = ref None in
        String.iteri
          (fun i ch ->
            if i > 0 && !stop = None then
              match ch with
              | 'v' -> set_verbose ()
              | 'h' -> stop := Some `Help
              | 'V' -> stop := Some `Version
              | ch -> err (Printf.sprintf "unexpected argument '-%c' found" ch))
          tok;
        (match !stop with
        | Some `Help -> print_and_exit (main_help commands)
        | Some `Version -> print_endline version; raise (Exit_with 0)
        | None -> go rest)
    | "help" :: rest -> (
        match rest with
        | [] -> print_and_exit (main_help commands)
        | [ "help" ] -> print_and_exit help_help
        | name :: more -> (
            match find name with
            | None -> err (Printf.sprintf "unrecognized subcommand '%s'" name)
            | Some c -> (
                match more with
                | [] -> print_and_exit (command_help c)
                | extra :: _ -> usage_error ~usage_line:(usage c) (Printf.sprintf "unrecognized subcommand '%s'" extra))))
    | name :: rest -> (
        match find name with
        | Some c -> (c, parse_command ~verbose:!verbose c rest)
        | None -> err (Printf.sprintf "unrecognized subcommand '%s'" name))
  in
  go argv

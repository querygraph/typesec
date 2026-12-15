(* The stdio plumbing of `typesec mcp-gate` (`mcp_gate.rs` `run`): spawn the
   MCP server, pump client lines through [Mcp_gate.on_client_line] and
   server lines through [Mcp_gate.on_server_line]. One mutex owns our stdout
   so gate answers and server output never interleave mid-line. *)

open Common

(* tokio `lines()`: strip "\n" / "\r\n"; a line that is not UTF-8 is a read
   error, which ends the loop like end of stream. *)
let next_line ic =
  match In_channel.input_line ic with
  | None -> None
  | Some l when not (String.is_valid_utf_8 l) -> None
  | Some l -> Some (if String.ends_with ~suffix:"\r" l then String.sub l 0 (String.length l - 1) else l)

let write_line oc line =
  match output_string oc line; output_char oc '\n'; flush oc with () -> true | exception Sys_error _ -> false

(* Rust's `ExitStatus` display. *)
let status_text = function
  | Unix.WEXITED n -> Printf.sprintf "exit status: %d" n
  | Unix.WSIGNALED s | Unix.WSTOPPED s ->
      let known =
        [ (Sys.sighup, (1, "SIGHUP")); (Sys.sigint, (2, "SIGINT")); (Sys.sigquit, (3, "SIGQUIT")); (Sys.sigabrt, (6, "SIGABRT"));
          (Sys.sigkill, (9, "SIGKILL")); (Sys.sigsegv, (11, "SIGSEGV")); (Sys.sigpipe, (13, "SIGPIPE"));
          (Sys.sigalrm, (14, "SIGALRM")); (Sys.sigterm, (15, "SIGTERM")) ]
      in
      (match List.assoc_opt s known with
      | Some (n, name) -> Printf.sprintf "signal: %d (%s)" n name
      | None -> Printf.sprintf "signal: %d" s)

let spawn cmd args =
  let in_r, in_w = Unix.pipe ~cloexec:true () and out_r, out_w = Unix.pipe ~cloexec:true () in
  match Unix.create_process cmd (Array.of_list (cmd :: args)) in_r out_w Unix.stderr with
  | pid ->
      Unix.close in_r;
      Unix.close out_w;
      (pid, Unix.out_channel_of_descr in_w, Unix.in_channel_of_descr out_r)
  | exception Unix.Unix_error (e, _, _) -> fail_ctx (Printf.sprintf "failed to start MCP server '%s'" cmd) (io_message e)

let run (p : Clap.parsed) =
  let v k = Option.get (Clap.get p k) in
  let policy = v "policy" in
  let _, engine = load_policy ~read_context:("failed to read policy " ^ policy) ~format:(Clap.get p "format") policy in
  let guard = Bindings.load_guard engine (v "bindings") in
  let gate =
    Mcp_gate.create ~guard ~subject:(v "subject") ~ctx:(request_context (Clap.get p "purpose"))
      ~filter_list:(Clap.has p "filter-list")
  in
  let cmd, args = match p.trailing_args with c :: a -> (c, a) | [] -> fail "no MCP server command given after --" in
  let pid, child_in, child_out = spawn cmd args in
  let out_lock = Mutex.create () in
  let emit line = Mutex.protect out_lock (fun () -> write_line stdout line) in
  let client =
    Thread.create
      (fun () ->
        let rec loop () =
          match next_line stdin with
          | None -> ()
          | Some line -> (
              match Mcp_gate.on_client_line gate line with
              | Mcp_gate.Forward checked -> if write_line child_in checked then loop ()
              | Mcp_gate.Respond response -> if emit response then loop ())
        in
        loop ();
        (* Client hung up: closing the server's stdin lets it exit. *)
        close_out_noerr child_in)
      ()
  in
  let server =
    Thread.create
      (fun () ->
        let rec loop () =
          match next_line child_out with None -> () | Some line -> if emit (Mcp_gate.on_server_line gate line) then loop ()
        in
        loop ())
      ()
  in
  let rec wait () = match Unix.waitpid [] pid with _, st -> st | exception Unix.Unix_error (Unix.EINTR, _, _) -> wait () in
  let status = wait () in
  Thread.join client;
  Thread.join server;
  match status with
  | Unix.WEXITED 0 -> 0
  | st -> fail (Printf.sprintf "MCP server exited with %s" (status_text st))

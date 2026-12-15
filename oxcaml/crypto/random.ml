let bytes n =
  if n < 0 then Error "negative length"
  else
    match In_channel.with_open_bin "/dev/urandom" (fun ic -> In_channel.really_input_string ic n) with
    | Some s -> Ok s
    | None -> Error "short read from /dev/urandom"
    | exception Sys_error e -> Error e

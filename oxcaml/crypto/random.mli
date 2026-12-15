(** Operating-system CSPRNG: reads [/dev/urandom] (the same kernel source
    [getrandom] 0.2 uses on macOS/Linux, minus the [getrandom(2)] syscall). *)

val bytes : int -> (string, string) result
(** [bytes n] returns [n] fresh random bytes, or an error message if the
    device cannot be opened or read in full. Never returns short output. *)

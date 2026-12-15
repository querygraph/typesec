(** The Poly1305 one-time authenticator (RFC 8439 section 2.5). Zarith
    arithmetic: not constant time. *)

val mac : key:string -> string -> string
(** [mac ~key msg]: 16-byte tag under a 32-byte one-time key [r || s]. *)

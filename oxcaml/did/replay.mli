(** Replay-claim authority ([ReplayStore]): records authenticated envelope
    identities until they expire. *)

type t = { claim : key:string -> expires_at:Int64.t -> now:Int64.t -> (bool, string) result }
(** [true] only for the first active claim of [key]. Implementations must
    check-and-insert atomically and fail rather than accept when their
    authority is unavailable. *)

val in_memory : unit -> t
(** [InMemoryReplayStore]: process-local, mutex-protected. A claim stays
    active through its expiry second and is pruned once [now] passes it. *)

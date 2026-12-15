(** [chrono::DateTime<Utc>] and [chrono::TimeDelta], as the receipt wire
    uses them: nanosecond instants within chrono's range (years -262143 to
    262142), serialized as chrono's serde form
    ([to_rfc3339_opts(AutoSi, true)]: [2026-07-03T12:00:00Z], with a
    3-, 6- or 9-digit fraction when the nanoseconds are non-zero). *)

type t = private { sec : int; nsec : int }
(** Seconds since the Unix epoch and nanoseconds in [\[0, 1e9)]. *)

val compare : t -> t -> int
val equal : t -> t -> bool
val ymd_hms : int -> int -> int -> int -> int -> int -> t
(** [Utc.with_ymd_and_hms(..).unwrap()]; raises [Invalid_argument] for an
    invalid civil time. *)

val of_unix : sec:int -> nsec:int -> t option
(** [None] outside chrono's range. *)

val now : unit -> t
val min_utc : t
val max_utc : t
(** [DateTime::<Utc>::MIN_UTC] and [MAX_UTC]. *)

(** {1 Spans} *)

type span = private { secs : int; nanos : int }
(** A [TimeDelta]: [secs] plus [nanos] in [\[0, 1e9)]. *)

val seconds : int -> span
val minutes : int -> span
val nanoseconds : int -> span
val zero : span
val neg : span -> span

val checked_add : t -> span -> t option
(** [checked_add_signed]: [None] when the result leaves chrono's range. *)

val add : t -> span -> t
(** [DateTime + TimeDelta]: raises [Invalid_argument "`DateTime + TimeDelta`
    overflowed"] where chrono panics. *)

val sub : t -> span -> t

(** {1 Text} *)

val to_string : t -> string
(** The serde form (also chrono's [Display] for the [Expired] message is
    different; see {!to_display}). *)

val to_display : t -> string
(** chrono's [Display] for [DateTime<Utc>]: [2026-07-03 12:00:00 UTC], with
    the fraction as AutoSi. *)

val parse : string -> (t, string) result
(** chrono's [DateTime<Utc>] [FromStr] on canonical RFC 3339 input (see the
    README for the relaxed forms that are refused). The error is chrono's
    [ParseError] text. *)

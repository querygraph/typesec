(* `chrono::DateTime<Utc>` with nanosecond precision: whole seconds since the
   Unix epoch plus a nanosecond part in [0, 1e9). Polymorphic comparison on
   the record orders instants correctly (seconds first, then nanoseconds).

   Serialization is chrono's serde form (`to_rfc3339_opts(AutoSi, true)`):
   `2024-01-01T00:00:00Z`, with `.mmm`, `.uuuuuu` or `.nnnnnnnnn` when the
   nanosecond part is non-zero. Parsing accepts what chrono's `FromStr` for
   `DateTime<FixedOffset>` accepts on the serde path (RFC 3339, `T`/`t`/space
   separator, any fraction length truncated to nanoseconds, `Z` or a numeric
   offset).

   Seconds are Int64: this module is also compiled by js_of_ocaml /
   wasm_of_ocaml (wasm/js), where an int has 32 or 31 bits and cannot hold
   the current time. Days and civil-calendar fields stay ints. *)

type t = { sec : int64; nsec : int }

let billion = 1_000_000_000

(* Normalize in Int64: [nsec] plus a nanosecond delta can pass 2^30. *)
let make64 ~sec ~(nsec : int64) =
  let b = 1_000_000_000L in
  let carry = if Int64.compare nsec 0L >= 0 then Int64.div nsec b else Int64.pred (Int64.div (Int64.succ nsec) b) in
  { sec = Int64.add sec carry; nsec = Int64.to_int (Int64.sub nsec (Int64.mul carry b)) }

let make ~sec ~nsec = make64 ~sec ~nsec:(Int64.of_int nsec)

let unix_epoch = { sec = 0L; nsec = 0 }
let of_seconds s = { sec = s; nsec = 0 }

let now () =
  let f = Unix.gettimeofday () in
  let whole = Float.trunc f in
  let micros = Float.to_int (Float.round ((f -. whole) *. 1e6)) in
  make ~sec:(Int64.of_float f) ~nsec:(micros * 1000)

let compare (a : t) (b : t) = Stdlib.compare a b
let le a b = compare a b <= 0
let lt a b = compare a b < 0
let min a b = if le a b then a else b
let max a b = if le a b then b else a
let add_nanos t n = make64 ~sec:t.sec ~nsec:(Int64.add (Int64.of_int t.nsec) (Int64.of_int n))
let add_seconds t s = { t with sec = Int64.add t.sec (Int64.of_int s) }
let add_scaled t n unit = { t with sec = Int64.add t.sec (Int64.mul (Int64.of_int n) unit) }
let add_minutes t m = add_scaled t m 60L
let add_hours t h = add_scaled t h 3600L
let add_days t d = add_scaled t d 86400L

(* Microseconds since the epoch, clamped at zero (`timestamp_micros().max(0)`). *)
let micros t = Int64.max 0L (Int64.add (Int64.mul t.sec 1_000_000L) (Int64.of_int (t.nsec / 1000)))

(* ---- civil calendar ---------------------------------------------------- *)

let days_from_civil y m d =
  let y = if m <= 2 then y - 1 else y in
  let era = (if y >= 0 then y else y - 399) / 400 in
  let yoe = y - (era * 400) in
  let mp = (m + 9) mod 12 in
  let doy = (((153 * mp) + 2) / 5) + d - 1 in
  let doe = (yoe * 365) + (yoe / 4) - (yoe / 100) + doy in
  (era * 146097) + doe - 719468

let civil_from_days z =
  let z = z + 719468 in
  let era = (if z >= 0 then z else z - 146096) / 146097 in
  let doe = z - (era * 146097) in
  let yoe = (doe - (doe / 1460) + (doe / 36524) - (doe / 146096)) / 365 in
  let y = yoe + (era * 400) in
  let doy = doe - ((365 * yoe) + (yoe / 4) - (yoe / 100)) in
  let mp = ((5 * doy) + 2) / 153 in
  let d = doy - (((153 * mp) + 2) / 5) + 1 in
  let m = if mp < 10 then mp + 3 else mp - 9 in
  ((if m <= 2 then y + 1 else y), m, d)

let leap y = (y mod 4 = 0 && y mod 100 <> 0) || y mod 400 = 0

let days_in_month y m =
  match m with 2 -> if leap y then 29 else 28 | 4 | 6 | 9 | 11 -> 30 | _ -> 31


(* `Utc.with_ymd_and_hms(..).unwrap()`. *)
let of_civil days secs = Int64.add (Int64.mul (Int64.of_int days) 86400L) (Int64.of_int secs)

let ymd_hms y mo d h mi s = { sec = of_civil (days_from_civil y mo d) ((h * 3600) + (mi * 60) + s); nsec = 0 }

let to_string (t : t) =
  let days64 = Int64.div t.sec 86400L in
  let days64 = if Int64.compare (Int64.mul days64 86400L) t.sec > 0 then Int64.pred days64 else days64 in
  let days = Int64.to_int days64 in
  let secs = Int64.to_int (Int64.sub t.sec (Int64.mul days64 86400L)) in
  let y, m, d = civil_from_days days in
  let b = Buffer.create 32 in
  if y >= 0 && y <= 9999 then Buffer.add_string b (Printf.sprintf "%04d" y)
  else Buffer.add_string b (Printf.sprintf "%+05d" y);
  Buffer.add_string b
    (Printf.sprintf "-%02d-%02dT%02d:%02d:%02d" m d (secs / 3600) (secs mod 3600 / 60) (secs mod 60));
  let n = t.nsec in
  if n <> 0 then
    if n mod 1_000_000 = 0 then Buffer.add_string b (Printf.sprintf ".%03d" (n / 1_000_000))
    else if n mod 1000 = 0 then Buffer.add_string b (Printf.sprintf ".%06d" (n / 1000))
    else Buffer.add_string b (Printf.sprintf ".%09d" n);
  Buffer.add_char b 'Z';
  Buffer.contents b

(* `DateTime::to_rfc3339`: always `+00:00`, fraction as AutoSi. *)
let to_rfc3339 t =
  let s = to_string t in
  String.sub s 0 (String.length s - 1) ^ "+00:00"

let parse (s : string) : t option =
  let n = String.length s in
  let digits i k =
    if i + k > n then None
    else
      let sub = String.sub s i k in
      if String.for_all (fun c -> c >= '0' && c <= '9') sub then Some (int_of_string sub) else None
  in
  let ( let* ) = Option.bind in
  let at i c = i < n && s.[i] = c in
  let* y = digits 0 4 in
  if not (at 4 '-') then None
  else
    let* mo = digits 5 2 in
    if not (at 7 '-') then None
    else
      let* d = digits 8 2 in
      if not (n > 10 && (s.[10] = 'T' || s.[10] = 't' || s.[10] = ' ')) then None
      else
        let* hh = digits 11 2 in
        if not (at 13 ':') then None
        else
          let* mi = digits 14 2 in
          if not (at 16 ':') then None
          else
            let* ss = digits 17 2 in
            let i = ref 19 and nanos = ref 0 in
            if at !i '.' then begin
              let start = !i + 1 in
              i := start;
              while !i < n && s.[!i] >= '0' && s.[!i] <= '9' do incr i done;
              let len = !i - start in
              if len = 0 then i := -1
              else begin
                let take = Stdlib.min len 9 in
                let v = int_of_string (String.sub s start take) in
                let scale = ref 1 in
                for _ = take to 8 do scale := !scale * 10 done;
                nanos := v * !scale
              end
            end;
            let* offset =
              if !i < 0 || !i >= n then None
              else if (s.[!i] = 'Z' || s.[!i] = 'z') && !i + 1 = n then Some 0
              else if s.[!i] = '+' || s.[!i] = '-' then
                let sign = if s.[!i] = '-' then -1 else 1 in
                let* oh = digits (!i + 1) 2 in
                let rest = !i + 3 in
                let* om, stop =
                  if at rest ':' then Option.map (fun m -> (m, rest + 3)) (digits (rest + 1) 2)
                  else Option.map (fun m -> (m, rest + 2)) (digits rest 2)
                in
                if stop = n && oh < 24 && om < 60 then Some (sign * ((oh * 3600) + (om * 60))) else None
              else None
            in
            if mo < 1 || mo > 12 || d < 1 || d > days_in_month y mo || hh > 23 || mi > 59 || ss > 60 then None
            else
              let days = days_from_civil y mo d in
              Some { sec = of_civil days ((hh * 3600) + (mi * 60) + Stdlib.min ss 59 - offset); nsec = !nanos }

let to_json t = Typesec.Json.String (to_string t)

(* chrono DateTime<Utc> / TimeDelta for the receipt wire; see time.mli. *)

type t = { sec : int; nsec : int }
type span = { secs : int; nanos : int }

let billion = 1_000_000_000
let compare (a : t) (b : t) = Stdlib.compare a b
let equal a b = compare a b = 0
let floor_div a b = if a >= 0 then a / b else ((a + 1) / b) - 1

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
let days_in_month y m = match m with 2 -> if leap y then 29 else 28 | 4 | 6 | 9 | 11 -> 30 | _ -> 31

(* chrono 0.4.46: MAX_YEAR = (i32::MAX >> 13) - 1, MIN_YEAR = (i32::MIN >> 13) + 1. *)
let max_year = 262142
let min_year = -262143
let min_utc = { sec = days_from_civil min_year 1 1 * 86400; nsec = 0 }
let max_utc = { sec = (days_from_civil max_year 12 31 * 86400) + 86399; nsec = billion - 1 }
let in_range t = compare t min_utc >= 0 && compare t max_utc <= 0

let of_unix ~sec ~nsec =
  let carry = floor_div nsec billion in
  let t = { sec = sec + carry; nsec = nsec - (carry * billion) } in
  if in_range t then Some t else None

let ymd_hms y mo d h mi s =
  if mo < 1 || mo > 12 || d < 1 || d > days_in_month y mo || h > 23 || mi > 59 || s > 59 || h < 0 || mi < 0 || s < 0
     || y < min_year || y > max_year
  then invalid_arg "Time.ymd_hms"
  else { sec = (days_from_civil y mo d * 86400) + (h * 3600) + (mi * 60) + s; nsec = 0 }

let now () =
  let f = Unix.gettimeofday () in
  let sec = Float.to_int (Float.of_int (truncate f)) in
  let nsec = Float.to_int ((f -. Float.of_int sec) *. 1e9) in
  { sec; nsec = Stdlib.min (billion - 1) (Stdlib.max 0 nsec) }

(* ---- spans ------------------------------------------------------------- *)

let span secs nanos =
  let carry = floor_div nanos billion in
  { secs = secs + carry; nanos = nanos - (carry * billion) }

let seconds s = span s 0
let minutes m = span (m * 60) 0
let nanoseconds n = span 0 n
let zero = span 0 0
let neg d = span (-d.secs) (-d.nanos)

let checked_add t d =
  (* Spans and instants are far below max_int / 2 in seconds, so the sum
     cannot wrap before the range check. *)
  if abs d.secs > max_int / 4 then None else of_unix ~sec:(t.sec + d.secs) ~nsec:(t.nsec + d.nanos)

let add t d = match checked_add t d with Some t -> t | None -> invalid_arg "`DateTime + TimeDelta` overflowed"
let sub t d = add t (neg d)

(* ---- printing ---------------------------------------------------------- *)

let format ~sep ~suffix (t : t) =
  let days = floor_div t.sec 86400 in
  let secs = t.sec - (days * 86400) in
  let y, m, d = civil_from_days days in
  let b = Buffer.create 32 in
  if y >= 0 && y <= 9999 then Buffer.add_string b (Printf.sprintf "%04d" y)
  else Buffer.add_string b (Printf.sprintf "%+05d" y);
  Buffer.add_string b
    (Printf.sprintf "-%02d-%02d%c%02d:%02d:%02d" m d sep (secs / 3600) (secs mod 3600 / 60) (secs mod 60));
  let n = t.nsec in
  if n <> 0 then
    if n mod 1_000_000 = 0 then Buffer.add_string b (Printf.sprintf ".%03d" (n / 1_000_000))
    else if n mod 1000 = 0 then Buffer.add_string b (Printf.sprintf ".%06d" (n / 1000))
    else Buffer.add_string b (Printf.sprintf ".%09d" n);
  Buffer.add_string b suffix;
  Buffer.contents b

let to_string = format ~sep:'T' ~suffix:"Z"
let to_display = format ~sep:' ' ~suffix:" UTC"

(* ---- parsing ----------------------------------------------------------- *)

let too_short = "premature end of input"
let invalid = "input contains invalid characters"
let out_of_range = "input is out of range"
let too_long = "trailing input"

exception Fail of string

let parse (s : string) : (t, string) result =
  let n = String.length s in
  let pos = ref 0 in
  let fail m = raise (Fail m) in
  let is_digit i = i < n && s.[i] >= '0' && s.[i] <= '9' in
  let digits ~min ~max =
    let start = !pos in
    while !pos < n && !pos - start < max && is_digit !pos do incr pos done;
    let len = !pos - start in
    if len < min then fail (if !pos >= n then too_short else invalid);
    int_of_string (String.sub s start len)
  in
  let lit c =
    if !pos >= n then fail too_short;
    if s.[!pos] <> c then fail invalid;
    incr pos
  in
  try
    let year =
      if !pos < n && (s.[!pos] = '+' || s.[!pos] = '-') then begin
        let negative = s.[!pos] = '-' in
        incr pos;
        let v = digits ~min:4 ~max:9 in
        if negative then -v else v
      end
      else digits ~min:4 ~max:4
    in
    lit '-';
    let mo = digits ~min:2 ~max:2 in
    lit '-';
    let d = digits ~min:2 ~max:2 in
    if !pos >= n then fail too_short;
    if not (s.[!pos] = 'T' || s.[!pos] = 't' || s.[!pos] = ' ') then fail invalid;
    incr pos;
    let hh = digits ~min:2 ~max:2 in
    lit ':';
    let mi = digits ~min:2 ~max:2 in
    lit ':';
    let ss = digits ~min:2 ~max:2 in
    let nanos =
      if !pos < n && s.[!pos] = '.' then begin
        incr pos;
        let start = !pos in
        while is_digit !pos do incr pos done;
        let len = !pos - start in
        if len = 0 then fail (if !pos >= n then too_short else invalid);
        let take = Stdlib.min len 9 in
        int_of_string (String.sub s start take) * int_of_float (10. ** float_of_int (9 - take))
      end
      else 0
    in
    let offset =
      if !pos >= n then fail too_short
      else
        match s.[!pos] with
        | 'Z' | 'z' -> incr pos; 0
        | ('+' | '-') as c ->
            incr pos;
            let oh = digits ~min:2 ~max:2 in
            if !pos < n && s.[!pos] = ':' then incr pos;
            let om = digits ~min:2 ~max:2 in
            let v = (oh * 3600) + (om * 60) in
            if c = '-' then -v else v
        | _ -> fail invalid
    in
    if !pos < n then fail too_long;
    if mo < 1 || mo > 12 || d < 1 || d > 31 || hh > 23 || mi > 59 || ss > 59 then fail out_of_range;
    if d > days_in_month year mo || year < min_year || year > max_year then fail out_of_range;
    let sec = (days_from_civil year mo d * 86400) + (hh * 3600) + (mi * 60) + ss - offset in
    match of_unix ~sec ~nsec:nanos with Some t -> Ok t | None -> fail out_of_range
  with Fail m -> Error m

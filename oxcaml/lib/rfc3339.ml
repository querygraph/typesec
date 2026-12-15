(* `"…".parse::<chrono::DateTime<Utc>>()`: an RFC 3339 timestamp (separator
   `T`, `t` or space; optional fraction; `Z` or a numeric offset) to Unix
   seconds. Invalid calendar dates are rejected, as chrono does. *)

let days_from_civil y m d =
  let y = if m <= 2 then y - 1 else y in
  let era = (if y >= 0 then y else y - 399) / 400 in
  let yoe = y - (era * 400) in
  let mp = (m + 9) mod 12 in
  let doy = ((153 * mp) + 2) / 5 + d - 1 in
  let doe = (yoe * 365) + (yoe / 4) - (yoe / 100) + doy in
  (era * 146097) + doe - 719468

let leap y = (y mod 4 = 0 && y mod 100 <> 0) || y mod 400 = 0

let days_in_month y m =
  match m with
  | 2 -> if leap y then 29 else 28
  | 4 | 6 | 9 | 11 -> 30
  | _ -> 31

let parse (s : string) : float option =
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
            let i = ref 19 and frac = ref 0.0 in
            if at !i '.' then begin
              let start = !i + 1 in
              i := start;
              while !i < n && s.[!i] >= '0' && s.[!i] <= '9' do incr i done;
              if !i > start then frac := float_of_string ("0." ^ String.sub s start (!i - start))
              else i := -1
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
              let secs = (days * 86400) + (hh * 3600) + (mi * 60) + min ss 59 - offset in
              Some (float_of_int secs +. !frac)

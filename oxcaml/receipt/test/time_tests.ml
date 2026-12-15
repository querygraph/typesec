(* chrono parity for the receipt clock: serde form, Display, range. *)

open Typesec_receipt

let serde_form () =
  let t = Time.ymd_hms 2026 7 3 12 0 0 in
  Check.eq_str "whole" ~expected:"2026-07-03T12:00:00Z" (Time.to_string t);
  Check.eq_str "millis" ~expected:"2026-07-03T12:00:00.001Z" (Time.to_string (Time.add t (Time.nanoseconds 1_000_000)));
  Check.eq_str "micros" ~expected:"2026-07-03T12:00:00.000001Z" (Time.to_string (Time.add t (Time.nanoseconds 1000)));
  Check.eq_str "nanos" ~expected:"2026-07-03T12:00:00.000000001Z" (Time.to_string (Time.add t (Time.nanoseconds 1)));
  Check.eq_str "display" ~expected:"2026-07-03 12:00:00 UTC" (Time.to_display t);
  Check.eq_str "max" ~expected:"+262142-12-31T23:59:59.999999999Z" (Time.to_string Time.max_utc);
  Check.eq_str "min" ~expected:"-262143-01-01T00:00:00Z" (Time.to_string Time.min_utc)

let parse_round_trip () =
  List.iter
    (fun s ->
      match Time.parse s with
      | Ok t -> Check.eq_str s ~expected:s (Time.to_string t)
      | Error e -> Check.fail "%s: %s" s e)
    [ "2026-07-03T12:00:00Z"; "2026-07-03T12:00:00.500Z"; "+262142-12-31T23:59:59.999999999Z" ];
  Check.check "offset" (Time.parse "2026-07-03T14:00:00+02:00" = Time.parse "2026-07-03T12:00:00Z");
  List.iter
    (fun (s, e) -> Check.eq_str s ~expected:e (match Time.parse s with Ok _ -> "ok" | Error e -> e))
    [
      ("", "premature end of input");
      ("2026-07-03", "premature end of input");
      ("2026-07-03X12:00:00Z", "input contains invalid characters");
      ("2026-13-03T12:00:00Z", "input is out of range");
      ("2026-02-30T12:00:00Z", "input is out of range");
      ("2026-07-03T12:00:00Zjunk", "trailing input");
    ]

let tests = [ ("serde_form", serde_form); ("parse", parse_round_trip) ]

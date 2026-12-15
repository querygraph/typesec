(* Unit cases for the serde_json emulation; the differential replay is the
   real oracle, these pin a few documented behaviours. *)

open Typesec_integrations
module R = Serde_read
module Th = Th

let err f = match f () with _ -> "no error" | exception R.Error e -> R.to_string e
let number s = let r = R.create s in R.parse_integer r (match R.next r with Some '-' -> false | _ -> r.R.index <- 0; true)

let run () =
  let e = R.make_error "boom at line 3 column 7" in
  Th.check "make_error splits the position" (e.msg = "boom" && e.line = 3 && e.column = 7);
  let e = R.make_error "boom at line 3 column 7 later" in
  Th.check "make_error leaves other text alone" (e.line = 0 && e.msg = "boom at line 3 column 7 later");
  Th.check "u64 max" (number "18446744073709551615" = R.U64 (-1L));
  Th.check "u64 overflow becomes a float" (number "18446744073709551616" = R.F64 18446744073709551616.0);
  Th.check "i64 min" (number "-9223372036854775808" = R.I64 Int64.min_int);
  Th.check "negative zero" (match number "-0" with R.F64 f -> 1.0 /. f < 0.0 | _ -> false);
  Th.check "huge exponent is out of range" (err (fun () -> number "1e400") = "number out of range at line 1 column 5");
  Th.check "tiny exponent underflows to zero" (number "1e-400" = R.F64 0.0);
  Th.check "zero with a huge exponent" (number "0e99999999999" = R.F64 0.0);
  Th.check "leading zero" (err (fun () -> number "01") = "invalid number at line 1 column 2");
  Th.check "positions span lines"
    (err (fun () -> Serde_de.content (R.create "{\n  \"a\": x}")) = "expected value at line 2 column 8");
  let r = R.create {| {"a":[1,{"b":null}],"c":"\u00e9"} tail|} in
  R.ignore_value r;
  Th.eq "ignore_value skips one value" ~expected:"34" (string_of_int r.R.index);
  let deep = String.make 200 '[' ^ String.make 200 ']' in
  Th.check "content has the recursion limit" (err (fun () -> Serde_de.content (R.create deep)) = "recursion limit exceeded at line 1 column 128");
  let r = R.create deep in
  R.ignore_value r;
  Th.check "ignore_value has no recursion limit" (r.R.index = 400);
  Th.check "strings are UTF-8 checked" (err (fun () -> let r = R.create "\"a\xff\"" in R.eat r; R.parse_str r) = "invalid unicode code point at line 1 column 3");
  Th.check "ignored strings are not" (let r = R.create "\"a\xff\"" in R.eat r; R.ignore_str r; r.R.index = 4)

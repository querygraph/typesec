(* Tiny test harness shared by the crypto test executables. *)

let failures = ref 0
let checks = ref 0

let check name cond =
  incr checks;
  if not cond then begin
    incr failures;
    Printf.printf "FAIL %s\n%!" name
  end

let hex_of s = String.concat "" (List.init (String.length s) (fun i -> Printf.sprintf "%02x" (Char.code s.[i])))

let of_hex h =
  let h = String.concat "" (String.split_on_char ' ' h) in
  String.init (String.length h / 2) (fun i -> Char.chr (int_of_string ("0x" ^ String.sub h (2 * i) 2)))

let eq_hex name got expected_hex =
  incr checks;
  if hex_of got <> String.lowercase_ascii expected_hex then begin
    incr failures;
    Printf.printf "FAIL %s: got %s expected %s\n%!" name (hex_of got) expected_hex
  end

let data_lines name =
  In_channel.with_open_bin (Filename.concat "data" name) In_channel.input_lines
  |> List.filter (fun l -> l <> "" && l.[0] <> '#')

let finish label =
  Printf.printf "%s: %d checks, %d failures\n%!" label !checks !failures;
  exit (if !failures = 0 then 0 else 1)

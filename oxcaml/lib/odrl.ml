(* ODRL policies (`typesec_odrl`): permissions, prohibitions and duties with
   runtime constraints. Constraints are three-valued: a permission needs
   every constraint definitely true; a prohibition applies unless one is
   definitely false, so missing context never switches a prohibition off.
   Prohibitions override permissions; no matching rule delegates. *)

type rule_type = Permission | Prohibition | Duty
type operator = Eq | Neq | Lt | Lteq | Gt | Gteq | Is_part_of
type operand = Purpose | Date_time | Count | Custom of string
type constr = { left : operand; op : operator; right : string }

type rule = {
  rule_type : rule_type;
  assignee : string;
  action : string; (* permission name; "*" for `use` *)
  target : string;
  constraints : constr list;
}

type odrl_policy = { uid : string; policy_type : string; rules : rule list }

(* ---- loading ----------------------------------------------------------- *)

let variant ~path (n : Yaml.node) table s =
  match List.assoc_opt s table with
  | Some v -> v
  | None ->
      Yaml_decode.fail_at ~path n
        (Printf.sprintf "unknown variant `%s`, expected one of %s" s
           (String.concat ", " (List.map (fun (k, _) -> "`" ^ k ^ "`") table)))

let actions =
  [
    ("read", "read"); ("write", "write"); ("delete", "delete"); ("execute", "execute");
    ("delegate", "delegate"); ("read_internal", "read_internal"); ("read_sensitive", "read_sensitive");
    ("read_secret", "read_secret"); ("write_sensitive", "write_sensitive"); ("ai:infer", "ai:infer");
    ("ai:train", "ai:train"); ("exfiltrate", "ai:exfiltrate"); ("use", "*");
  ]

let operators = [ ("eq", Eq); ("neq", Neq); ("lt", Lt); ("lteq", Lteq); ("gt", Gt); ("gteq", Gteq); ("isPartOf", Is_part_of) ]
let rule_types = [ ("permission", Permission); ("prohibition", Prohibition); ("duty", Duty) ]

let operand_of = function
  | "purpose" -> Purpose
  | "dateTime" | "date" -> Date_time
  | "count" -> Count
  | other -> Custom other

let operand_name = function Purpose -> "purpose" | Date_time -> "dateTime" | Count -> "count" | Custom n -> n

let decode (root : Yaml.node) : odrl_policy list =
  let open Yaml_decode in
  let enum ~path parent fs key table =
    let s = required_string ~path parent fs key in
    variant ~path:(child path key) (List.assoc key fs) table s
  in
  let constr ~path n =
    let fs = fields ~path ~what:"OdrlConstraint" n in
    {
      left = operand_of (required_string ~path n fs "leftOperand");
      op = enum ~path n fs "operator" operators;
      right = required_string ~path n fs "rightOperand";
    }
  in
  let rule ~path n =
    let fs = fields ~path ~what:"OdrlRule" n in
    let rule_type = enum ~path n fs "type" rule_types in
    ignore (optional_string ~path fs "assigner");
    let assignee = required_string ~path n fs "assignee" in
    let action = enum ~path n fs "action" actions in
    let target = required_string ~path n fs "target" in
    { rule_type; assignee; action; target; constraints = default_list ~path fs "constraints" constr }
  in
  let policy ~path n =
    let fs = fields ~path ~what:"OdrlPolicy" n in
    let uid = required_string ~path n fs "uid" in
    let policy_type = required_string ~path n fs "type" in
    { uid; policy_type; rules = required_list ~path n fs "rules" rule }
  in
  required_list ~path:"" root (fields ~path:"" ~what:"OdrlDocument" root) "policies" policy

let document_of_yaml (src : string) : (odrl_policy list, string) result =
  match Yaml.parse src with
  | Error e -> Error e
  | Ok root -> ( try Ok (decode root) with Yaml_decode.Decode_error e -> Error e)

(* ---- constraints ------------------------------------------------------- *)

(* Rust `str::parse::<f64>`: [+-]? (inf | infinity | nan | Number), where
   Number = (D+ | D+ . D* | D* . D+) ([eE] [+-]? D+)?. *)
let parse_f64 (s : string) : float option =
  let n = String.length s in
  let i = ref 0 in
  if n > 0 && (s.[0] = '+' || s.[0] = '-') then incr i;
  let sign = if n > 0 && s.[0] = '-' then -1.0 else 1.0 in
  let rest = String.lowercase_ascii (String.sub s !i (n - !i)) in
  if rest = "inf" || rest = "infinity" then Some (sign *. infinity)
  else if rest = "nan" then Some nan
  else begin
    let digits () =
      let start = !i in
      while !i < n && s.[!i] >= '0' && s.[!i] <= '9' do incr i done;
      !i - start
    in
    let int_digits = digits () in
    let frac_digits = if !i < n && s.[!i] = '.' then (incr i; digits ()) else 0 in
    let mantissa_ok = int_digits + frac_digits > 0 in
    let exp_ok =
      if !i < n && (s.[!i] = 'e' || s.[!i] = 'E') then begin
        incr i;
        if !i < n && (s.[!i] = '+' || s.[!i] = '-') then incr i;
        digits () > 0
      end
      else true
    in
    if mantissa_ok && exp_ok && !i = n then
      let body = String.sub s 0 n in
      let body = if body.[0] = '+' then String.sub body 1 (n - 1) else body in
      let body = if String.length body > 0 && (body.[0] = '.' || (body.[0] = '-' && String.length body > 1 && body.[1] = '.')) then
          (if body.[0] = '-' then "-0" ^ String.sub body 1 (String.length body - 1) else "0" ^ body) else body in
      float_of_string_opt body
    else None
  end

let ordering op cmp =
  match op with Lt -> cmp < 0 | Lteq -> cmp <= 0 | Gt -> cmp > 0 | Gteq -> cmp >= 0 | _ -> false

let float_ordering op (a : float) b =
  match op with Lt -> a < b | Lteq -> a <= b | Gt -> a > b | Gteq -> a >= b | _ -> false

let string_op op (actual : string) (expected : string) : bool =
  let nums = (parse_f64 actual, parse_f64 expected) in
  match op with
  | Eq -> ( match nums with Some a, Some b -> a = b | _ -> actual = expected)
  | Neq -> ( match nums with Some a, Some b -> a <> b | _ -> actual <> expected)
  | Is_part_of -> List.exists (fun v -> Utf8.trim v = actual) (String.split_on_char ',' expected)
  | Lt | Lteq | Gt | Gteq -> (
      match nums with
      | Some a, Some b -> float_ordering op a b
      | _ -> ordering op (String.compare actual expected))

type ctx = { purpose : string option; now : float option; custom : (string * string) list }

let ctx_of_request (r : Policy.context) = { purpose = r.purpose; now = None; custom = r.custom }

(* Some true / Some false / None (the context cannot decide). *)
let evaluate_known (c : constr) (ctx : ctx) : bool option =
  let custom name = Option.map (fun v -> string_op c.op v c.right) (List.assoc_opt name ctx.custom) in
  match c.left with
  | Purpose -> Option.map (fun p -> string_op c.op p c.right) ctx.purpose
  | Count -> custom "count"
  | Custom name -> custom name
  | Date_time -> (
      let now = match ctx.now with Some t -> t | None -> Unix.gettimeofday () in
      match Rfc3339.parse c.right with
      | None -> None
      | Some rhs -> (
          match c.op with
          | Lt -> Some (now < rhs) | Lteq -> Some (now <= rhs) | Gt -> Some (now > rhs)
          | Gteq -> Some (now >= rhs) | Eq -> Some (now = rhs) | Neq -> Some (now <> rhs)
          | Is_part_of -> None))

(* ---- engine ------------------------------------------------------------ *)

type compiled_rule = { uid : string; rule : rule; pattern : Glob.t option }
type t = { rules : compiled_rule list (* document order = rule ordinal *) }

let strip_asset target = Option.value (Utf8.strip_prefix ~prefix:"asset:" target) ~default:target

let create (doc : odrl_policy list) : t =
  let compile (r : rule) =
    match Glob.compile (strip_asset r.target) ~kind:"target" with
    | Ok g -> Some g
    | Error _ when r.rule_type = Prohibition -> Some Glob.Any (* a typo may widen a prohibition, never narrow it *)
    | Error _ -> None
  in
  { rules = List.concat_map (fun (p : odrl_policy) -> List.map (fun r -> { uid = p.uid; rule = r; pattern = compile r }) p.rules) doc }

let validate_targets (doc : odrl_policy list) : (unit, string) result =
  let exception Bad of string in
  try
    List.iter
      (fun (p : odrl_policy) ->
        List.iter
          (fun r ->
            match Glob.compile (strip_asset r.target) ~kind:"target" with
            | Ok _ -> ()
            | Error e -> raise (Bad (Printf.sprintf "policy '%s': %s" p.uid e)))
          p.rules)
      doc;
    Ok ()
  with Bad e -> Error e

let of_yaml (src : string) : (t, string) result =
  match document_of_yaml src with
  | Error e -> Error ("ODRL YAML parse error: " ^ e)
  | Ok doc -> Result.map (fun () -> create doc) (validate_targets doc)

let target_matches cr resource =
  cr.rule.target = resource || match cr.pattern with Some p -> Glob.matches p resource | None -> false

let check_with_context (t : t) ~subject ~action ~resource (ctx : ctx) : Policy.result =
  let candidates =
    List.filter (fun cr -> cr.rule.assignee = subject && (cr.rule.action = "*" || cr.rule.action = action)) t.rules
  in
  let prohibition = ref None and permitted = ref false in
  List.iter
    (fun cr ->
      if target_matches cr resource then begin
        let evals = List.map (fun c -> evaluate_known c ctx) cr.rule.constraints in
        let all_passed = List.for_all (fun e -> e = Some true) evals in
        let none_failed = List.for_all (fun e -> e <> Some false) evals in
        match cr.rule.rule_type with
        | Prohibition when none_failed ->
            if !prohibition = None then
              prohibition :=
                Some
                  (if all_passed then
                     Printf.sprintf "prohibited by policy '%s' (action '%s' on '%s')" cr.uid action resource
                   else
                     Printf.sprintf
                       "prohibited by policy '%s' (action '%s' on '%s'; the context did not decide its constraints)"
                       cr.uid action resource)
        | Permission when all_passed -> permitted := true
        | _ -> () (* duties never gate; failed rules only feed the audit trail *)
      end)
    candidates;
  match !prohibition with
  | Some reason -> Policy.Deny reason
  | None -> if !permitted then Policy.Allow else Policy.delegate "odrl" "no matching ODRL rule"

let engine (t : t) : Policy.engine =
  {
    check_with_context =
      (fun ~subject ~action ~resource ctx -> check_with_context t ~subject ~action ~resource (ctx_of_request ctx));
  }


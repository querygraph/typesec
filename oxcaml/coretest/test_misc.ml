(* crates/typesec-core/src/glob/tests.rs (against the shared lib/glob.ml),
   cognition/tests.rs, and the id/resource newtypes. *)

open Typesec
open Test_harness

let compile p = get_ok ("compile " ^ p) (Glob.compile p ~kind:"resource")

let run () =
  test "literal_star_matches_everything_including_separators" (fun () ->
      let any = compile "*" in
      check "deep" (Glob.matches any "reports/2024/q1");
      check "empty" (Glob.matches any "");
      check "word" (Glob.matches any "anything"));
  test "single_star_does_not_cross_separators" (fun () ->
      let p = compile "reports/*" in
      check "one segment" (Glob.matches p "reports/q1");
      check "not two" (not (Glob.matches p "reports/2024/q1")));
  test "double_star_crosses_separators" (fun () ->
      let p = compile "reports/**" in
      check "one" (Glob.matches p "reports/q1");
      check "two" (Glob.matches p "reports/2024/q1"));
  test "char_classes_and_question_mark_match" (fun () ->
      let c = compile "report-[ab].csv" in
      check "a" (Glob.matches c "report-a.csv");
      check "b" (Glob.matches c "report-b.csv");
      check "not c" (not (Glob.matches c "report-c.csv"));
      let q = compile "report-?.csv" in
      check "one char" (Glob.matches q "report-1.csv");
      check "not two" (not (Glob.matches q "report-12.csv")));
  test "invalid_pattern_is_rejected_with_kind_in_message" (fun () ->
      let err = get_error "invalid" (Glob.compile "report-[ab.csv" ~kind:"target") in
      check "kind" (contains ~sub:"target" err);
      check "pattern" (contains ~sub:"report-[ab.csv" err));
  test "is_glob_pattern_detects_metacharacters" (fun () ->
      check "*" (Glob.is_glob_pattern "a*");
      check "?" (Glob.is_glob_pattern "a?");
      check "[" (Glob.is_glob_pattern "a[bc]");
      check "plain" (not (Glob.is_glob_pattern "plain/literal")));
  test "effect_wire_values_are_explicit_and_closed" (fun () ->
      eq_str "mutated" (Json.to_string (Cognition.to_json Cognition.Mutated)) {|"mutated"|};
      eq_str "no_change" (Json.to_string (Cognition.to_json Cognition.No_change)) {|"no_change"|};
      check "closed" (Result.is_error (Cognition.of_json (Json.String "unchanged")));
      check "round trip" (Cognition.of_json (Json.String "no_change") = Ok Cognition.No_change));
  test "string_newtypes" (fun () ->
      let s = Ids.Subject_id.of_string "agent:x" in
      eq_str "display" (Ids.Subject_id.to_string s) "agent:x";
      eq_str "debug" (Ids.Subject_id.debug s) {|SubjectId("agent:x")|};
      eq_str "coerce" (s :> string) "agent:x";
      eq_str "resource debug" (Ids.Resource_id.debug (Ids.Resource_id.of_string "r")) {|ResourceId("r")|});
  test "generic_resource" (fun () ->
      let r = Resource.generic ~id:"reports/q1" ~kind:"report" in
      eq_str "id" (Resource.id r) "reports/q1";
      eq_str "display" (Resource.to_string r) "report:reports/q1";
      eq_str "type" (Resource.resource_type r) "GenericResource");
  test "resource_kinds_have_distinct_identities" (fun () ->
      let a : int Resource.kind = Resource.new_kind "A" in
      let b : int Resource.kind = Resource.new_kind "A" in
      check "self" (Resource.same_kind a a <> None);
      check "fresh kinds differ" (Resource.same_kind a b = None))

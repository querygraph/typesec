let decisions () =
  let open Visibility in
  let levels = Label.[| Public; Internal; Sensitive; Secret |] in
  let now = Store_test.jan1 in
  let record = Store_test.rec_ "r" Label.Public "x" in
  let gate = create ~space_id:record.space_id ~purpose:None ~valid_at:now ~retention_at:now ~include_quarantined:false in
  Array.iteri (fun i a ->
    Array.iteri (fun j b ->
      assert (Label.le a b = (i <= j));
      assert (Label.join a b = levels.(max i j));
      List.iter (fun mode ->
        let hits, stubs = split_visible [{ record with label = a }] gate b (Some 1) mode in
        assert ((hits <> []) = (i <= j));
        assert ((stubs <> []) = (i > j && mode = Report))) [Report; Suppress]) levels) levels;
  let hidden = { record with label = Label.Secret } in
  let hits, stubs = split_visible [hidden; record] gate Label.Public (Some 1) Suppress in
  assert (List.length hits = 1 && stubs = []);
  for mask = 0 to 31 do
    let fails n = mask land (1 lsl n) <> 0 in
    let r = { record with
      space_id = (if fails 0 then "" else record.space_id);
      quarantined = fails 1;
      invalid_at = (if fails 2 then Some now else None);
      expires_at = (if fails 3 then Some now else None);
      purposes = (if fails 4 then ["support"] else []) } in
    let order = [Outside_space; Quarantined; Not_valid; Retention_expired; Purpose_denied] in
    let expected = List.find_map (fun (i, e) -> if fails i then Some e else None) (List.mapi (fun i e -> i,e) order) in
    assert ((match check gate r with Error e -> Some e | Ok () -> None) = expected)
  done

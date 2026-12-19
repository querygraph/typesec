module Memory = Typesec_memory

type snapshot = Recall.row iarray

let level : Memory.Label.t -> Verified.level = function
  | Public -> Public
  | Internal -> Internal
  | Sensitive -> Sensitive
  | Secret -> Secret

let freeze visibility records =
  let row record : Recall.row =
    let f = Memory.Visibility.facts visibility record in
    { id = Memory.Record.id record; level = level (Memory.Record.label record);
      inside = f.inside; unrestricted = f.unrestricted; valid = f.valid;
      expired = f.expired; allowed = f.allowed }
  in
  Iarray.of_list (List.map row records)

let select ?pool ~jobs ~grain ~limit ~ceiling rows =
  Recall.search ?pool ~jobs ~grain ~limit ~ceiling:(level ceiling) rows

let search ?pool ~jobs ~grain ~limit ~ceiling rows =
  select ?pool ~jobs ~grain ~limit ~ceiling:(Memory.Label.ceiling ceiling) rows

let create_vault ?pool ~jobs ~grain store =
  if jobs <= 0 || grain <= 0 then invalid_arg "Typesec_vox.create_vault";
  let content visibility records ~ceiling ~limit =
    select ?pool ~jobs ~grain ~limit ~ceiling (freeze visibility records)
  in
  Memory.Vault.create_with_content_search content store

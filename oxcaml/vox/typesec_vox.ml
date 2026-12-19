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

let search ?pool ~jobs ~grain ~limit ~ceiling rows =
  let ceiling = level (Memory.Label.ceiling ceiling) in
  Recall.search ?pool ~jobs ~grain ~limit ~ceiling rows

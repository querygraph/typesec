(* tests/ui/cannot_read_record_content.rs: ordinary code cannot read a
   stored record's content by field access (the type is abstract). *)
let leak (record : Typesec_memory.Record.stored) = record.content

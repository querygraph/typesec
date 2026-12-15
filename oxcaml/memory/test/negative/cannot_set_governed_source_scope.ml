(* tests/ui/cannot_set_governed_source_scope.rs: no field update can attach
   or replace a governed source scope. *)
let forge (record : Typesec_memory.Record.stored) scope = { record with governed_source_scope = Some scope }

(* Canonical text and digest checks shared by cognition identities
   (`canonical.rs`, `cognition/canonical.rs`). *)

let max_identity_bytes = 4_096
let is_canonical_sha256 = Scope.is_canonical_sha256

(* Non-empty, bounded, already trimmed, and free of control characters. *)
let is_canonical_text (v : string) =
  v <> ""
  && String.length v <= max_identity_bytes
  && v = Typesec.Utf8.trim v
  && not (Array.exists Typesec.Utf8.is_control (Typesec.Utf8.decode v))

let projection (p : string list) = List.sort String.compare p

let rec has_adjacent_duplicate = function a :: (b :: _ as rest) -> a = b || has_adjacent_duplicate rest | _ -> false

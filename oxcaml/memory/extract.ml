(* Cognition hooks (`extract.rs`): extractors turn raw episodes into drafts
   and consolidation plans. They are untrusted by construction: output is
   data, and everything still enters through the capability-gated vault. *)

open Typesec

type episode = { text : string; provenance : Record.provenance }

let model_text text = { text; provenance = Record.Model_text }
let operator text = { text; provenance = Record.Operator }

(* A short, caller-vetted gist of an existing memory. *)
type summary = { id : Space.id; gist : string }

type error = Extract_backend of string

let error_to_string (Extract_backend m) = "extraction failed: " ^ m

(* The [Extractor] trait; [plan] defaults to proposing nothing. *)
type t = {
  extract : episode -> summary list -> (Record.draft list, error) result;
  plan : Record.draft list -> summary list -> (Vault_types.plan, error) result;
}

let no_plan _ _ = Ok Vault_types.empty_plan

(* Rust `str::lines` then `trim`. *)
let lines (s : string) =
  let parts = String.split_on_char '\n' s in
  let parts = match List.rev parts with "" :: rest -> List.rev rest | _ -> parts in
  List.map (fun l -> if l <> "" && l.[String.length l - 1] = '\r' then String.sub l 0 (String.length l - 1) else l) parts

(* Rust `split_whitespace`: Unicode White_Space separators, empty pieces dropped. *)
let split_whitespace (s : string) =
  let words = ref [] and cur = ref [] in
  let flush () = if !cur <> [] then words := Utf8.of_cps (List.rev !cur) :: !words; cur := [] in
  Array.iter (fun cp -> if Utf8.is_white cp then flush () else cur := cp :: !cur) (Utf8.decode s);
  flush ();
  List.rev !words

let eq_ignore_ascii_case a b = String.lowercase_ascii a = String.lowercase_ascii b

(* [n] updates the attribute stated by [o]: the same word count (>= 2), all
   words equal except the last, and the last differs. *)
let is_attribute_update o n =
  let o = split_whitespace o and n = split_whitespace n in
  let lo = List.length o in
  if lo < 2 || lo <> List.length n then false
  else
    let prefix l = List.filteri (fun i _ -> i < lo - 1) l in
    List.for_all2 eq_ignore_ascii_case (prefix o) (prefix n)
    && not (eq_ignore_ascii_case (List.nth o (lo - 1)) (List.nth n (lo - 1)))

(* The deterministic rule extractor: one draft per non-empty line; a draft
   that looks like an attribute update supersedes the memories it updates. *)
let rule ?(kind = Space.Semantic) () : t =
  { extract =
      (fun ep _ ->
        Ok
          (List.filter_map
             (fun l ->
               let l = Utf8.trim l in
               if l = "" then None else Some (Record.draft kind (Record.text l) ep.provenance))
             (lines ep.text)));
    plan =
      (fun drafts existing ->
        Ok
          (List.fold_left
             (fun plan (d : Record.draft) ->
               let superseded =
                 List.filter_map (fun m -> if is_attribute_update m.gist (Record.content_text d) then Some m.id else None) existing
               in
               if superseded = [] then plan else Vault_types.then_ (Vault_types.Supersede { superseded; replacement = d }) plan)
             Vault_types.empty_plan drafts)) }

type read
type write
type delete
type execute
type delegate
type read_internal
type read_sensitive
type read_secret
type write_sensitive
type declassify
type ai_infer
type ai_train
type ai_exfiltrate

(* One constructor per sealed permission: a GADT, so [equal] can prove type
   equality without any unsafe cast. *)
type _ t =
  | Read : read t
  | Write : write t
  | Delete : delete t
  | Execute : execute t
  | Delegate : delegate t
  | Read_internal : read_internal t
  | Read_sensitive : read_sensitive t
  | Read_secret : read_secret t
  | Write_sensitive : write_sensitive t
  | Declassify : declassify t
  | Ai_infer : ai_infer t
  | Ai_train : ai_train t
  | Ai_exfiltrate : ai_exfiltrate t

let name : type p. p t -> string = function
  | Read -> "read"
  | Write -> "write"
  | Delete -> "delete"
  | Execute -> "execute"
  | Delegate -> "delegate"
  | Read_internal -> "read_internal"
  | Read_sensitive -> "read_sensitive"
  | Read_secret -> "read_secret"
  | Write_sensitive -> "write_sensitive"
  | Declassify -> "declassify"
  | Ai_infer -> "ai:infer"
  | Ai_train -> "ai:train"
  | Ai_exfiltrate -> "ai:exfiltrate"

let read = Read
let write = Write
let delete = Delete
let execute = Execute
let delegate = Delegate
let read_internal = Read_internal
let read_sensitive = Read_sensitive
let read_secret = Read_secret
let write_sensitive = Write_sensitive
let declassify = Declassify
let ai_infer = Ai_infer
let ai_train = Ai_train
let ai_exfiltrate = Ai_exfiltrate

let equal : type a b. a t -> b t -> (a, b) Type.eq option =
 fun a b ->
  match (a, b) with
  | Read, Read -> Some Type.Equal
  | Write, Write -> Some Type.Equal
  | Delete, Delete -> Some Type.Equal
  | Execute, Execute -> Some Type.Equal
  | Delegate, Delegate -> Some Type.Equal
  | Read_internal, Read_internal -> Some Type.Equal
  | Read_sensitive, Read_sensitive -> Some Type.Equal
  | Read_secret, Read_secret -> Some Type.Equal
  | Write_sensitive, Write_sensitive -> Some Type.Equal
  | Declassify, Declassify -> Some Type.Equal
  | Ai_infer, Ai_infer -> Some Type.Equal
  | Ai_train, Ai_train -> Some Type.Equal
  | Ai_exfiltrate, Ai_exfiltrate -> Some Type.Equal
  | _ -> None

type packed = Pack : 'p t -> packed

(* Declaration order of the Rust [permissions] module (and the Lean model). *)
let all = [ Pack Read; Pack Write; Pack Delete; Pack Execute; Pack Delegate; Pack Read_internal; Pack Read_sensitive; Pack Read_secret; Pack Write_sensitive; Pack Declassify; Pack Ai_infer; Pack Ai_train; Pack Ai_exfiltrate ]

let names = List.map (fun (Pack p) -> name p) all
let of_name n = List.find_opt (fun (Pack p) -> name p = n) all

(* A witness names its edge, so the runtime table below is built from the
   very values that carry the type-level proofs: the two cannot drift. *)
type ('hi, 'lo) implies = Refl | Edge of string * string

let edge (type hi lo) (hi : hi t) (lo : lo t) : (hi, lo) implies = Edge (name hi, name lo)
let edge_names : type hi lo. (hi, lo) implies -> (string * string) option = function Edge (h, l) -> Some (h, l) | Refl -> None
let refl = Refl
let write_read : (write, read) implies = edge write read
let delete_read : (delete, read) implies = edge delete read
let delegate_read : (delegate, read) implies = edge delegate read
let read_internal_read : (read_internal, read) implies = edge read_internal read
let read_sensitive_read_internal : (read_sensitive, read_internal) implies = edge read_sensitive read_internal
let read_sensitive_read : (read_sensitive, read) implies = edge read_sensitive read
let read_secret_read_sensitive : (read_secret, read_sensitive) implies = edge read_secret read_sensitive
let read_secret_read_internal : (read_secret, read_internal) implies = edge read_secret read_internal
let read_secret_read : (read_secret, read) implies = edge read_secret read
let write_sensitive_write : (write_sensitive, write) implies = edge write_sensitive write
let write_sensitive_read_sensitive : (write_sensitive, read_sensitive) implies = edge write_sensitive read_sensitive
let write_sensitive_read_internal : (write_sensitive, read_internal) implies = edge write_sensitive read_internal
let write_sensitive_read : (write_sensitive, read) implies = edge write_sensitive read
let declassify_read_sensitive : (declassify, read_sensitive) implies = edge declassify read_sensitive
let declassify_read_internal : (declassify, read_internal) implies = edge declassify read_internal
let declassify_read : (declassify, read) implies = edge declassify read
let ai_train_ai_infer : (ai_train, ai_infer) implies = edge ai_train ai_infer
let ai_train_read : (ai_train, read) implies = edge ai_train read
let ai_exfiltrate_ai_infer : (ai_exfiltrate, ai_infer) implies = edge ai_exfiltrate ai_infer
let ai_exfiltrate_read : (ai_exfiltrate, read) implies = edge ai_exfiltrate read

(* Same order as the Rust `lattice!` invocation. *)
let edges =
  List.filter_map Fun.id
    [
      edge_names write_read;
      edge_names delete_read;
      edge_names delegate_read;
      edge_names read_internal_read;
      edge_names read_sensitive_read_internal;
      edge_names read_sensitive_read;
      edge_names read_secret_read_sensitive;
      edge_names read_secret_read_internal;
      edge_names read_secret_read;
      edge_names write_sensitive_write;
      edge_names write_sensitive_read_sensitive;
      edge_names write_sensitive_read_internal;
      edge_names write_sensitive_read;
      edge_names declassify_read_sensitive;
      edge_names declassify_read_internal;
      edge_names declassify_read;
      edge_names ai_train_ai_infer;
      edge_names ai_train_read;
      edge_names ai_exfiltrate_ai_infer;
      edge_names ai_exfiltrate_read;
    ]

let implies_by_name hi lo = hi = lo || List.mem (hi, lo) edges

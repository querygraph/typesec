(* Memory spaces (the unit of access control) and record ids (`space.rs`). *)

(* Phantom resource kind of a capability minted against a memory space:
   [('p, resource) Capability.t] is the Rust [Capability<P, MemorySpace>]. *)
type resource

type t = { owner : string; space : string; resource_id : string }

let create owner space = { owner; space; resource_id = Printf.sprintf "memory/%s/%s" owner space }
let owner s = s.owner
let space s = s.space
let resource_id s = s.resource_id
let resource_type = "MemorySpace"

(* ---- record ids -------------------------------------------------------- *)

type id = string

let counter = Atomic.make 0

(* 8 bytes from the OS random source. In a browser (the wasm/js build) there
   is no /dev/urandom; there the bytes come from a generator seeded by
   [Random.State.make_self_init], which the js_of_ocaml / wasm_of_ocaml
   runtime seeds from crypto.getRandomValues, as Rust's getrandom uses it.
   Natively an unreadable source raises, as Rust panics, so an id that might
   collide with a stored record is never minted. *)
let browser_random = lazy (Random.State.make_self_init ())

let random64 () =
  match open_in_bin "/dev/urandom" with
  | ic -> Fun.protect ~finally:(fun () -> close_in_noerr ic) (fun () -> really_input_string ic 8)
  | exception Sys_error _ when (match Sys.backend_type with Sys.Other _ -> true | _ -> false) ->
      let st = Lazy.force browser_random in
      String.init 8 (fun _ -> Char.chr (Random.State.int st 256))

(* `mem-<micros:016x><counter:08x><random:016x>`: roughly time-ordered,
   strictly ordered within a process, separated across processes. *)
let next_id () : id =
  let micros = Time.micros (Time.now ()) in
  let n = Int32.of_int (Atomic.fetch_and_add counter 1) in
  let r = random64 () in
  let hex = String.concat "" (List.init 8 (fun i -> Printf.sprintf "%02x" (Char.code r.[i]))) in
  Printf.sprintf "mem-%016Lx%08lx%s" micros n hex

let id_of_string (s : string) : id = s
let id_to_string (id : id) : string = id
let record_resource_id s (id : id) = s.resource_id ^ "/" ^ id

(* ---- kinds ------------------------------------------------------------- *)

type kind = Episodic | Semantic | Procedural | Profile

let kind_name = function Episodic -> "episodic" | Semantic -> "semantic" | Procedural -> "procedural" | Profile -> "profile"
let kinds = [ ("episodic", Episodic); ("semantic", Semantic); ("procedural", Procedural); ("profile", Profile) ]

(* The tool-boundary parse: anything unrecognized is [Semantic]. *)
let kind_of_tool_arg = function "episodic" -> Episodic | "procedural" -> Procedural | "profile" -> Profile | _ -> Semantic

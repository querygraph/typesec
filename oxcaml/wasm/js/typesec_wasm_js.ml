(* Export Typesec_wasm.Dispatch.call to JavaScript as the global
   [typesecWasmCall(op, requestJson) -> answerJson]; js/typesec_wasm.mjs
   wraps it in the WasmGate / WasmToolGate / WasmMemoryVault classes of the
   Rust crate's wasm-bindgen API. *)

open Js_of_ocaml

let () =
  Js.Unsafe.set Js.Unsafe.global "typesecWasmCall"
    (Js.wrap_callback (fun (op : Js.js_string Js.t) (req : Js.js_string Js.t) ->
         Js.string (Typesec_wasm.Dispatch.call (Js.to_string op) (Js.to_string req))))

(* The proxy's upstream HTTP leg: one buffered request through
   Typesec_http, with the final response's status, headers and body.
   No decompression is requested, so an encoded body arrives encoded with
   its Content-Encoding visible, and the proxy refuses it instead of
   passing it on unscrubbed. *)

type response = Typesec_http.full_response = { status : int; headers : (string * string) list; body : string }

(* Like reqwest, send a body (possibly empty) for methods that carry one. *)
let request ~timeout ~meth ~url ~headers ~body : (response, string) result =
  let body = if body <> "" || List.mem meth [ "POST"; "PUT"; "PATCH" ] then Some body else None in
  Typesec_http.request_full ~timeout ?body ~meth ~url ~headers ()

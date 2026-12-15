type t = { claim : key:string -> expires_at:Int64.t -> now:Int64.t -> (bool, string) result }

module Expiry = Set.Make (struct
  type t = Int64.t * string

  let compare (a, k) (b, l) = match Int64.unsigned_compare a b with 0 -> String.compare k l | c -> c
end)

let in_memory () =
  let seen = Hashtbl.create 64 and expirations = ref Expiry.empty and lock = Mutex.create () in
  let rec remove_expired now =
    match Expiry.min_elt_opt !expirations with
    | Some ((expiry, key) as e) when Int64.unsigned_compare expiry now < 0 ->
        expirations := Expiry.remove e !expirations;
        if Hashtbl.find_opt seen key = Some expiry then Hashtbl.remove seen key;
        remove_expired now
    | _ -> ()
  in
  {
    claim =
      (fun ~key ~expires_at ~now ->
        Mutex.protect lock (fun () ->
            remove_expired now;
            if Hashtbl.mem seen key then Ok false
            else begin
              Hashtbl.replace seen key expires_at;
              expirations := Expiry.add (expires_at, key) !expirations;
              Ok true
            end));
  }

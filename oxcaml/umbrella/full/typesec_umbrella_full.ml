(* `typesec` with features = ["integrations"] on top of the defaults. *)

include Typesec_umbrella

module Integrations = struct
  include Typesec_integrations
  module Did = Typesec_did
  module Receipt = Typesec_receipt
end

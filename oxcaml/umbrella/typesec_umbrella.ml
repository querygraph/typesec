(* `typesec` with default features: everything in typesec-core at the top
   level, the feature modules beside it, and the re-exported names. *)

include Typesec

module Agent = Typesec_agent

module Odrl = Typesec.Odrl
(** [typesec::odrl]; the engine is [Odrl.engine]. *)

module Rbac = Typesec.Rbac
(** [typesec::rbac]; the engine is [Rbac.engine]. *)

(* Re-exports of typesec-agent's main types (`pub use typesec_agent::{...}`). *)
module Secure_agent = Typesec_agent.Secure_agent
module Protected_tool = Typesec_agent.Tool
module Conversation = Typesec_agent.Conversation
module Executor = Typesec_agent.Executor
module Interop = Typesec_agent.Interop

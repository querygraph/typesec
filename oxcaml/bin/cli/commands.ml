(* The subcommands and their arguments, in clap's declaration order
   (`main.rs` `Commands` and each `*Args` struct); the doc comments are the
   help text. *)

open Clap

let fmt_help = "Policy format override: rbac | odrl | graph"
let purpose_help = "Purpose attached to every policy check (for ODRL constraints)"

let validate =
  { name = "validate"; about = "Parse and validate a policy YAML file"; trailing = None;
    args =
      [ req "policy" "Path to the policy YAML file";
        opt "format" "Policy format: `rbac`, `odrl`, or `graph` (auto-detected from content if omitted)" ] }

let check =
  { name = "check"; about = "Check whether a subject may perform an action on a resource"; trailing = None;
    args =
      [ req "policy" "Path to the policy YAML file"; req "subject" "The subject (e.g., `agent:data-pipeline`)";
        req "action" "The action / permission name (e.g., `write`, `read_sensitive`)";
        req "resource" "The resource identifier (e.g., `reports/q1`)";
        opt "format" "Policy format: `rbac`, `odrl`, or `graph`";
        opt "purpose" "Purpose context for ODRL constraint evaluation";
        flag "json" "Print a machine-readable JSON decision";
        opt "audit-log" "Append this decision to a JSONL log for `typesec replay`" ] }

let generate =
  { name = "generate"; about = "Generate typed Rust code from an RBAC policy"; trailing = None;
    args = [ req "policy" "Path to the RBAC policy YAML file"; req "out" "Output file path for the generated Rust source" ] }

let run =
  { name = "run"; about = "Simulate agent execution under a policy"; trailing = None;
    args =
      [ opt "scenario" "Path to a multi-agent scenario YAML file"; opt "policy" "Path to the policy YAML file";
        opt "agent" "The agent identity (e.g., `agent:summarizer`)";
        opt "task" "The task to simulate: `summarize`, `write`, `infer`, `exfiltrate`";
        opt "input" "Path to the input data file (JSON)"; opt "purpose" "Purpose context for ODRL constraint evaluation";
        opt "format" "Format: `rbac` or `odrl` (auto-detected)" ] }

let mcp_gate =
  { name = "mcp-gate"; about = "Front an MCP server, enforcing a policy on every tools/call";
    trailing = Some { pname = "SERVER"; phelp = "The MCP server command to front (everything after `--`)" };
    args =
      [ req "policy" "Policy file (RBAC, ODRL, or graph YAML)"; opt "format" fmt_help;
        req "subject" "Subject the gated server acts as, e.g. \"agent:mcp-files\"";
        req "bindings" "Tool bindings YAML (`tools:` list mapping tool → action/resource)"; opt "purpose" purpose_help;
        flag "filter-list" "Also filter `tools/list` responses down to bound tools" ] }

let memory_serve =
  { name = "memory-serve"; about = "Serve capability-secured agent memory over MCP (stdio)"; trailing = None;
    args =
      [ req "policy" "Policy file (RBAC, ODRL, or graph YAML) governing memory spaces"; opt "format" fmt_help;
        req "subject" "Subject the connected MCP host acts as, e.g. \"agent:claude\""; opt "purpose" purpose_help;
        opt "max-clearance" ~default:"internal"
          ~check:(fun v -> Result.map ignore (Memory_serve.parse_label v))
          "Highest clearance a `memory.recall` call may use: public | internal | sensitive | secret. The model's `clearance` argument can only lower it" ] }

let replay =
  { name = "replay"; about = "Re-evaluate a recorded decision log against an edited policy"; trailing = None;
    args =
      [ req "policy" "The (edited) policy to replay the log against"; opt "format" "Policy format: `rbac`, `odrl`, or `graph`";
        req "log" "JSONL decision log written by `typesec check --audit-log`";
        flag "json" "Print changes as JSON lines instead of human-readable text" ] }

let proxy =
  { name = "proxy"; about = "Run an OpenAI/Anthropic-compatible enforcement proxy"; trailing = None;
    args =
      [ req "policy" "Policy file (RBAC, ODRL, or graph YAML)"; opt "format" fmt_help;
        req "subject" "Subject the proxied agent acts as";
        req "bindings" "Tool bindings YAML (same schema as `mcp-gate --bindings`)";
        req "upstream" "Upstream base URL, e.g. https://api.openai.com or https://api.anthropic.com";
        opt "listen" ~default:"127.0.0.1:8095" "Address to listen on"; opt "purpose" "Purpose attached to every policy check";
        flag "filter-tools" "Also filter request `tools` arrays down to callable tools" ] }

let all = [ validate; check; generate; run; mcp_gate; memory_serve; replay; proxy ]

let generate_cmd (p : parsed) =
  let v k = Option.get (get p k) in
  let yaml = Common.read_or_fail (v "policy") in
  print_endline (Common.ok (Typesec_codegen.generate ~yaml ~out:(v "out") ()));
  0

(* Run the parsed command; the exit code. *)
let dispatch (c : command) (p : parsed) : int =
  match c.name with
  | "validate" -> Check_cmd.validate p
  | "check" -> Check_cmd.check p
  | "generate" -> generate_cmd p
  | "run" -> Run_cmd.run p
  | "mcp-gate" -> Mcp_gate_run.run p
  | "memory-serve" -> Memory_serve.run p
  | "replay" -> Check_cmd.replay p
  | "proxy" -> Proxy.run p
  | _ -> 2

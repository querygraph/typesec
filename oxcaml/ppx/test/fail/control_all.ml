(* The legitimate counterparts of the cases above expand cleanly. *)
type analyst_read_only = AnalystReadOnly
[@@deriving typesec_role] [@@role permissions = "read, read_sensitive", resources = "reports/*, metrics/*"]

[%%typesec_policy {|
  // comments, trailing commas and a missing `;` are all fine, as in Rust
  role Reader { can [read,] on ["docs/*",] }
  role Writer extends Reader { can [write] on [r"docs/drafts/*"]; }
|}]

let%typesec_tool read_report _args = "the report"
[@@tool action = "read", resource = "reports/unspecified", resource_arg = "report", required_args = "report"]

type reader = Reader [@@deriving typesec_role] [@@role permissions = "read", scope = "docs/*"]

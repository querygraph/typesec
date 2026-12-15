[%%typesec_policy {|
  role Writer extends Reader {
    can [write] on ["docs/*"];
  }
|}]

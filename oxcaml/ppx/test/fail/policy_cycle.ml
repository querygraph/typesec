[%%typesec_policy {|
  role Reader extends Writer {
    can [read] on ["docs/*"];
  }
  role Writer extends Reader {
    can [write] on ["docs/*"];
  }
|}]

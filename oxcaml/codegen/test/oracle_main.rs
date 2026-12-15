// Throwaway oracle for the OxCaml codegen port: prints Rust reference output.
use std::io::Read;
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mode = std::env::args().nth(1).unwrap();
    match mode.as_str() {
        // gen: stdin YAML -> generate_rust (no validate); "ERR <msg>" on parse failure
        "gen" => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s).unwrap();
            match typesec_rbac::RbacPolicy::from_yaml(&s) {
                Ok(p) => print!("{}", typesec_rbac::codegen::generate_rust(&p)),
                Err(e) => print!("ERR {e}"),
            }
        }
        "ddl" => {
            use typesec_rbac::graph_policy::*;
            println!("{}", serde_json::to_string_pretty(&company_graph_schema()).unwrap());
            println!("{}", company_graph_cypher_constraints());
            let store = grust::prelude::MemoryGraphStore::new();
            let app = apply_company_graph_cypher_constraints(&store).await.unwrap();
            println!("{}", serde_json::to_string_pretty(&app).unwrap());
        }
        _ => panic!("mode"),
    }
}

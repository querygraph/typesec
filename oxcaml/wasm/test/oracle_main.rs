// Copied into the oracle crate by make_oracle.sh (not built by dune).
// JSON-lines driver over the typesec-wasm API (wasm-bindgen stripped).
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::BufRead;
use wasmoracle::{WasmGate, WasmToolGate, memory::WasmMemoryVault};

fn s(v: &Value, k: &str) -> String { v[k].as_str().unwrap_or_default().to_string() }
fn o(v: &Value, k: &str) -> Option<String> { v.get(k).and_then(Value::as_str).map(str::to_owned) }

fn main() {
    let mut gates: HashMap<String, WasmGate> = HashMap::new();
    let mut tools: HashMap<String, WasmToolGate> = HashMap::new();
    let mut vaults: HashMap<String, WasmMemoryVault> = HashMap::new();
    for line in std::io::stdin().lock().lines() {
        let req: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let h = s(&req, "h");
        let res: Result<String, String> = match req["op"].as_str().unwrap() {
            "gate_new" => WasmGate::new_impl(&s(&req, "policy"), &s(&req, "format")).map(|g| { gates.insert(h, g); "ok".into() }),
            "gate_check" => match gates.get(&h) { Some(g) => Ok(g.check(&s(&req, "subject"), &s(&req, "action"), &s(&req, "resource"), o(&req, "purpose"))), None => Err("no gate".into()) },
            "tool_new" => WasmToolGate::new_impl(&s(&req, "policy"), &s(&req, "format"), &s(&req, "bindings")).map(|g| { tools.insert(h, g); "ok".into() }),
            "check_tool" => match tools.get(&h) { Some(g) => g.check_tool_impl(&s(&req, "subject"), &s(&req, "tool"), o(&req, "arguments"), o(&req, "purpose")), None => Err("no gate".into()) },
            "guard_json" => match tools.get(&h) { Some(g) => g.guard_json_impl(&s(&req, "subject"), &s(&req, "payload"), &s(&req, "dialect"), o(&req, "purpose")), None => Err("no gate".into()) },
            "filter_tools" => match tools.get(&h) { Some(g) => g.filter_tools_impl(&s(&req, "subject"), &s(&req, "tools"), &s(&req, "dialect"), o(&req, "purpose")), None => Err("no gate".into()) },
            "mem_new" => WasmMemoryVault::new_impl(&s(&req, "policy"), &s(&req, "format")).map(|g| { vaults.insert(h, g); "ok".into() }),
            "remember" => match vaults.get(&h) { Some(g) => g.remember(&s(&req, "subject"), &s(&req, "space"), &s(&req, "text"), o(&req, "kind")), None => Err("no gate".into()) },
            "recall" => match vaults.get(&h) { Some(g) => g.recall(&s(&req, "subject"), &s(&req, "space"), o(&req, "query"), o(&req, "clearance")), None => Err("no gate".into()) },
            "forget" => match vaults.get(&h) { Some(g) => g.forget(&s(&req, "subject"), &s(&req, "space"), req["ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect()), None => Err("no gate".into()) },
            _ => Err("bad op".into()),
        };
        println!("{}", match res { Ok(v) => json!({"ok": v}), Err(e) => json!({"err": e}) });
    }
}

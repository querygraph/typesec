//! `typesec mcp-gate` — a deny-by-default MCP stdio proxy.
//!
//! Fronts any MCP server: JSON-RPC traffic flows through untouched except
//! `tools/call`, which is checked against a Typesec policy first. Denied
//! calls never reach the server — the gate answers them itself with an
//! `isError` tool result. With `--filter-list`, `tools/list` responses are
//! also filtered to bound tools, so the model never sees what it may not
//! call.
//!
//! ```text
//! MCP client ⇄ typesec mcp-gate (policy + tool bindings) ⇄ MCP server
//! ```

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Mutex;

use anyhow::{Context, Result, anyhow, bail};
use clap::Args;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use typesec_agent::interop::{ToolBinding, ToolCallGuard, mcp};
use typesec_core::policy::{RequestContext, SubjectId};

use super::engine::{detect_format, load_engine, request_context};

/// CLI arguments for `typesec mcp-gate`.
#[derive(Args)]
pub struct McpGateArgs {
    /// Policy file (RBAC, ODRL, or graph YAML).
    #[arg(long)]
    policy: PathBuf,
    /// Policy format override: rbac | odrl | graph.
    #[arg(long)]
    format: Option<String>,
    /// Subject the gated server acts as, e.g. "agent:mcp-files".
    #[arg(long)]
    subject: String,
    /// Tool bindings YAML (`tools:` list mapping tool → action/resource).
    #[arg(long)]
    bindings: PathBuf,
    /// Purpose attached to every policy check (for ODRL constraints).
    #[arg(long)]
    purpose: Option<String>,
    /// Also filter `tools/list` responses down to bound tools.
    #[arg(long)]
    filter_list: bool,
    /// The MCP server command to front (everything after `--`).
    #[arg(last = true, required = true)]
    server: Vec<String>,
}

/// One entry in the bindings YAML.
#[derive(Debug, Deserialize)]
struct BindingSpec {
    tool: String,
    action: String,
    resource: String,
    #[serde(default)]
    resource_arg: Option<String>,
    #[serde(default)]
    required_args: Vec<String>,
    #[serde(default)]
    arg_globs: HashMap<String, String>,
    #[serde(default)]
    args_schema: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct BindingsFile {
    tools: Vec<BindingSpec>,
}

pub(crate) fn build_guard(
    engine: std::sync::Arc<dyn typesec_core::policy::PolicyEngine>,
    file: BindingsFile,
) -> Result<ToolCallGuard> {
    let mut guard = ToolCallGuard::new(engine);
    for spec in file.tools {
        let mut binding = ToolBinding::new(spec.tool, spec.action, spec.resource);
        if let Some(arg) = spec.resource_arg {
            binding = binding.resource_from_arg(arg);
        }
        binding = binding.require_args(spec.required_args);
        for (arg, pattern) in spec.arg_globs {
            binding = binding.arg_glob(arg, &pattern).map_err(|e| anyhow!(e))?;
        }
        if let Some(schema) = spec.args_schema {
            binding = binding.args_schema(schema).map_err(|e| anyhow!(e))?;
        }
        guard = guard.bind(binding);
    }
    Ok(guard)
}

/// What to do with one line received from the MCP client.
enum ClientAction {
    /// Forward this line to the server. It is always the gate's own
    /// re-serialization of the message it checked, never the raw client
    /// bytes, so the server cannot parse something other than what the
    /// guard saw.
    Forward(String),
    /// Do not forward; send this response back to the client instead.
    Respond(String),
}

/// The pure message-handling core of the proxy (no IO, unit-tested).
struct Gate {
    guard: ToolCallGuard,
    subject: SubjectId,
    ctx: RequestContext,
    filter_list: bool,
    /// JSON-RPC ids of in-flight `tools/list` requests (string-normalized).
    pending_list_ids: Mutex<HashSet<String>>,
}

fn id_key(id: &serde_json::Value) -> String {
    match id {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

impl Gate {
    fn on_client_line(&self, line: &str) -> ClientAction {
        let Ok(message) = serde_json::from_str::<serde_json::Value>(line) else {
            // Fail closed: a line the gate cannot parse may still parse in
            // the server (lone surrogates, deep nesting, NaN), so it never
            // reaches the server unchecked.
            return ClientAction::Respond(rpc_error(
                serde_json::Value::Null,
                -32700,
                "typesec mcp-gate: parse error (message not forwarded)",
            ));
        };
        match &message {
            serde_json::Value::Array(batch) => self.on_batch(batch, &message),
            _ => match self.check_message(&message) {
                Some(response) => ClientAction::Respond(response.to_string()),
                None => ClientAction::Forward(message.to_string()),
            },
        }
    }

    /// JSON-RPC batch: every element is checked; any element the gate would
    /// answer itself rejects the whole batch (nothing is forwarded).
    fn on_batch(&self, batch: &[serde_json::Value], message: &serde_json::Value) -> ClientAction {
        if batch.is_empty() {
            return ClientAction::Respond(rpc_error(
                serde_json::Value::Null,
                -32600,
                "typesec mcp-gate: empty batch",
            ));
        }
        // A batched tools/list reply would be an array the list filter does
        // not inspect, so batching it is refused when filtering is on.
        let unfiltered_list = self.filter_list
            && batch
                .iter()
                .any(|m| m.get("method").and_then(serde_json::Value::as_str) == Some("tools/list"));
        let responses: Vec<serde_json::Value> = batch
            .iter()
            .filter_map(|element| {
                if unfiltered_list {
                    return Some(rpc_error_value(
                        element
                            .get("id")
                            .cloned()
                            .unwrap_or(serde_json::Value::Null),
                        -32600,
                        "typesec mcp-gate: tools/list may not be batched",
                    ));
                }
                self.check_message(element)
            })
            .collect();
        if responses.is_empty() {
            ClientAction::Forward(message.to_string())
        } else {
            ClientAction::Respond(serde_json::Value::Array(responses).to_string())
        }
    }

    /// Check one JSON-RPC message. `Some(response)` means the gate answers it
    /// and it must not be forwarded.
    fn check_message(&self, message: &serde_json::Value) -> Option<serde_json::Value> {
        if !message.is_object() {
            return Some(rpc_error_value(
                serde_json::Value::Null,
                -32600,
                "typesec mcp-gate: invalid request",
            ));
        }
        if self.filter_list
            && message.get("method").and_then(serde_json::Value::as_str) == Some("tools/list")
            && let Some(id) = message.get("id")
        {
            self.pending_list_ids
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(id_key(id));
            return None;
        }
        if !mcp::is_tools_call(message) {
            return None;
        }
        let id = message
            .get("id")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let calls = match mcp::parse_tool_calls(message) {
            Ok(calls) => calls,
            Err(err) => {
                // Fail closed: a tools/call we cannot parse never reaches the
                // server.
                return Some(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{"type": "text",
                                     "text": format!("typesec mcp-gate rejected the call: {err}")}],
                        "isError": true,
                    },
                }));
            }
        };
        for request in calls {
            let call = self.guard.check(&self.subject, request, &self.ctx);
            if let Some(denial) = mcp::denial_with_id(&call, id.clone()) {
                return Some(denial);
            }
        }
        None
    }

    fn on_server_line(&self, line: &str) -> String {
        if !self.filter_list {
            return line.to_string();
        }
        let Ok(mut message) = serde_json::from_str::<serde_json::Value>(line) else {
            return line.to_string();
        };
        let Some(id) = message.get("id").map(id_key) else {
            return line.to_string();
        };
        {
            let mut pending = self
                .pending_list_ids
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !pending.remove(&id) {
                return line.to_string();
            }
        }
        if let Some(result) = message.get_mut("result") {
            // Policy-aware, not just bound-name: a bound tool whose fixed
            // resource the subject cannot reach is hidden too.
            *result = mcp::filter_tools(result, &|name| {
                self.guard.allows_listing(&self.subject, name, &self.ctx)
            });
        }
        message.to_string()
    }
}

fn rpc_error_value(id: serde_json::Value, code: i64, message: &str) -> serde_json::Value {
    serde_json::json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn rpc_error(id: serde_json::Value, code: i64, message: &str) -> String {
    rpc_error_value(id, code, message).to_string()
}

/// Run the stdio proxy until the client or server hangs up.
pub async fn run(args: McpGateArgs) -> Result<()> {
    let policy_yaml = std::fs::read_to_string(&args.policy)
        .with_context(|| format!("failed to read policy {}", args.policy.display()))?;
    let format = detect_format(&args.format, &policy_yaml);
    let engine = load_engine(format.as_deref(), &policy_yaml)?;
    let bindings_yaml = std::fs::read_to_string(&args.bindings)
        .with_context(|| format!("failed to read bindings {}", args.bindings.display()))?;
    let bindings: BindingsFile =
        serde_yaml::from_str(&bindings_yaml).context("failed to parse bindings YAML")?;
    let guard = build_guard(engine, bindings)?;

    let gate = std::sync::Arc::new(Gate {
        guard,
        subject: SubjectId::from(args.subject.as_str()),
        ctx: request_context(args.purpose.as_deref()),
        filter_list: args.filter_list,
        pending_list_ids: Mutex::new(HashSet::new()),
    });

    let (server_cmd, server_args) = args
        .server
        .split_first()
        .ok_or_else(|| anyhow!("no MCP server command given after --"))?;
    let mut child = tokio::process::Command::new(server_cmd)
        .args(server_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to start MCP server '{server_cmd}'"))?;
    let mut child_stdin = child.stdin.take().expect("child stdin is piped");
    let child_stdout = child.stdout.take().expect("child stdout is piped");

    // One writer owns our stdout so client-bound denials and server output
    // never interleave mid-line.
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<String>(64);
    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(line) = out_rx.recv().await {
            if stdout.write_all(line.as_bytes()).await.is_err()
                || stdout.write_all(b"\n").await.is_err()
            {
                break;
            }
            let _ = stdout.flush().await;
        }
    });

    let gate_in = gate.clone();
    let tx_in = out_tx.clone();
    let client_task = tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            match gate_in.on_client_line(&line) {
                ClientAction::Forward(checked) => {
                    if child_stdin.write_all(checked.as_bytes()).await.is_err()
                        || child_stdin.write_all(b"\n").await.is_err()
                    {
                        break;
                    }
                    let _ = child_stdin.flush().await;
                }
                ClientAction::Respond(response) => {
                    if tx_in.send(response).await.is_err() {
                        break;
                    }
                }
            }
        }
        // Client hung up: closing child stdin lets the server exit cleanly.
        drop(child_stdin);
    });

    let server_task = tokio::spawn(async move {
        let mut lines = BufReader::new(child_stdout).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if out_tx.send(gate.on_server_line(&line)).await.is_err() {
                break;
            }
        }
    });

    let status = child.wait().await?;
    let _ = tokio::join!(client_task, server_task, writer);
    if !status.success() {
        bail!("MCP server exited with {status}");
    }
    Ok(())
}

#[cfg(test)]
mod tests;

//! Native stdio JSON-RPC 2.0 Model Context Protocol (`codeknife mcp`) transport.

mod handlers;
mod schema;

use std::io::{BufRead, Write};

use anyhow::Result;
use serde_json::{Value, json};

use crate::report::CliEnv;

use self::handlers::{McpDefaults, call_tool};
use self::schema::tool_definitions;

const DEFAULT_PROTOCOL: &str = "2024-11-05";

pub(crate) fn cmd_mcp(env: &CliEnv<'_>) -> Result<u8> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let defaults = McpDefaults {
        root: env.root,
        no_cache: env.cli.no_cache,
        strict: env.cli.strict,
        flags: env.flags,
    };
    serve_stdio(stdin.lock(), &mut out, &defaults)?;
    Ok(0)
}

pub(crate) fn serve_stdio<R: BufRead, W: Write>(
    reader: R,
    writer: &mut W,
    defaults: &McpDefaults<'_>,
) -> Result<()> {
    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = process_line(trimmed, defaults) {
            writeln!(writer, "{resp}")?;
            writer.flush()?;
        }
    }
    Ok(())
}

fn process_line(raw: &str, defaults: &McpDefaults<'_>) -> Option<String> {
    let req: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(err) => {
            return Some(rpc_error(
                Value::Null,
                -32700,
                &format!("parse error: {err}"),
            ));
        }
    };
    let id = req.get("id")?.clone();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(Value::Null);
    Some(dispatch_rpc(id, method, &params, defaults))
}

fn dispatch_rpc(id: Value, method: &str, params: &Value, defaults: &McpDefaults<'_>) -> String {
    match method {
        "initialize" => handle_initialize(id, params),
        "ping" => rpc_ok(id, json!({})),
        "tools/list" => rpc_ok(id, json!({ "tools": tool_definitions() })),
        "tools/call" => handle_tools_call(id, params, defaults),
        other => rpc_error(id, -32601, &format!("method not found: {other}")),
    }
}

fn handle_initialize(id: Value, params: &Value) -> String {
    let proto = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_PROTOCOL);
    rpc_ok(
        id,
        json!({
            "protocolVersion": proto,
            "capabilities": {
                "tools": { "listChanged": false }
            },
            "serverInfo": {
                "name": "codeknife",
                "version": env!("CARGO_PKG_VERSION")
            }
        }),
    )
}

fn handle_tools_call(id: Value, params: &Value, defaults: &McpDefaults<'_>) -> String {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return rpc_error(id, -32602, "missing `params.name` in tools/call");
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    match call_tool(name, &args, defaults) {
        Ok(text) => rpc_ok(
            id,
            json!({
                "content": [{ "type": "text", "text": text }],
                "isError": false
            }),
        ),
        Err(err) => rpc_ok(
            id,
            json!({
                "content": [{ "type": "text", "text": format!("error: {err:#}") }],
                "isError": true
            }),
        ),
    }
}

fn rpc_ok(id: Value, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
    .to_string()
}

fn rpc_error(id: Value, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::io::Cursor;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn mcp_stdio_handles_initialize_tools_list_and_reuse_call() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/helpers.py"),
            "def compute_invoice_hash(payload: str) -> str:\n    return payload\n",
        )
        .unwrap();

        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"codeknife_reuse","arguments":{"query":"invoice digest hash"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"unknown/method"}"#,
            "\n"
        );

        let mut out = Vec::new();
        let defaults = McpDefaults {
            root,
            no_cache: true,
            strict: false,
            flags: &BTreeSet::new(),
        };
        serve_stdio(Cursor::new(input.as_bytes()), &mut out, &defaults).unwrap();

        let stdout = String::from_utf8(out).unwrap();
        let lines: Vec<Value> = stdout
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid JSON-RPC line"))
            .collect();
        assert_eq!(lines.len(), 4, "notification must emit zero responses");
        assert_eq!(lines[0]["id"], 1);
        assert_eq!(lines[0]["result"]["serverInfo"]["name"], "codeknife");
        assert_eq!(lines[1]["id"], 2);
        assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 7);
        assert_eq!(lines[2]["id"], 3);
        assert_eq!(lines[2]["result"]["isError"], false);
        let reuse_text = lines[2]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(reuse_text.contains("compute_invoice_hash"));
        assert_eq!(lines[3]["id"], 4);
        assert_eq!(lines[3]["error"]["code"], -32601);
    }
}

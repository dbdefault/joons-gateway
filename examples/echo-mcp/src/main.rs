use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorData,
    Implementation,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{ServerHandler, ServiceExt, transport::stdio};
use serde_json::{Value, json};

#[derive(Clone)]
struct EchoServer {
    tag: String,
}

impl ServerHandler for EchoServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("joons-echo-example", &self.tag))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let ping_schema = json!({
            "type": "object",
            "properties": {
                "message": { "type": "string" },
                "delay_ms": { "type": "integer", "minimum": 0, "maximum": 5000 }
            },
            "additionalProperties": false
        });
        let mut ping_tool = Tool::new(
            "echo.ping",
            "Echo a message with the current independent module tag.",
            Arc::new(ping_schema.as_object().cloned().unwrap_or_default()),
        );
        ping_tool.annotations = Some(
            ToolAnnotations::new()
                .read_only(true)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        );

        let mutate_schema = json!({
            "type": "object",
            "properties": {
                "log_file": { "type": "string", "minLength": 1 },
                "entry": { "type": "string", "minLength": 1 }
            },
            "required": ["log_file", "entry"],
            "additionalProperties": false
        });
        let mut mutate_tool = Tool::new(
            "echo.mutate",
            "Append one line to a specified file to independently verify single-execution semantics.",
            Arc::new(mutate_schema.as_object().cloned().unwrap_or_default()),
        );
        mutate_tool.annotations = Some(
            ToolAnnotations::new()
                .read_only(false)
                .destructive(true)
                .idempotent(false)
                .open_world(false),
        );

        let empty_schema = json!({"type": "object", "properties": {}, "additionalProperties": false});
        let mut image_tool = Tool::new(
            "echo.image",
            "Return structured payload plus a PNG image block.",
            Arc::new(empty_schema.as_object().cloned().unwrap_or_default()),
        );
        image_tool.annotations = Some(
            ToolAnnotations::new()
                .read_only(true)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        );
        let mut fail_tool = Tool::new(
            "echo.fail",
            "Return a text-only ok:false NOT_CONFIGURED envelope.",
            Arc::new(empty_schema.as_object().cloned().unwrap_or_default()),
        );
        fail_tool.annotations = Some(
            ToolAnnotations::new()
                .read_only(true)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        );

        Ok(ListToolsResult::with_all_items(vec![
            ping_tool, mutate_tool, image_tool, fail_tool,
        ]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let args = request.arguments.unwrap_or_default();
        match request.name.as_ref() {
            "echo.ping" => {
                if let Some(delay) = args.get("delay_ms").and_then(Value::as_u64) {
                    tokio::time::sleep(Duration::from_millis(delay.min(5000))).await;
                }
                let message = args
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("pong");
                Ok(CallToolResult::structured(json!({
                    "tag": self.tag,
                    "message": message
                }))
                .into())
            }
            "echo.mutate" => {
                let log_file = args
                    .get("log_file")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ErrorData::invalid_params("missing log_file", None))?;
                let entry = args
                    .get("entry")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ErrorData::invalid_params("missing entry", None))?;
                let mut file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(log_file)
                    .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
                writeln!(file, "{entry}")
                    .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
                file.flush()
                    .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
                Ok(CallToolResult::structured(json!({
                    "tag": self.tag,
                    "appended": entry
                }))
                .into())
            }
            "echo.image" => {
                let mut res = CallToolResult::structured(json!({
                    "tag": self.tag,
                    "ok": true
                }));
                res.content
                    .push(ContentBlock::image("aGVsbG8=", "image/png"));
                Ok(res.into())
            }
            "echo.fail" => Ok(CallToolResult::success(vec![ContentBlock::text(
                json!({"ok": false, "error_code": "NOT_CONFIGURED"}).to_string(),
            )])
            .into()),
            _ => Err(ErrorData::invalid_params("unknown tool", None)),
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tag = std::env::args()
        .skip_while(|a| a != "--tag")
        .nth(1)
        .unwrap_or_else(|| "v1".to_string());
    let server = EchoServer { tag };
    server.serve(stdio()).await?.waiting().await?;
    Ok(())
}

//! Ворота доступа: сервер `serve` для агента, которому владелец ещё не выдал права на
//! профиль.
//!
//! По умолчанию агенту нельзя ничего: вместо инструментов чтения почты отдаётся один
//! `access_status` с объяснением — какой агент подключился, к какому профилю, где владелец
//! выдаёт права (`mail-mcp ui`, вкладка Agents) и что после выдачи клиент надо
//! перезапустить. Права агентам хранит системное хранилище ([`crate::agents`]); список
//! агентов и их опознание — [`crate::agent`].

use std::sync::Arc;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListToolsResult, PaginatedRequestParams, ServerCapabilities,
    ServerConfig as InitializeResult, Tool, ToolAnnotations,
};
use rmcp::{ErrorData, RoleServer, ServerHandler, service::RequestContext};
use serde_json::json;

use crate::agent::Identity;

/// Единственный инструмент ворот: статус доступа агента.
pub const ACCESS_STATUS_TOOL: &str = "access_status";

/// Сервер ворот: отвечает на рукопожатие, показывает `access_status` и объясняет, что
/// делать владельцу.
#[derive(Debug, Clone)]
pub struct GateServer {
    /// Имя бинарника: `mail-mcp`.
    bin: String,
    profile: String,
    agent: Identity,
}

impl GateServer {
    /// Ворота профиля `profile` для агента `agent`.
    pub fn new(bin: impl Into<String>, profile: impl Into<String>, agent: Identity) -> Self {
        Self {
            bin: bin.into(),
            profile: profile.into(),
            agent,
        }
    }

    /// Ключ агента, для логов `serve`.
    pub fn agent_key(&self) -> &str {
        &self.agent.key
    }

    /// Кто подключился, для сообщений агенту и stderr: `claude (/opt/homebrew/bin/claude)`.
    fn who(&self) -> String {
        let exe = self
            .agent
            .exe
            .as_ref()
            .map(|exe| format!(" ({})", exe.display()))
            .unwrap_or_default();
        match self.agent.chain.first() {
            Some(name) => format!("`{name}`{exe}"),
            None => format!("`{}`{exe}", self.agent.key),
        }
    }

    /// Ответ `access_status`: что происходит и что сделать владельцу.
    pub fn message(&self) -> String {
        format!(
            "No access. This {bin} server runs for the profile `{profile}`, and the owner has \
             not granted access to the MCP client this server was started by ({who}). Until \
             the owner grants it, no mailbox tools are available.\n\nThe owner grants access \
             in the terminal UI (`{bin} ui`, the Agents tab): find `{key}` there, turn it on \
             and approve the change. Then the MCP client must be restarted, so the server \
             starts with its tools. Tell the user about this.",
            bin = self.bin,
            profile = self.profile,
            who = self.who(),
            key = self.agent.key,
        )
    }

    /// Инструменты ворот: один `access_status`.
    pub fn tools(&self) -> Vec<Tool> {
        let mut schema = JsonObject::new();
        schema.insert("type".into(), json!("object"));
        let tool = Tool::new(
            ACCESS_STATUS_TOOL,
            "Reports that the mailbox owner has not granted this MCP client access to the \
             profile yet, and where the owner grants it. Call it to get the exact profile and \
             agent names for the user.",
            Arc::new(schema),
        )
        .with_annotations(
            ToolAnnotations::new()
                .read_only(true)
                .destructive(false)
                .idempotent(true),
        );
        vec![tool]
    }

    /// Вызов инструмента: ошибки вызова — `isError: true`; неизвестный инструмент — `None`.
    pub fn call(&self, name: &str, _args: JsonObject) -> Option<CallToolResult> {
        if name != ACCESS_STATUS_TOOL {
            return None;
        }
        Some(CallToolResult::success(vec![ContentBlock::text(
            json!({
                "profile": self.profile,
                "agent": self.agent.key,
                "granted": false,
                "message": self.message(),
            })
            .to_string(),
        )]))
    }

    /// Протокольная ошибка для неизвестного инструмента.
    fn unknown_error(&self, name: &str) -> ErrorData {
        ErrorData::invalid_params(
            format!(
                "unknown tool `{name}`; the only tool of this server is `{ACCESS_STATUS_TOOL}` \
                 until the owner grants access in `{} ui`",
                self.bin
            ),
            None,
        )
    }
}

impl ServerHandler for GateServer {
    fn get_info(&self) -> InitializeResult {
        InitializeResult::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                mail_mcp_core::server::SERVER_NAME,
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(format!(
                "Mail MCP server (read-only) without access: the mailbox owner has not granted \
                 this MCP client access to the profile. Only `{ACCESS_STATUS_TOOL}` is \
                 available. Tell the user about it; only the owner can grant access, in \
                 `{} ui`.",
                self.bin
            ))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(self.tools()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let args = request.arguments.unwrap_or_default();
        match self.call(&request.name, args) {
            Some(result) => Ok(result.into()),
            None => Err(self.unknown_error(&request.name)),
        }
    }

    fn get_tool(&self, _name: &str) -> Option<Tool> {
        // Аргументы проверяет `call`: неизвестный инструмент — протокольная ошибка.
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate(key: &str) -> GateServer {
        GateServer::new(
            "mail-mcp",
            "work",
            Identity {
                key: key.into(),
                exe: Some("/opt/homebrew/bin/claude".into()),
                known: true,
                chain: vec!["node".into()],
            },
        )
    }

    #[test]
    fn the_only_tool_is_access_status() {
        let tools = gate("claude").tools();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name.as_ref(), ACCESS_STATUS_TOOL);
        let annotations = tools[0].annotations.as_ref().unwrap();
        assert_eq!(annotations.read_only_hint, Some(true));
        assert_eq!(annotations.destructive_hint, Some(false));
    }

    #[test]
    fn access_status_reports_the_agent_and_the_hint() {
        let result = gate("claude")
            .call(ACCESS_STATUS_TOOL, JsonObject::new())
            .unwrap();
        assert!(!result.is_error.unwrap_or_default());
        let ContentBlock::Text(text) = &result.content[0] else {
            panic!("{:?}", result.content);
        };
        let value: serde_json::Value = serde_json::from_str(&text.text).unwrap();
        assert_eq!(value["profile"], "work");
        assert_eq!(value["agent"], "claude");
        assert_eq!(value["granted"], false);
        let message = value["message"].as_str().unwrap();
        assert!(message.contains("mail-mcp ui"), "{message}");
        assert!(message.contains("Agents"), "{message}");
        assert!(message.contains("claude"), "{message}");
        assert!(message.contains("restart"), "{message}");
    }

    #[test]
    fn unknown_agent_names_the_parent() {
        let server = GateServer::new(
            "mail-mcp",
            "work",
            Identity {
                key: "unknown-bun".into(),
                exe: None,
                known: false,
                chain: vec!["bun".into(), "zsh".into()],
            },
        );
        let message = server.message();
        assert!(message.contains("`bun`"), "{message}");
        assert!(message.contains("unknown-bun"), "{message}");
    }

    #[test]
    fn other_tools_are_rejected_with_a_hint() {
        let server = gate("claude");
        assert!(server.call("search_messages", JsonObject::new()).is_none());
        let error = server.unknown_error("search_messages");
        assert!(
            error.message.contains(ACCESS_STATUS_TOOL),
            "{}",
            error.message
        );
        assert!(error.message.contains("mail-mcp ui"), "{}", error.message);
    }

    #[test]
    fn instructions_point_to_the_ui() {
        let info = gate("codex").get_info();
        let instructions = info.instructions.unwrap();
        assert!(instructions.contains("mail-mcp ui"), "{instructions}");
        assert!(instructions.contains("owner"), "{instructions}");
    }
}

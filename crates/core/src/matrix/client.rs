//! Concrete Matrix GraphQL implementation of `ChatClient`.

use async_trait::async_trait;
use serde::Deserialize;

use super::insecure_tls;
use super::types::*;

// ---------------------------------------------------------------------------
// MatrixChatClient
// ---------------------------------------------------------------------------

pub struct MatrixChatClient {
    api_url: String,
    client: reqwest::Client,
    auth_token: Option<String>,
}

impl MatrixChatClient {
    pub fn new(api_url: impl Into<String>) -> Self {
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(insecure_tls())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            api_url: api_url.into(),
            client,
            auth_token: None,
        }
    }

    /// Create a new client that reuses the underlying HTTP connection pool
    /// from `other`. Avoids repeated `reqwest::Client::builder()` calls that
    /// can fail on Windows and wastes file descriptors elsewhere.
    pub fn from_shared(other: &Self, api_url: impl Into<String>) -> Self {
        Self {
            api_url: api_url.into(),
            client: other.client.clone(),
            auth_token: None,
        }
    }

    pub fn with_auth_token(mut self, token: impl Into<String>) -> Self {
        self.auth_token = Some(token.into());
        self
    }

    pub fn set_auth_token(&mut self, token: impl Into<String>) {
        self.auth_token = Some(token.into());
    }

    /// Get the API URL this client is configured with.
    pub fn api_url(&self) -> &str {
        &self.api_url
    }

    /// Build a POST request to the GraphQL endpoint with auth headers.
    fn authed_post(&self) -> reqwest::RequestBuilder {
        let url = format!("{}/api/v1alpha", super::normalize_url(&self.api_url));
        let mut req = self.client.post(&url);
        if let Some(ref token) = self.auth_token {
            req = req
                .query(&[("__st", token.as_str())])
                .header("Authorization", format!("Bearer {}", token))
                .header("Cookie", format!("__st={}", token));
        }
        req
    }

    /// Return an error if no auth token is set.
    fn require_auth(&self) -> crate::error::Result<()> {
        if self.auth_token.is_none() {
            return Err(crate::error::Error::Matrix("Auth token required".into()));
        }
        Ok(())
    }

    /// Execute a GraphQL request and return the typed `data` payload.
    ///
    /// Handles the full request lifecycle: send, status check, JSON decode,
    /// GraphQL-level error check, and `data` unwrap.
    pub(crate) async fn execute_gql<T: serde::de::DeserializeOwned>(
        &self,
        query: &str,
        variables: serde_json::Value,
    ) -> crate::error::Result<T> {
        let gql_url = format!("{}/api/v1alpha", super::normalize_url(&self.api_url));
        tracing::debug!(
            "[gql] POST {} (token_len={} query={})",
            gql_url,
            self.auth_token.as_ref().map(|t| t.len()).unwrap_or(0),
            query.trim().lines().next().unwrap_or("?"),
        );

        let resp = self
            .authed_post()
            .json(&serde_json::json!({
                "query": query,
                "variables": variables,
            }))
            .send()
            .await
            .map_err(|e| {
                // reqwest's top-level Display is just "error sending request for
                // url ..." — the real cause (TLS/connect/DNS) lives in the
                // source chain, so surface the whole chain instead of dropping it.
                let chain = error_chain(&e);
                tracing::error!("[gql] send failed: {} (url={})", chain, gql_url);
                crate::error::Error::Matrix(chain)
            })?;

        let status = resp.status();
        tracing::debug!("[gql] response status={}", status);

        // Defense against hostile Matrix API responses: limit response size to prevent OOM
        const MAX_RESPONSE_SIZE: usize = 10 * 1024 * 1024; // 10 MB

        if !status.is_success() {
            let body = resp
                .text()
                .await
                .unwrap_or_else(|e| format!("(could not read error body: {})", e));
            return Err(crate::error::Error::Matrix(format!(
                "GraphQL request failed: {} - {}",
                status,
                truncate_body(&body)
            )));
        }

        // Read response with size limit to prevent memory exhaustion from malicious/compromised server
        let body_text = {
            use futures::StreamExt;
            let mut body = Vec::new();
            let mut stream = resp.bytes_stream();

            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|e| crate::error::Error::Matrix(e.to_string()))?;
                if body.len() + chunk.len() > MAX_RESPONSE_SIZE {
                    return Err(crate::error::Error::Matrix(format!(
                        "Response exceeded {} MB limit (defensive limit against malicious payloads)",
                        MAX_RESPONSE_SIZE
                            .checked_div(1024 * 1024)
                            .unwrap_or(10)
                    )));
                }
                body.extend_from_slice(&chunk);
            }

            String::from_utf8(body).map_err(|e| {
                crate::error::Error::Matrix(format!("Response contained invalid UTF-8: {}", e))
            })?
        };
        // Check GraphQL `errors` BEFORE decoding `data` into `T`. On an error
        // response the server sends `{"data":{"createAgent":null},"errors":[...]}`;
        // decoding that into a struct with a non-optional field fails with a
        // useless "invalid type: null, expected struct ..." and buries the real
        // message. Parse errors from a loose Value first so the actual server
        // message (e.g. "A persona with that name already exists") surfaces.
        let raw: serde_json::Value = serde_json::from_str(&body_text).map_err(|e| {
            crate::error::Error::Matrix(format!(
                "GraphQL decode error: {} — body: {}",
                e,
                truncate_body(&body_text)
            ))
        })?;
        if let Some(errors) = raw.get("errors").filter(|e| !e.is_null()) {
            let msgs: Vec<String> = errors
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|e| e.get("message").and_then(|m| m.as_str()))
                        .map(|s| s.to_string())
                        .collect()
                })
                .unwrap_or_default();
            if !msgs.is_empty() {
                return Err(crate::error::Error::Matrix(format!(
                    "GraphQL errors: {}",
                    msgs.join(", ")
                )));
            }
        }
        let gql: GqlResponse<T> = serde_json::from_value(raw).map_err(|e| {
            crate::error::Error::Matrix(format!(
                "GraphQL decode error: {} — body: {}",
                e,
                truncate_body(&body_text)
            ))
        })?;
        check_errors(gql.errors)?;

        gql.data
            .ok_or_else(|| crate::error::Error::Matrix("GraphQL response contained no data".into()))
    }
}

// ---------------------------------------------------------------------------
// Internal serde helpers
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct GqlResponse<T> {
    data: Option<T>,
    errors: Option<Vec<GqlError>>,
}

#[derive(Deserialize)]
struct GqlError {
    message: String,
}

fn check_errors(errors: Option<Vec<GqlError>>) -> crate::error::Result<()> {
    if let Some(errs) = errors {
        let msgs: Vec<_> = errs.into_iter().map(|e| e.message).collect();
        return Err(crate::error::Error::Matrix(format!(
            "GraphQL errors: {}",
            msgs.join(", ")
        )));
    }
    Ok(())
}

fn truncate_body(body: &str) -> String {
    const MAX_PREVIEW_BYTES: usize = 200;
    if body.len() <= MAX_PREVIEW_BYTES {
        return body.to_string();
    }
    // Walk down to the nearest UTF-8 char boundary at or below the byte budget.
    // A bare `&body[..200]` panics if byte 200 falls inside a multi-byte char,
    // which a hostile/compromised server could trigger via the error path (#287).
    let mut end = MAX_PREVIEW_BYTES;
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…({} bytes total)", &body[..end], body.len())
}

/// Render an error together with its `source()` chain. reqwest's top-level
/// Display hides the real transport cause (TLS handshake, connection refused,
/// DNS), which lives in nested sources — walk them so diagnostics are actionable.
fn error_chain(err: &dyn std::error::Error) -> String {
    let mut out = err.to_string();
    let mut src = err.source();
    while let Some(e) = src {
        out.push_str(" -> ");
        out.push_str(&e.to_string());
        src = e.source();
    }
    out
}

// ---------------------------------------------------------------------------
// JSON path helpers
// ---------------------------------------------------------------------------

/// Extract a string value from a JSON object by key.
fn json_str(obj: &serde_json::Value, key: &str) -> String {
    obj.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string()
}

// -- Agents --

#[derive(Deserialize)]
struct AgentsData {
    agents: Vec<AgentNode>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AgentNode {
    id: String,
    name: String,
    description: Option<String>,
    agent_greeting: Option<String>,
}

impl From<AgentNode> for AgentInfo {
    fn from(a: AgentNode) -> Self {
        AgentInfo {
            id: a.id,
            name: a.name,
            description: a.description,
            greeting: a.agent_greeting,
        }
    }
}

// -- CreateAgent --

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateAgentData {
    create_agent: AgentNode,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateAgentData {
    update_agent: AgentNode,
}

// -- Conversation --

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateConvData {
    create_conversation: CreateConvNode,
}

#[derive(Deserialize)]
struct CreateConvNode {
    id: String,
}

// -- Ask --

#[derive(Deserialize)]
struct AskData {
    ask: AskNode,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AskNode {
    user_message: Option<UserMsgRef>,
}

#[derive(Deserialize)]
struct UserMsgRef {
    id: String,
}

// -- GetConversation --

#[derive(Deserialize)]
struct GetConversationData {
    conversation: ConversationNode,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConversationNode {
    agent_status: Option<String>,
    messages: Option<Vec<MessageNode>>,
}

#[derive(Deserialize)]
struct MessageNode {
    id: Option<String>,
    profile: Option<ProfileNode>,
    parts: Option<Vec<serde_json::Value>>,
    /// Free-form message metadata (`json` scalar). Carries `stream_error` /
    /// `stream_failed_at` when an assistant turn died mid-stream.
    metadata: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct ProfileNode {
    #[serde(rename = "type")]
    sender_type: Option<String>,
    name: Option<String>,
}

// -- ListConversations --

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListConversationsData {
    list_conversations: ListConversationsEdges,
}

#[derive(Deserialize)]
struct ListConversationsEdges {
    edges: Vec<ConversationEdge>,
}

#[derive(Deserialize)]
struct ConversationEdge {
    node: ConversationInfoNode,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConversationInfoNode {
    id: String,
    title: Option<String>,
    summary: Option<String>,
    updated_at: Option<String>,
}

// ---------------------------------------------------------------------------
// Parse helpers for rich message parts
// ---------------------------------------------------------------------------

pub(crate) fn parse_message_parts(parts_json: &[serde_json::Value]) -> (String, Vec<MessagePart>) {
    let mut text_buf = String::new();
    let mut rich_parts = Vec::new();

    for part in parts_json {
        // TextPart
        if let Some(text) = part.get("text").and_then(|t| t.as_str()) {
            if !text.is_empty() {
                if !text_buf.is_empty() {
                    text_buf.push('\n');
                }
                text_buf.push_str(text);
                rich_parts.push(MessagePart::Text(text.to_string()));
            }
        }

        // ThinkingPart
        if let Some(thinking_obj) = part.get("thinking").and_then(|t| t.as_object()) {
            if let Some(content) = thinking_obj.get("content").and_then(|c| c.as_str()) {
                if !content.is_empty() {
                    rich_parts.push(MessagePart::Thinking(content.to_string()));
                }
            }
        }

        // ToolCallPart
        if let Some(tc) = part.get("toolCall") {
            let tool = ToolCallInfo {
                id: json_str(tc, "id"),
                name: json_str(tc, "name"),
                arguments: tc
                    .get("arguments")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                result: tc
                    .get("result")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                error: tc
                    .get("error")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                status: tc
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .parse::<ToolCallStatus>()
                    .unwrap_or(ToolCallStatus::Unknown),
            };
            rich_parts.push(MessagePart::ToolCall(tool));
        }
    }

    (text_buf, rich_parts)
}

// ---------------------------------------------------------------------------
// GQL query constants
// ---------------------------------------------------------------------------

const LIST_AGENTS_QUERY: &str = r#"
    query ListAgents {
        agents(filter: { isEnabled: true }) {
            id
            name
            description
            agentGreeting
        }
    }
"#;

// Look up agents by name WITHOUT the isEnabled filter. Used only for the
// connector's own create-vs-update decision: a previously-created agent that is
// currently disabled is hidden by the enabled-only LIST_AGENTS_QUERY, so the
// caller would wrongly try to createAgent and the server rejects it with
// "a persona with that name already exists". This finds it (any state) so the
// caller updates + re-enables instead. Not used for user-facing agent lists.
const FIND_AGENTS_BY_NAME_QUERY: &str = r#"
    query FindAgentsByName($name: String!) {
        agents(filter: { name: $name }) {
            id
            name
            description
            agentGreeting
        }
    }
"#;

const CREATE_AGENT_QUERY: &str = r#"
    mutation CreateAgent($input: AgentInput!) {
        createAgent(input: $input) {
            id
            name
            description
            agentGreeting
        }
    }
"#;

const UPDATE_AGENT_QUERY: &str = r#"
    mutation UpdateAgent($input: UpdateAgentInput!) {
        updateAgent(input: $input) {
            id
            name
            description
            agentGreeting
        }
    }
"#;

const CREATE_CONVERSATION_QUERY: &str = r#"
    mutation CreateConversation($input: CreateConversationInput!) {
        createConversation(input: $input) { id }
    }
"#;

const ASK_QUERY: &str = r#"
    mutation Ask($input: ConversationInput!) {
        ask(input: $input) {
            userMessage { id }
        }
    }
"#;

const GET_CONVERSATION_QUERY: &str = r#"
    query GetConversation($id: ID!) {
        conversation(id: $id) {
            id
            agentStatus
            messages {
                id
                metadata
                parts {
                    ... on TextPart { id text }
                    ... on ThinkingPart { id thinking { content } }
                    ... on ToolCallPart {
                        id
                        toolCall {
                            id
                            name
                            arguments
                            result
                            error
                            status
                        }
                    }
                }
                profile {
                    id
                    type
                    name
                }
            }
        }
    }
"#;

const LIST_CONVERSATIONS_QUERY: &str = r#"
    query ListConversations($first: Int, $filter: ListConversationsFilter) {
        listConversations(first: $first, filter: $filter) {
            edges {
                node {
                    id
                    title
                    summary
                    updatedAt
                }
            }
        }
    }
"#;

const DELETE_CONVERSATION_QUERY: &str = r#"
    mutation DeleteConversation($id: ID!) {
        deleteConversation(id: $id) { id }
    }
"#;

/// Stop an in-flight agent turn (matrix#4684). The server-side `stopAgentStream`
/// is non-retiring and bounded: it asks the running turn to halt, recalls
/// in-flight connector jobs, and publishes `CANCELLED` then `IDLE` on the
/// conversation stream. `true` means the stop was ACCEPTED — that includes the
/// server's `:stop_pending` case, where uninterruptible tools may still be
/// finishing — so the `CANCELLED` stream event, not this return value, is the
/// real confirmation that the turn halted. `false` means nothing was in flight.
const STOP_AGENT_QUERY: &str = r#"
    mutation StopAgentStream($conversationId: ID!, $agentId: ID!) {
        stopAgentStream(conversationId: $conversationId, agentId: $agentId)
    }
"#;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StopAgentData {
    stop_agent_stream: Option<bool>,
}

impl StopAgentData {
    /// Whether the server accepted the stop. A missing / null field reads as
    /// "nothing was stopped", never as an accepted stop.
    fn accepted(&self) -> bool {
        self.stop_agent_stream.unwrap_or(false)
    }
}

/// Upper bound on one `stopAgentStream` request. The shared reqwest client has
/// no global timeout (long GraphQL calls rely on that), so the Stop control
/// bounds its own call: a hung request must resolve to `Err` so the UI can give
/// the Stop button back instead of waiting forever. Matrix itself bounds the
/// server-side stop at ~5 s before answering `:stop_pending`, so 10 s leaves
/// room for that plus the round trip.
const STOP_AGENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

const GET_TOKEN_USAGE_STATS_QUERY: &str = r#"
    query GetTokenUsageStats {
        tokenUsageStats {
            isLimited
            daily { usage limit status }
            weekly { usage limit status }
            monthly { usage limit status }
        }
    }
"#;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetTokenUsageStatsData {
    token_usage_stats: Option<TokenUsageStatsNode>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenUsageStatsNode {
    is_limited: bool,
    daily: TokenUsagePeriodNode,
    weekly: TokenUsagePeriodNode,
    monthly: TokenUsagePeriodNode,
}

#[derive(Deserialize)]
struct TokenUsagePeriodNode {
    usage: i64,
    limit: Option<i64>,
    status: String,
}

impl TokenUsagePeriodNode {
    fn into_period(self) -> TokenUsagePeriod {
        TokenUsagePeriod {
            usage: self.usage,
            limit: self.limit,
            status: self
                .status
                .parse::<TokenUsageStatus>()
                .unwrap_or(TokenUsageStatus::Unknown),
        }
    }
}

// ---------------------------------------------------------------------------
// Trait implementation
// ---------------------------------------------------------------------------

#[async_trait]
impl ChatClient for MatrixChatClient {
    async fn list_agents(&self) -> crate::error::Result<Vec<AgentInfo>> {
        if self.auth_token.is_none() {
            return Ok(Vec::new());
        }

        let data: AgentsData = self
            .execute_gql(LIST_AGENTS_QUERY, serde_json::json!({}))
            .await?;

        Ok(data.agents.into_iter().map(AgentInfo::from).collect())
    }

    async fn find_agent_by_name(&self, name: &str) -> crate::error::Result<Option<AgentInfo>> {
        let agents = self.list_agents().await?;
        let lower = name.to_lowercase();
        Ok(agents
            .into_iter()
            .find(|a| a.name.to_lowercase().contains(&lower)))
    }

    async fn find_own_agent(&self, name: &str) -> crate::error::Result<Option<AgentInfo>> {
        if self.auth_token.is_none() {
            return Ok(None);
        }
        let data: AgentsData = self
            .execute_gql(
                FIND_AGENTS_BY_NAME_QUERY,
                serde_json::json!({ "name": name }),
            )
            .await?;
        // The server `name` filter may be substring/fuzzy, so pick the exact
        // (case-insensitive) match to avoid grabbing the Validator/Report sibling
        // (e.g. "pentest-connector" vs "pentest-connector-validator").
        Ok(data
            .agents
            .into_iter()
            .map(AgentInfo::from)
            .find(|a| a.name.eq_ignore_ascii_case(name)))
    }

    async fn create_agent(&self, input: CreateAgentInput) -> crate::error::Result<AgentInfo> {
        self.require_auth()?;

        tracing::info!("Creating agent: {}", input.name);

        let data: CreateAgentData = self
            .execute_gql(CREATE_AGENT_QUERY, input.to_gql_variables())
            .await?;

        Ok(data.create_agent.into())
    }

    async fn update_agent(&self, input: UpdateAgentInput) -> crate::error::Result<AgentInfo> {
        self.require_auth()?;

        tracing::info!("Updating agent tools: id={}", input.id);

        let data: UpdateAgentData = self
            .execute_gql(UPDATE_AGENT_QUERY, input.to_gql_variables())
            .await?;

        Ok(data.update_agent.into())
    }

    async fn create_conversation(&self, title: Option<&str>) -> crate::error::Result<String> {
        tracing::info!("[Matrix] create_conversation title={:?}", title);
        self.require_auth()?;

        let variables = serde_json::json!({
            "input": {
                "title": title,
                "type": "CHAT",
            }
        });

        let data: CreateConvData = self
            .execute_gql(CREATE_CONVERSATION_QUERY, variables)
            .await?;

        Ok(data.create_conversation.id)
    }

    async fn send_message(
        &self,
        conversation_id: &str,
        agent_id: &str,
        message: &str,
    ) -> crate::error::Result<String> {
        tracing::info!(
            "[Matrix] send_message conv={} agent={} msg_len={}",
            conversation_id,
            agent_id,
            message.len()
        );
        self.require_auth()?;

        let variables = serde_json::json!({
            "input": {
                "conversationId": conversation_id,
                "agentId": agent_id,
                "parts": [{ "type": "TEXT", "text": message }],
            }
        });

        let data: AskData = self.execute_gql(ASK_QUERY, variables).await?;

        Ok(data.ask.user_message.map(|m| m.id).unwrap_or_default())
    }

    async fn get_conversation(
        &self,
        conversation_id: &str,
    ) -> crate::error::Result<ConversationState> {
        tracing::debug!("[Matrix] get_conversation id={}", conversation_id);
        self.require_auth()?;

        let variables = serde_json::json!({ "id": conversation_id });

        let data: GetConversationData = self.execute_gql(GET_CONVERSATION_QUERY, variables).await?;

        let conv = data.conversation;

        let agent_status = conv
            .agent_status
            .as_deref()
            .unwrap_or("IDLE")
            .parse::<AgentStatus>()
            .unwrap_or(AgentStatus::Idle);

        // Track the last non-empty `metadata.stream_error` we see. A turn that
        // died mid-stream stamps this on the in-flight assistant message; it's a
        // durable terminal signal even when `agentStatus` doesn't reflect the
        // failure (a hard ConversationServer crash reports IDLE, not ERROR).
        let mut stream_error: Option<String> = None;

        let messages = conv
            .messages
            .unwrap_or_default()
            .into_iter()
            .map(|m| {
                let id = m.id.unwrap_or_default();
                let (sender_type, sender_name) = match m.profile {
                    Some(p) => (
                        p.sender_type.unwrap_or_default(),
                        p.name.unwrap_or_default(),
                    ),
                    None => (String::new(), String::new()),
                };

                if let Some(err) = m
                    .metadata
                    .as_ref()
                    .and_then(|meta| meta.get("stream_error"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    stream_error = Some(err.to_string());
                }

                let parts_json = m.parts.unwrap_or_default();
                let (text, parts) = parse_message_parts(&parts_json);

                ChatMessage {
                    id,
                    sender_type,
                    sender_name,
                    text,
                    parts,
                }
            })
            .collect();

        Ok(ConversationState {
            messages,
            agent_status,
            stream_error,
        })
    }

    async fn poll_for_response(
        &self,
        conversation_id: &str,
        poll_interval_ms: u64,
        max_polls: u32,
    ) -> crate::error::Result<ConversationState> {
        for _attempt in 0..max_polls {
            let result = self.get_conversation(conversation_id).await?;

            let done = result.agent_status.is_terminal();
            let has_agent_msg = result
                .messages
                .iter()
                .any(|m| m.sender_type != "USER" && !m.text.is_empty());

            if done && has_agent_msg {
                return Ok(result);
            }

            tokio::time::sleep(std::time::Duration::from_millis(poll_interval_ms)).await;
        }

        self.get_conversation(conversation_id).await
    }

    async fn list_conversations(
        &self,
        agent_id: Option<&str>,
    ) -> crate::error::Result<Vec<ConversationInfo>> {
        if self.auth_token.is_none() {
            return Ok(Vec::new());
        }

        let mut filter = serde_json::json!({ "type": "CHAT" });
        if let Some(aid) = agent_id {
            filter
                .as_object_mut()
                .expect("filter is a JSON object")
                .insert("agentIds".into(), serde_json::json!([aid]));
        }

        let variables = serde_json::json!({
            "first": 100,
            "filter": filter,
        });

        let data: ListConversationsData = self
            .execute_gql(LIST_CONVERSATIONS_QUERY, variables)
            .await?;

        let conversations = data
            .list_conversations
            .edges
            .into_iter()
            .map(|edge| ConversationInfo {
                id: edge.node.id,
                title: edge.node.title.unwrap_or_else(|| "Untitled".to_string()),
                summary: edge.node.summary,
                updated_at: edge.node.updated_at.unwrap_or_default(),
            })
            .collect();

        Ok(conversations)
    }

    async fn delete_conversation(&self, conversation_id: &str) -> crate::error::Result<()> {
        self.require_auth()?;

        let variables = serde_json::json!({ "id": conversation_id });

        let _: serde_json::Value = self
            .execute_gql(DELETE_CONVERSATION_QUERY, variables)
            .await?;

        Ok(())
    }

    async fn get_token_usage_stats(&self) -> crate::error::Result<Option<TokenUsageStats>> {
        self.require_auth()?;

        let data: GetTokenUsageStatsData = self
            .execute_gql(GET_TOKEN_USAGE_STATS_QUERY, serde_json::json!({}))
            .await?;

        Ok(data.token_usage_stats.map(|node| TokenUsageStats {
            is_limited: node.is_limited,
            daily: node.daily.into_period(),
            weekly: node.weekly.into_period(),
            monthly: node.monthly.into_period(),
        }))
    }
}

// ---------------------------------------------------------------------------
// Additional methods not part of ChatClient trait
// ---------------------------------------------------------------------------

impl MatrixChatClient {
    /// Stop the in-flight agent turn on `conversation_id` (the UI "Stop" control,
    /// pick#490). Three-state result:
    ///
    /// * `Ok(true)` — the server accepted the stop. The turn may still be
    ///   finishing uninterruptible tools (matrix's `:stop_pending`); the
    ///   conversation stream's `CANCELLED` (then `IDLE`) is the confirmation.
    /// * `Ok(false)` — the server answered but nothing was in flight (the turn
    ///   already ended, or the stop raced the turn's start). No turn was cut.
    /// * `Err(..)` — the stop request failed or was rejected: network failure,
    ///   no answer within [`STOP_AGENT_TIMEOUT`], a non-2xx response, or GraphQL
    ///   `errors` (e.g. an older Matrix without the mutation). The server-side
    ///   state is UNKNOWN: the turn may still be running.
    ///
    /// Idempotent and safe to call repeatedly. This is a stop, not a retire:
    /// the conversation remains fully usable afterwards.
    pub async fn stop_agent(
        &self,
        conversation_id: &str,
        agent_id: &str,
    ) -> crate::error::Result<bool> {
        self.stop_agent_within(conversation_id, agent_id, STOP_AGENT_TIMEOUT)
            .await
    }

    /// [`Self::stop_agent`] with an explicit bound (tests use a short one).
    async fn stop_agent_within(
        &self,
        conversation_id: &str,
        agent_id: &str,
        limit: std::time::Duration,
    ) -> crate::error::Result<bool> {
        tracing::info!(
            "[Matrix] stop_agent conv={} agent={}",
            conversation_id,
            agent_id
        );
        self.require_auth()?;

        let variables = serde_json::json!({
            "conversationId": conversation_id,
            "agentId": agent_id,
        });

        let request = self.execute_gql::<StopAgentData>(STOP_AGENT_QUERY, variables);
        let data = tokio::time::timeout(limit, request).await.map_err(|_| {
            crate::error::Error::Timeout(format!(
                "stop request got no answer within {} ms",
                limit.as_millis()
            ))
        })??;
        Ok(data.accepted())
    }

    /// Send a system message (configuration update) to an agent.
    /// This sends a regular message prefixed with [SYSTEM] to indicate it's a
    /// configuration change rather than user input.
    pub async fn send_system_message(
        &self,
        conversation_id: &str,
        agent_id: &str,
        message: &str,
    ) -> crate::error::Result<String> {
        let system_msg = format!("[SYSTEM] {}", message);
        self.send_message(conversation_id, agent_id, &system_msg)
            .await
    }

    /// Send a message to a conversation and wait for the agent's response text.
    ///
    /// Used by the LLM proxy to route Webwright's requests through Strike48
    /// conversations. Sends the user message via the `ask` mutation, then polls
    /// for the agent's reply using `poll_for_response`.
    pub async fn send_and_receive_message(
        &self,
        conversation_id: &str,
        agent_id: &str,
        message: &str,
    ) -> crate::error::Result<String> {
        // Send the user message
        self.send_message(conversation_id, agent_id, message)
            .await?;

        // Poll for agent response (500ms interval, 240 max polls = 120 seconds)
        let state = self.poll_for_response(conversation_id, 500, 240).await?;

        // Extract the last agent message text
        let response = state
            .messages
            .iter()
            .rev()
            .find(|m| m.sender_type != "USER" && !m.text.is_empty())
            .map(|m| m.text.clone())
            .unwrap_or_default();

        if response.is_empty() {
            return Err(crate::error::Error::Timeout(
                "No agent response received within timeout".to_string(),
            ));
        }

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::truncate_body;

    /// Mount a `stopAgentStream` responder on a fresh mock server and return
    /// an authed client pointed at it.
    async fn stop_server(
        resp: wiremock::ResponseTemplate,
    ) -> (wiremock::MockServer, super::MatrixChatClient) {
        use wiremock::matchers::{body_string_contains, method, path};
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("POST"))
            .and(path("/api/v1alpha"))
            .and(body_string_contains("stopAgentStream"))
            .respond_with(resp)
            .mount(&server)
            .await;
        let client = super::MatrixChatClient::new(server.uri()).with_auth_token("t");
        (server, client)
    }

    fn gql(body: serde_json::Value) -> wiremock::ResponseTemplate {
        wiremock::ResponseTemplate::new(200).set_body_json(body)
    }

    #[tokio::test]
    async fn stop_agent_true_is_an_accepted_stop() {
        let (_s, c) =
            stop_server(gql(serde_json::json!({"data": {"stopAgentStream": true}}))).await;
        assert!(c.stop_agent("conv", "agent").await.unwrap());
    }

    #[tokio::test]
    async fn stop_agent_false_is_nothing_in_flight() {
        let (_s, c) =
            stop_server(gql(serde_json::json!({"data": {"stopAgentStream": false}}))).await;
        assert!(!c.stop_agent("conv", "agent").await.unwrap());
    }

    #[tokio::test]
    async fn stop_agent_null_or_absent_field_is_never_an_accepted_stop() {
        // A server that answers without a usable value must read as "nothing
        // was stopped" — never as an accepted stop (guards `unwrap_or(false)`).
        let (_s, c) =
            stop_server(gql(serde_json::json!({"data": {"stopAgentStream": null}}))).await;
        assert!(!c.stop_agent("conv", "agent").await.unwrap());
        let (_s, c) = stop_server(gql(serde_json::json!({"data": {}}))).await;
        assert!(!c.stop_agent("conv", "agent").await.unwrap());
    }

    #[tokio::test]
    async fn stop_agent_graphql_errors_and_non_2xx_are_err() {
        // A server that answered but rejected the stop is still an `Err`.
        let (_s, c) = stop_server(gql(serde_json::json!({
            "data": null,
            "errors": [{"message": "Cannot query field \"stopAgentStream\""}]
        })))
        .await;
        assert!(c.stop_agent("conv", "agent").await.is_err());
        let (_s, c) = stop_server(wiremock::ResponseTemplate::new(502)).await;
        assert!(c.stop_agent("conv", "agent").await.is_err());
    }

    #[tokio::test]
    async fn stop_agent_hung_request_times_out_as_err() {
        // A server that never answers in time must resolve to Err::Timeout, so
        // the UI's pending stop always settles.
        let (_s, c) = stop_server(
            gql(serde_json::json!({"data": {"stopAgentStream": true}}))
                .set_delay(std::time::Duration::from_secs(30)),
        )
        .await;
        let started = std::time::Instant::now();
        let out = c
            .stop_agent_within("conv", "agent", std::time::Duration::from_millis(200))
            .await;
        assert!(
            matches!(out, Err(crate::error::Error::Timeout(_))),
            "expected a timeout Err, got {out:?}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn stop_agent_timeout_is_bounded() {
        // The production bound must exist and stay sane: long enough for
        // matrix's ~5 s :stop_pending answer, short enough to give Stop back.
        assert!(super::STOP_AGENT_TIMEOUT >= std::time::Duration::from_secs(6));
        assert!(super::STOP_AGENT_TIMEOUT <= std::time::Duration::from_secs(30));
    }

    #[test]
    fn stop_agent_data_decodes_honest_boolean() {
        let true_case: super::StopAgentData =
            serde_json::from_value(serde_json::json!({ "stopAgentStream": true })).unwrap();
        assert_eq!(true_case.stop_agent_stream, Some(true));

        let false_case: super::StopAgentData =
            serde_json::from_value(serde_json::json!({ "stopAgentStream": false })).unwrap();
        assert_eq!(false_case.stop_agent_stream, Some(false));

        // A server that answers without the field must read as "nothing was
        // stopped", never as a confirmed halt (StopAgentData::stop_agent_stream
        // is Option<bool>; callers apply unwrap_or(false)).
        let absent: super::StopAgentData = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(absent.stop_agent_stream, None);
    }

    #[test]
    fn returns_short_body_unchanged() {
        let body = "small error body";
        assert_eq!(truncate_body(body), body);
    }

    #[test]
    fn truncates_long_ascii_body_with_byte_count() {
        let body = "a".repeat(500);
        let out = truncate_body(&body);
        assert!(out.starts_with(&"a".repeat(200)));
        assert!(out.ends_with("(500 bytes total)"));
    }

    #[test]
    fn does_not_panic_when_multibyte_char_straddles_byte_cutoff() {
        // Place a 2-byte 'é' straddling byte 200: bytes 0..199 are ASCII, then
        // 'é' occupies bytes 199-200, so a bare `&body[..200]` would panic with
        // "byte index 200 is not a char boundary" (#287). truncate_body must not.
        let body = format!("{}\u{e9}{}", "a".repeat(199), "b".repeat(400));
        assert!(
            !body.is_char_boundary(200),
            "precondition: 200 splits a char"
        );

        let out = truncate_body(&body);

        // It backs off to byte 199 (the last boundary <= 200) and still reports
        // the true byte total.
        assert!(out.starts_with(&"a".repeat(199)));
        assert!(out.contains("bytes total)"));
        assert_eq!(
            out,
            format!("{}…({} bytes total)", "a".repeat(199), body.len())
        );
    }
}

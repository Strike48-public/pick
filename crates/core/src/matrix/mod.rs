//! Matrix GraphQL client for agent chat integration.
//!
//! Provides a trait-based abstraction (`ChatClient`) so the backend
//! can be swapped without touching UI code.

mod agent_defaults;
mod auth;
pub mod chat_notice;
mod client;
pub mod documents;
pub mod phoenix_sub;
pub mod pre_approval;
pub mod report_meta;
pub mod stream_apply;
pub mod subscription;
mod tls;
mod types;

pub use agent_defaults::default_pentest_agent_input;
pub use auth::*;
pub use chat_notice::{build_error_notice, studio_url_from_api, ChatNotice, ChatNoticeKind};
pub use client::MatrixChatClient;
pub use documents::{latest_document, preview_url, DocumentSummary};
pub use phoenix_sub::{
    build_ws_url, create_heartbeat, create_join, create_subscription, extract_event, parse_event,
    ConversationStreamEvent, CONVERSATION_EVENTS_SUBSCRIPTION,
};
pub use pre_approval::{
    clear_staged_ott, pre_approve, stage_ott_for_sdk, staged_ott_path, OttData,
};
pub use report_meta::{BadgeKind, ReportFinding, ReportMeta, SeverityBadge, SeverityCounts};
pub use stream_apply::{apply_event, ApplyOutcome};
pub use subscription::{
    subscribe_conversation, AbortOnDrop, ConnectionState, ConversationSubscription,
};
pub use tls::{baked_tls_insecure, insecure_tls, studio_client, studio_client_builder};
pub use types::*;

/// Strip trailing slashes from a URL.
pub(crate) fn normalize_url(url: &str) -> &str {
    url.trim_end_matches('/')
}

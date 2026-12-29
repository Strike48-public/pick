//! Sidebar navigation component — flat top-level nav items

use dioxus::prelude::*;
use pentest_core::matrix::{ChatClient, ConversationInfo, MatrixChatClient};
use std::sync::Arc;

use super::app_layout::ConversationRefresh;
use super::chat_panel::format_relative_time;
use super::icons::{
    Bolt, FileText, Folder, House, KeyRound, MessageSquare, ScrollText, Settings, Terminal, Wrench,
    X,
};
use crate::text::truncate_chars;

/// Navigation pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavPage {
    Dashboard,
    Tools,
    CyberChef,
    PostExploit,
    Files,
    Shell,
    Chat,
    Logs,
    Settings,
    Licenses,
}

impl NavPage {
    /// Render the lucide icon component for this page.
    pub fn render_icon(&self, size: usize) -> Element {
        match self {
            NavPage::Dashboard => rsx! { House { size } },
            NavPage::Tools => rsx! { Wrench { size } },
            NavPage::CyberChef => rsx! { Bolt { size } },
            NavPage::PostExploit => rsx! { KeyRound { size } },
            NavPage::Files => rsx! { Folder { size } },
            NavPage::Shell => rsx! { Terminal { size } },
            NavPage::Chat => rsx! { MessageSquare { size } },
            NavPage::Logs => rsx! { ScrollText { size } },
            NavPage::Settings => rsx! { Settings { size } },
            NavPage::Licenses => rsx! { FileText { size } },
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            NavPage::Dashboard => "Dashboard",
            NavPage::Tools => "Tools",
            NavPage::CyberChef => "CyberChef",
            NavPage::PostExploit => "Post-Exploit",
            NavPage::Files => "Files",
            NavPage::Shell => "Shell",
            NavPage::Chat => "Chat",
            NavPage::Logs => "Logs",
            NavPage::Settings => "Settings",
            NavPage::Licenses => "Licenses",
        }
    }
}

/// Pages shown in the sidebar.
pub const ALL_PAGES: [NavPage; 10] = [
    NavPage::Dashboard,
    NavPage::Tools,
    NavPage::CyberChef,
    NavPage::PostExploit,
    NavPage::Files,
    NavPage::Shell,
    NavPage::Chat,
    NavPage::Logs,
    NavPage::Settings,
    NavPage::Licenses,
];

/// Sidebar component with flat top-level nav items.
#[component]
pub fn Sidebar(
    active_page: NavPage,
    on_navigate: EventHandler<NavPage>,
    sidebar_open: bool,
    #[props(default)] sidebar_collapsed: bool,
    on_close: EventHandler<()>,
    #[props(default)] on_toggle_collapse: EventHandler<()>,
    unread_logs: usize,
    #[props(default)] connected: bool,
    #[props(default)] host: String,
    #[props(default)] api_url: String,
    #[props(default)] auth_token: String,
    #[props(default)] on_open_conversation: EventHandler<String>,
) -> Element {
    let mut class_names = vec!["sidebar"];
    if sidebar_open {
        class_names.push("open");
    }
    if sidebar_collapsed {
        class_names.push("collapsed");
    }
    let sidebar_class = class_names.join(" ");

    // -----------------------------------------------------------------------
    // Fetch recent conversations reactively
    // -----------------------------------------------------------------------
    // Convert String props to local Signals so use_effect can track changes.
    let mut sig_api_url = use_signal(String::new);
    let mut sig_auth_token = use_signal(String::new);
    if *sig_api_url.peek() != api_url {
        sig_api_url.set(api_url.clone());
    }
    if *sig_auth_token.peek() != auth_token {
        sig_auth_token.set(auth_token.clone());
    }

    let mut recent_convos: Signal<Vec<ConversationInfo>> = use_signal(Vec::new);

    // Shared trigger bumped by the chat panel when conversations change. Reading
    // it inside the effect subscribes us, so a bump re-runs the fetch below —
    // without it, this list would load once and never update (the api_url/token
    // deps are stable for the whole session).
    let convo_refresh = use_context::<ConversationRefresh>();

    use_effect(move || {
        // Subscribe to the refresh trigger. Read it first, before the early
        // return, so the subscription is always registered even while we're
        // still waiting on credentials.
        let _refresh_tick = convo_refresh.0();
        let url = sig_api_url.read().clone();
        let token = sig_auth_token.read().clone();
        if url.is_empty() || token.is_empty() {
            return;
        }
        spawn(async move {
            let mut client = MatrixChatClient::new(url);
            client.set_auth_token(token);
            let client: Arc<dyn ChatClient> = Arc::new(client);
            // Resolve the connector agent so we only show its conversations
            let cn = crate::session::get_connector_name();
            let agent_id = match client.list_agents().await {
                Ok(agents) => agents.iter().find(|a| a.name == cn).map(|a| a.id.clone()),
                Err(e) => {
                    tracing::warn!("Sidebar: failed to fetch agents: {e}");
                    None
                }
            };
            // Never list every agent's conversations instead: opening one here
            // keeps the selected agent, and a follow-up in a capture chat must
            // not reach an agent that can run commands.
            let Some(agent_id) = agent_id else {
                return;
            };
            match client.list_conversations(Some(&agent_id)).await {
                Ok(mut list) => {
                    // Sort by updated_at in reverse order (newest first)
                    list.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
                    recent_convos.set(list);
                }
                Err(e) => tracing::warn!("Sidebar: failed to fetch conversations: {e}"),
            }
        });
    });

    rsx! {
        style { {include_str!("css/sidebar.css")} }

        nav { class: "{sidebar_class}",
            // Header
            div { class: "sidebar-header",
                div { class: "sidebar-header-brand",
                    if !sidebar_collapsed {
                        span { class: "sidebar-header-title", "Pick" }
                    }
                }
                div { class: "sidebar-header-actions",
                    button {
                        class: "sidebar-collapse-btn",
                        onclick: move |_| on_toggle_collapse.call(()),
                        title: if sidebar_collapsed { "Expand sidebar" } else { "Collapse sidebar" },
                        dangerous_inner_html: if sidebar_collapsed {
                            r#"<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m9 18 6-6-6-6"/></svg>"#
                        } else {
                            r#"<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m15 18-6-6 6-6"/></svg>"#
                        },
                    }
                    button {
                        class: "sidebar-close-btn",
                        onclick: move |_| on_close.call(()),
                        X { size: 20 }
                    }
                }
            }

            // Nav items
            div { class: "sidebar-flat-nav",
                // The interactive shell has no iOS implementation (no PTY/proot
                // under the iOS sandbox), so drop it from the nav on iOS.
                for page in ALL_PAGES.into_iter().filter(|&p| !(cfg!(target_os = "ios") && p == NavPage::Shell)) {
                    {
                        let is_active = page == active_page;
                        let class_name = if is_active { "sidebar-flat-item active" } else { "sidebar-flat-item" };
                        rsx! {
                            div {
                                class: "{class_name}",
                                onclick: move |_| {
                                    on_navigate.call(page);
                                    on_close.call(());
                                },
                                span { class: "sidebar-flat-icon", {page.render_icon(20)} }
                                span { class: "sidebar-flat-label", "{page.label()}" }
                                if matches!(page, NavPage::Logs) && unread_logs > 0 {
                                    span { class: "sidebar-badge", "{unread_logs}" }
                                }
                            }

                            // Recent conversations below the Chat nav item
                            if matches!(page, NavPage::Chat) && !recent_convos.read().is_empty() {
                                div { class: "sidebar-recent-convos",
                                    for conv in recent_convos.read().iter().take(5) {
                                        {
                                            let cid = conv.id.clone();
                                            let title = if conv.title.is_empty() {
                                                "Untitled".to_string()
                                            } else {
                                                // Char-boundary-safe truncation — a byte slice here
                                                // panics on multi-byte titles and blanks the pane (#287).
                                                truncate_chars(&conv.title, 25)
                                            };
                                            let time_str = format_relative_time(&conv.updated_at);
                                            rsx! {
                                                div {
                                                    key: "{cid}",
                                                    class: "sidebar-recent-item",
                                                    onclick: move |_| {
                                                        on_open_conversation.call(cid.clone());
                                                        on_close.call(());
                                                    },
                                                    span { class: "sidebar-recent-title", "{title}" }
                                                    span { class: "sidebar-recent-time", "{time_str}" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Status row at bottom
            if !host.is_empty() {
                div { class: "sidebar-status-row",
                    div {
                        class: if connected { "status-dot connected" } else { "status-dot disconnected" },
                    }
                    span { class: "sidebar-status-text", "{host}" }
                }
            }
        }
    }
}

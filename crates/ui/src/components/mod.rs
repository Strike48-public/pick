//! UI Components

pub mod agent_page;
pub mod alert_dialog;
mod app_layout;
pub mod app_state;
pub mod button;
mod capture;
pub mod chat_panel;
mod config_form;
mod connecting_screen;
pub mod context_menu;
mod cyberchef_page;
#[cfg(test)]
mod cyberchef_sortable_tests;
mod dashboard;
pub mod documents_panel;
pub mod easy_mode;
pub mod endpoint_entry;
pub mod extension;
pub mod file_browser;
pub mod help_modal;
pub mod icons;
pub mod keyboard_shortcuts;
mod konami_code;
mod licenses_page;
pub mod loading_spinner;
mod log_filter_bar;
mod matrix_rain;
mod not_removed_notice;
pub mod offline_screen;
pub mod pane_boundary;
pub mod postexploit_panel;
// router module requires dioxus-router dependency — kept as scaffolding reference
// #[cfg(feature = "liveview")]
// pub mod router;
mod report_pdf;
pub mod scan_progress;
pub mod scroll_area;
pub mod selectable_list;
mod session_uptime;
mod settings_page;
mod shell;
mod sidebar;
pub mod status_bar;
mod terminal;
pub mod text_input;
mod toast;
mod tool_category;
pub mod tools_page;
mod wifi_warning_dialog;
#[cfg(feature = "liveview")]
pub mod workspace_app;
pub mod wsl_install_banner;

pub use agent_page::{AgentDetail, AgentsPage};
pub use alert_dialog::AlertDialog;
pub use app_layout::*;
pub use app_state::{provide_app_state, use_app_state, AppState};
pub use button::{Button, ButtonSize, ButtonVariant};
pub use capture::{add_capture, CaptureCard, CaptureDialog, CaptureDropArea, CaptureStage};
pub use chat_panel::*;
pub use config_form::*;
pub use connecting_screen::*;
pub use context_menu::{ContextMenu, ContextMenuItem};
pub use cyberchef_page::CyberChefPage;
pub use dashboard::*;
pub use documents_panel::{ConversationDocs, DocumentViewer, DocumentsPanel};
pub use easy_mode::{easy_mode_scan_prompt, EasyModeShell};
pub use endpoint_entry::EndpointEntry;
pub use extension::{
    provide_view_registry, use_view_registry, ExtensionView, ViewCategory, ViewProvider,
    ViewRegistry,
};
pub use file_browser::{FileBrowser, FileBrowserProps};
pub use help_modal::HelpModal;
pub use keyboard_shortcuts::KeyboardShortcuts;
pub use konami_code::KonamiCodeWrapper;
pub use licenses_page::LicensesPage;
pub use loading_spinner::{LoadingSpinner, SpinnerSize};
pub use log_filter_bar::LogFilterBar;
pub use matrix_rain::{matrix_rain_css, MatrixRainOverlay};
pub use offline_screen::OfflineScreen;
pub use pane_boundary::PaneBoundary;
pub use postexploit_panel::PostExploitPanel;
// #[cfg(feature = "liveview")]
// pub use router::{Route, WorkspaceRouter};
pub use icons::STRIKE48_SIDEBAR_LOGO_SVG;
pub use not_removed_notice::{add_not_removed, report_start, NotRemovedNotice};
pub use scroll_area::ScrollArea;
pub use selectable_list::{ListItem, SelectableList};
pub use session_uptime::SessionUptime;
pub use settings_page::*;
pub use shell::*;
pub use sidebar::*;
pub use status_bar::{ShortcutHint, StatusBar};
pub use terminal::*;
pub use text_input::TextInput;
pub use toast::{toast_css, Toast, ToastContainer, ToastVariant};
pub use tools_page::ToolsPage;
pub use wifi_warning_dialog::WifiWarningDialog;
#[cfg(feature = "liveview")]
pub use workspace_app::WorkspaceApp;
pub use wsl_install_banner::WslInstallBanner;

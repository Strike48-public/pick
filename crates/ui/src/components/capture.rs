//! Adding a packet capture to the desktop app: drop area, file picker, the
//! notice shown before each analysis, and progress and errors.
//!
//! Nothing here talks to Strike48. A capture is copied into the workspace, the
//! user reads the notice, and only then does [`CaptureDialog`] move it to
//! [`CaptureStage::Agreed`], where the chat picks it up.

use std::future::Future;
use std::path::{Path, PathBuf};

use dioxus::html::HasFileData;
use dioxus::prelude::*;
use pentest_core::capture_import::{import_capture, IMPORT_DIR};
use pentest_core::matrix::AgentInfo;
use pentest_core::state::ConnectorStatus;

use super::button::{Button, ButtonSize, ButtonVariant};
use super::icons::Network;

const ONE_AT_A_TIME: &str = "Pick analyzes one capture at a time. Add a single file.";
const NOT_CONNECTED: &str =
    "Analyzing a capture needs a connection to Strike48. Connect Pick and add the capture again.";
const SIGN_IN_EXPIRED: &str = "Your Strike48 sign-in expired. Sign in again, or disconnect and \
    connect Pick, then add the capture again.";
const COPY_GONE: &str = "Pick's copy of the capture is no longer there.";
const TSHARK_MISSING: &str = "Pick reads captures with tshark, which was not found on this \
    machine. Install Wireshark with its tshark command-line tool, then add the capture again.";
const COPYING: &str = "Copying the capture...";
const PREPARING: &str =
    "Getting tshark ready. The first time, Pick installs it, which can take a few minutes.";
const WAITING: &str = "Waiting for the chat to start the analysis.";
const SENDING: &str = "Starting the analysis...";
const STARTED: &str = "The analysis has started in a new chat.";
const UNCONFIRMED: &str = "Pick could not confirm that the analysis started, but it may be \
    running. Check the new chat before you add the capture again.";

/// A capture that the user agreed to have analyzed.
#[derive(Clone, Debug, PartialEq)]
pub struct CaptureRequest {
    /// Path relative to the workspace, as the `tshark` tool takes it.
    pub file: String,
    /// Where the copy is on this machine.
    pub path: PathBuf,
}

impl CaptureRequest {
    /// The name of the copy: the original name and a random part.
    pub fn file_name(&self) -> String {
        file_name(&self.path)
    }
}

/// A capture chat whose first message went out.
#[derive(Clone, Debug, PartialEq)]
pub struct CaptureChat {
    pub agent: AgentInfo,
    pub conversation_id: String,
    /// Why it is not known whether the message arrived. The agent may be reading
    /// the capture all the same, so this is not a failed start.
    pub unconfirmed: Option<String>,
}

/// How far adding a capture has come.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum CaptureStage {
    #[default]
    Idle,
    /// The file is being checked and copied.
    Copying,
    /// The copy is in the workspace and the user has not agreed yet.
    Confirm(CaptureRequest),
    /// The user agreed, and `tshark` is being located or installed.
    Preparing(CaptureRequest),
    /// `tshark` is ready. It waits here for the chat page.
    Agreed(CaptureRequest),
    /// The chat is being set up. Nothing has been sent, so it can be cancelled.
    Starting(CaptureRequest),
    /// The first message is on its way. The agent may already be reading the
    /// copy, so it can no longer be cancelled.
    Sending(CaptureRequest),
    /// The first message went out. It waits here for the chat page to show it.
    Started(CaptureChat),
    /// Nothing was sent, or the connection or sign-in ended while the first
    /// message was on its way and the copy could not be removed.
    Failed(String),
}

/// Take the files from a drop or the picker. Ignored while another capture is
/// being added.
pub fn add_capture(
    mut stage: Signal<CaptureStage>,
    files: Vec<PathBuf>,
    status: Signal<ConnectorStatus>,
    session_expired: Signal<bool>,
    workspace: Option<String>,
) {
    if files.is_empty() || *stage.peek() != CaptureStage::Idle {
        return;
    }
    let session = move || check_session(&status.peek(), *session_expired.peek());
    let (source, workspace) = match check_files(files, session(), workspace) {
        Ok(checked) => checked,
        Err(message) => {
            stage.set(CaptureStage::Failed(message));
            return;
        }
    };
    stage.set(CaptureStage::Copying);
    spawn(async move {
        let sandbox = pentest_platform::is_sandbox_enabled();
        let imported = import(source, workspace, sandbox, locate_tshark(), session).await;
        stage.set(after_import(imported));
    });
}

/// A copied capture always goes to the notice first, never straight to the chat.
fn after_import(imported: Result<CaptureRequest, String>) -> CaptureStage {
    match imported {
        Ok(capture) => CaptureStage::Confirm(capture),
        Err(message) => CaptureStage::Failed(message),
    }
}

/// A capture needs the connection and the chat sign-in.
fn check_session(status: &ConnectorStatus, expired: bool) -> Result<(), String> {
    if *status != ConnectorStatus::Registered {
        Err(NOT_CONNECTED.to_string())
    } else if expired {
        Err(SIGN_IN_EXPIRED.to_string())
    } else {
        Ok(())
    }
}

fn check_files(
    files: Vec<PathBuf>,
    session: Result<(), String>,
    workspace: Option<String>,
) -> Result<(PathBuf, PathBuf), String> {
    let [source] = <[PathBuf; 1]>::try_from(files).map_err(|_| ONE_AT_A_TIME.to_string())?;
    session?;
    match workspace {
        Some(workspace) if !workspace.is_empty() => Ok((source, workspace.into())),
        _ => Err(NOT_CONNECTED.to_string()),
    }
}

/// Copy the capture into the workspace. Without the sandbox `tshark` has to be
/// on the machine already, so a missing one is reported before anything is
/// copied. The sandbox installs it after the user agrees. A disconnect or an
/// expired sign-in removes the copies that exist at that moment, so one that
/// finishes later is removed here.
async fn import(
    source: PathBuf,
    workspace: PathBuf,
    sandbox: bool,
    locate: impl Future<Output = Result<(), String>>,
    session: impl FnOnce() -> Result<(), String>,
) -> Result<CaptureRequest, String> {
    if !sandbox {
        locate.await.map_err(|error| {
            tracing::warn!("tshark not found: {error}");
            TSHARK_MISSING.to_string()
        })?;
    }
    let capture = tokio::task::spawn_blocking(move || copy_into(&source, &workspace))
        .await
        .map_err(|error| format!("The capture could not be copied: {error}"))??;
    match session() {
        Ok(()) => Ok(capture),
        Err(problem) => Err(give_up(&capture, problem)),
    }
}

fn copy_into(source: &Path, workspace: &Path) -> Result<CaptureRequest, String> {
    let name = file_name(source);
    // Opening a named pipe would wait forever, and a folder cannot be read.
    if !source.is_file() {
        return Err(format!(
            "Pick could not open \"{name}\" as a file. Add a single pcap or pcapng file."
        ));
    }
    let reader = std::fs::File::open(source)
        .map_err(|error| format!("Pick could not open \"{name}\": {error}"))?;
    let file = import_capture(reader, &name, workspace).map_err(|error| error.to_string())?;
    let path = workspace.join(&file);
    Ok(CaptureRequest { file, path })
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// What happens after the user agrees: get `tshark` ready in the sandbox, then
/// check that the copy can still be analyzed. The copy is removed on failure.
async fn make_ready(
    capture: CaptureRequest,
    sandbox: bool,
    locate: impl Future<Output = Result<(), String>>,
    session: impl FnOnce() -> Result<(), String>,
) -> Result<CaptureRequest, String> {
    let located = if sandbox { locate.await } else { Ok(()) };
    let problem = if let Err(error) = located {
        format!(
            "Pick could not install tshark in its sandbox, so nothing was analyzed. \
             Check the internet connection and add the capture again. ({error})"
        )
    } else if let Err(problem) = session().and_then(|()| {
        check_copy(&capture).map_err(|problem| format!("{problem} Add the capture again."))
    }) {
        problem
    } else {
        return Ok(capture);
    };
    Err(give_up(&capture, problem))
}

/// Go on to the chat, unless the capture was withdrawn while `tshark` was
/// installed. Someone else may have signed in by then.
fn finish_preparing(
    mut stage: Signal<CaptureStage>,
    capture: CaptureRequest,
    ready: Result<CaptureRequest, String>,
    open_chat: impl FnOnce(),
) {
    if *stage.peek() != CaptureStage::Preparing(capture) {
        return;
    }
    match ready {
        Ok(capture) => {
            stage.set(CaptureStage::Agreed(capture));
            open_chat();
        }
        Err(message) => stage.set(CaptureStage::Failed(message)),
    }
}

pub(super) fn check_copy(capture: &CaptureRequest) -> Result<(), String> {
    if capture.path.is_file() {
        Ok(())
    } else {
        Err(COPY_GONE.to_string())
    }
}

/// Remove the copy of a capture that will not be analyzed. Returns `problem`,
/// with a note when the copy could not be removed.
pub(super) fn give_up(capture: &CaptureRequest, problem: String) -> String {
    match remove_copy(capture) {
        Ok(()) => problem,
        Err(not_removed) => format!("{problem} {not_removed}"),
    }
}

fn remove_copy(capture: &CaptureRequest) -> Result<(), String> {
    // Tools can write to the workspace. Behind a link, this would be another
    // folder's file.
    let folders = Path::new(IMPORT_DIR).components().count();
    let mut folders = capture.path.ancestors().skip(1).take(folders);
    let removed = if folders.any(Path::is_symlink) {
        Err(std::io::Error::other("its folder was replaced by a link"))
    } else {
        std::fs::remove_file(&capture.path)
    };
    match removed {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(format!(
            "Pick could not remove its copy, {}: {error}. Delete it yourself if you do not \
             want it there.",
            capture.path.display()
        )),
        _ => Ok(()),
    }
}

async fn locate_tshark() -> Result<(), String> {
    // Cancelling does not stop an install. The next capture waits for it
    // instead of running the package manager a second time.
    static LOCATING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = LOCATING.lock().await;
    let platform = pentest_platform::get_platform();
    pentest_tools::external::install::locate_tool(&platform, "tshark", "wireshark-cli")
        .await
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// The notice, the progress line and the error for [`CaptureStage`]. Keep it
/// mounted: the work after "Analyze" runs in its scope. `open_chat` has to show
/// the chat page, which starts the chat and later switches to it.
#[component]
pub fn CaptureDialog(
    stage: Signal<CaptureStage>,
    status: Signal<ConnectorStatus>,
    /// The chat sign-in expired. The connection itself can still be up.
    session_expired: Signal<bool>,
    open_chat: EventHandler<()>,
) -> Element {
    let mut withdraw = move |signed_out: bool| {
        let now = stage.peek().clone();
        let capture = match now {
            CaptureStage::Confirm(capture)
            | CaptureStage::Preparing(capture)
            | CaptureStage::Agreed(capture)
            | CaptureStage::Starting(capture) => capture,
            CaptureStage::Sending(capture) if signed_out => capture,
            CaptureStage::Started(_) if signed_out => {
                stage.set(CaptureStage::Idle);
                return;
            }
            _ => return,
        };
        stage.set(match remove_copy(&capture) {
            Ok(()) => CaptureStage::Idle,
            Err(message) => CaptureStage::Failed(message),
        });
    };
    let cancel = move |_| withdraw(false);
    // Signing out must not leave a capture or its chat for whoever signs in next.
    use_effect(move || {
        let disconnected = matches!(
            *status.read(),
            ConnectorStatus::Disconnected | ConnectorStatus::Error(_)
        );
        if disconnected || session_expired() {
            withdraw(true);
        }
    });
    let analyze = move |_| {
        let CaptureStage::Confirm(capture) = stage.peek().clone() else {
            return;
        };
        stage.set(CaptureStage::Preparing(capture.clone()));
        spawn(async move {
            let sandbox = pentest_platform::is_sandbox_enabled();
            let session = || check_session(&status.peek(), *session_expired.peek());
            let ready = make_ready(capture.clone(), sandbox, locate_tshark(), session).await;
            finish_preparing(stage, capture, ready, || open_chat.call(()));
        });
    };

    let content = match stage() {
        CaptureStage::Idle => return rsx! {},
        CaptureStage::Copying => rsx! {
            div { class: "capture-progress", role: "status", "{COPYING}" }
        },
        now
        @ (CaptureStage::Preparing(_) | CaptureStage::Agreed(_) | CaptureStage::Starting(_)) => {
            rsx! {
                div { class: "capture-progress", role: "status",
                    span {
                        if matches!(now, CaptureStage::Preparing(_)) { "{PREPARING}" } else { "{WAITING}" }
                    }
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        on_click: cancel,
                        "Cancel"
                    }
                }
            }
        }
        CaptureStage::Sending(_) => rsx! {
            div { class: "capture-progress", role: "status", "{SENDING}" }
        },
        CaptureStage::Started(chat) => rsx! {
            div { class: "capture-progress", role: "status",
                span { if chat.unconfirmed.is_some() { "{UNCONFIRMED}" } else { "{STARTED}" } }
                // Easy mode has no page that shows this chat.
                Button {
                    variant: ButtonVariant::Outline,
                    size: ButtonSize::Small,
                    on_click: move |_| stage.set(CaptureStage::Idle),
                    "Dismiss"
                }
                Button {
                    variant: ButtonVariant::Primary,
                    size: ButtonSize::Small,
                    on_click: move |_| open_chat.call(()),
                    "Open chat"
                }
            }
        },
        CaptureStage::Confirm(capture) => rsx! {
            div { class: "alert-dialog-backdrop",
                div {
                    class: "alert-dialog capture-notice",
                    role: "dialog",
                    aria_modal: "true",
                    aria_label: "Analyze this capture?",
                    h2 { class: "alert-dialog-title", "Analyze {capture.file_name()}?" }
                    ul { class: "alert-dialog-description",
                        li {
                            "Pick does not upload the capture file. The packet details the agent "
                            "reads, which can include passwords, are sent to the AI model through "
                            "Strike48."
                        }
                        li {
                            "While the copy is on this machine, other people in your Strike48 "
                            "tenant who can use this Pick may be able to read it."
                        }
                        li {
                            "The chat, including those details, stays in Strike48 until you delete "
                            "it, also after the copy is removed."
                        }
                        li {
                            "Pick removes its copy when you disconnect or sign out. If you just "
                            "close Pick, it removes the copy the next time it starts while no other "
                            "Pick is running."
                        }
                    }
                    p { class: "alert-dialog-description capture-path", "Copied to {capture.file}" }
                    div { class: "alert-dialog-actions",
                        Button {
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Small,
                            on_click: cancel,
                            "Cancel"
                        }
                        Button {
                            variant: ButtonVariant::Primary,
                            size: ButtonSize::Small,
                            on_click: analyze,
                            "Analyze"
                        }
                    }
                }
            }
        },
        CaptureStage::Failed(message) => rsx! {
            div { class: "alert-dialog-backdrop",
                div { class: "alert-dialog", role: "alertdialog", aria_modal: "true",
                    h2 { class: "alert-dialog-title", "Problem with the capture" }
                    p { class: "alert-dialog-description capture-path", "{message}" }
                    div { class: "alert-dialog-actions",
                        Button {
                            variant: ButtonVariant::Primary,
                            size: ButtonSize::Small,
                            on_click: move |_| stage.set(CaptureStage::Idle),
                            "OK"
                        }
                    }
                }
            }
        },
    };
    rsx! {
        style { {include_str!("css/alert_dialog.css")} }
        style { {include_str!("css/capture.css")} }
        {content}
    }
}

/// The dashboard card that opens the file picker.
#[component]
pub fn CaptureCard(on_files: EventHandler<Vec<PathBuf>>) -> Element {
    rsx! {
        style { {include_str!("css/capture.css")} }
        div { class: "dashboard-section",
            h3 { class: "dashboard-section-title", "Packet Capture" }
            div { class: "action-grid",
                label { class: "action-card capture-card",
                    input {
                        class: "capture-input",
                        // No `accept`: the desktop picker would then refuse a
                        // capture without an extension. The import checks the
                        // content.
                        r#type: "file",
                        onchange: move |evt| on_files.call(paths(evt.files())),
                    }
                    span { class: "action-card-icon", Network { size: 24 } }
                    div { class: "action-card-content",
                        span { class: "action-card-label", "Analyze a capture" }
                        span { class: "action-card-description",
                            "Choose a pcap or pcapng file, or drop it here"
                        }
                    }
                }
            }
        }
    }
}

/// A container that takes dropped files while `active`. Without `on_files` it
/// is a plain container, which is what the browser-served UI gets: a file there
/// is on another machine.
#[component]
pub fn CaptureDropArea(
    class: String,
    active: bool,
    on_files: Option<EventHandler<Vec<PathBuf>>>,
    children: Element,
) -> Element {
    let mut dragging = use_signal(|| false);
    let Some(on_files) = on_files else {
        return rsx! {
            div { class: "{class}", {children} }
        };
    };
    rsx! {
        div {
            class: "{class}",
            // WebKitGTK sends no `dragover` until the pointer moves again, so
            // a drop right after it enters an element needs this one accepted.
            ondragenter: move |evt| evt.prevent_default(),
            ondragover: move |evt| {
                evt.prevent_default();
                if active && !*dragging.peek() {
                    dragging.set(true);
                }
            },
            ondragleave: move |_| dragging.set(false),
            ondrop: move |evt| {
                evt.prevent_default();
                dragging.set(false);
                if active {
                    on_files.call(paths(evt.files()));
                }
            },
            {children}
            if active && dragging() {
                style { {include_str!("css/capture.css")} }
                div { class: "capture-drop-hint", "Drop a pcap or pcapng file to analyze it" }
            }
        }
    }
}

fn paths(files: Vec<dioxus::html::FileData>) -> Vec<PathBuf> {
    files.iter().map(|file| file.path()).collect()
}

#[cfg(test)]
#[path = "capture_tests.rs"]
mod tests;

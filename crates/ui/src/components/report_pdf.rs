//! "Download PDF" in the report viewer.
//!
//! Pick builds the PDF itself and writes it to the Downloads folder of the
//! computer it runs on. A browser download would not work everywhere: inside
//! StrikeHub this UI runs in a webview behind a proxy.

use std::path::PathBuf;

use dioxus::prelude::*;

/// Phones have no Downloads folder Pick could write to, so there is no button.
const AVAILABLE: bool = cfg!(not(any(target_os = "android", target_os = "ios")));

/// How long an "Open" may take before its outcome no longer matters. Some
/// systems only answer once the PDF viewer is closed again.
const OPEN_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Where a download stands.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) enum PdfState {
    #[default]
    Idle,
    Working,
    Saved {
        folder: String,
        path: PathBuf,
    },
    Failed(String),
}

/// The report to turn into a PDF.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PdfSource {
    pub title: String,
    pub timestamp: String,
    pub content: String,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn make_and_save(source: &PdfSource) -> Result<PdfState, String> {
    use pentest_report_pdf::{render, save, Report};

    let pdf = render(&Report {
        title: &source.title,
        timestamp: &source.timestamp,
        content: &source.content,
    })
    .map_err(|e| e.to_string())?;
    let saved = save::save_to_downloads(&source.title, &source.timestamp, &pdf)
        .map_err(|e| e.to_string())?;
    Ok(PdfState::Saved {
        folder: saved.folder,
        path: saved.path,
    })
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn make_and_save(_source: &PdfSource) -> Result<PdfState, String> {
    Err("not available on this device".to_string())
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn open(path: &std::path::Path) -> Result<(), String> {
    pentest_report_pdf::save::open(path).map_err(|e| e.to_string())
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn open(_path: &std::path::Path) -> Result<(), String> {
    Err("not available on this device".to_string())
}

/// Build and save off the UI thread. Whatever goes wrong, including a panic,
/// ends up in front of the user.
async fn download(source: PdfSource) -> PdfState {
    let result = tokio::task::spawn_blocking(move || make_and_save(&source))
        .await
        .unwrap_or_else(|e| {
            tracing::error!("building the report PDF stopped: {e}");
            Err("something went wrong while making it".to_string())
        });
    result.unwrap_or_else(|e| {
        tracing::warn!("report PDF not saved: {e}");
        PdfState::Failed(format!("Couldn't save the PDF: {e}"))
    })
}

#[derive(Props, Clone, PartialEq)]
pub(crate) struct PdfButtonProps {
    pub state: Signal<PdfState>,
    /// `None` until the report has loaded.
    pub source: Option<PdfSource>,
    /// Fired when a download starts, so the viewer can clear its own message.
    pub on_start: EventHandler<()>,
}

#[component]
pub(crate) fn PdfButton(props: PdfButtonProps) -> Element {
    if !AVAILABLE {
        return rsx! {};
    }
    let mut state = props.state;
    let source = props.source.clone();
    let working = state() == PdfState::Working;
    rsx! {
        button {
            class: "easy-doc-pdf-btn",
            disabled: working || source.is_none(),
            onclick: move |_| {
                let Some(source) = source.clone() else { return };
                // A second click can arrive before the disabled button does.
                if *state.peek() == PdfState::Working {
                    return;
                }
                props.on_start.call(());
                state.set(PdfState::Working);
                spawn(async move {
                    let outcome = download(source).await;
                    state.set(outcome);
                });
            },
            if working { "Saving…" } else { "Download PDF" }
        }
    }
}

/// "Saved to Downloads" with Open, or what went wrong.
#[component]
pub(crate) fn PdfNotice(state: Signal<PdfState>) -> Element {
    let mut state = state;
    let (message, path, failed) = match state() {
        PdfState::Idle | PdfState::Working => return rsx! {},
        PdfState::Saved { folder, path } => (format!("Saved to {folder}"), Some(path), false),
        PdfState::Failed(message) => (message, None, true),
    };
    let full_path = path.as_ref().map(|p| p.display().to_string());
    rsx! {
        div {
            class: if failed { "easy-doc-toast-float easy-doc-notice is-error" } else { "easy-doc-toast-float easy-doc-notice" },
            role: if failed { "alert" } else { "status" },
            span { class: "easy-doc-notice-text", title: full_path, "{message}" }
            if let Some(path) = path {
                button {
                    class: "easy-doc-notice-btn",
                    onclick: move |_| {
                        let path = path.clone();
                        spawn(async move {
                            let shown = path.display().to_string();
                            let opening = tokio::task::spawn_blocking(move || open(&path));
                            if let Ok(Ok(Err(e))) = tokio::time::timeout(OPEN_WAIT, opening).await {
                                tracing::warn!("could not open the report PDF: {e}");
                                state.set(PdfState::Failed(format!(
                                    "Couldn't open the PDF. It is saved at {shown}"
                                )));
                            }
                        });
                    },
                    "Open"
                }
            }
            button {
                class: "easy-doc-notice-btn",
                "aria-label": "Dismiss",
                onclick: move |_| state.set(PdfState::Idle),
                "✕"
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[component]
    fn Shown(state: PdfState, loaded: bool) -> Element {
        let state = use_signal(|| state);
        let source = loaded.then(|| PdfSource {
            title: "Report".into(),
            timestamp: String::new(),
            content: "# Hi".into(),
        });
        rsx! {
            PdfButton { state, source, on_start: |_| {} }
            PdfNotice { state }
        }
    }

    fn html(state: PdfState, loaded: bool) -> String {
        let mut dom = VirtualDom::new_with_props(Shown, ShownProps { state, loaded });
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn the_button_waits_for_the_report() {
        let waiting = html(PdfState::Idle, false);
        assert!(
            waiting.contains("Download PDF") && waiting.contains("disabled"),
            "{waiting}"
        );
        let ready = html(PdfState::Idle, true);
        assert!(
            ready.contains("Download PDF") && !ready.contains("disabled"),
            "{ready}"
        );
        let working = html(PdfState::Working, true);
        assert!(
            working.contains("Saving…") && working.contains("disabled"),
            "{working}"
        );
    }

    #[test]
    fn a_saved_pdf_says_where_and_can_be_opened() {
        let saved = html(
            PdfState::Saved {
                folder: "Downloads".into(),
                path: "/home/user/Downloads/Pick - Report.pdf".into(),
            },
            true,
        );
        assert!(
            saved.contains("Saved to Downloads") && saved.contains(">Open<"),
            "{saved}"
        );
        assert!(
            saved.contains("/home/user/Downloads/Pick - Report.pdf"),
            "{saved}"
        );
    }

    #[test]
    fn a_failure_is_shown_and_offers_nothing_to_open() {
        let failed = html(
            PdfState::Failed("Couldn't save the PDF: disk full".into()),
            true,
        );
        assert!(
            failed.contains("disk full") && failed.contains("alert"),
            "{failed}"
        );
        assert!(!failed.contains(">Open<"), "{failed}");
    }

    #[tokio::test]
    async fn an_empty_report_ends_in_a_message() {
        let outcome = download(PdfSource {
            title: "Report".into(),
            timestamp: String::new(),
            content: "---\nhosts: 1\n---\n".into(),
        })
        .await;
        assert_eq!(
            outcome,
            PdfState::Failed("Couldn't save the PDF: the report is empty".into())
        );
    }
}

//! Tells the user about files Pick should have deleted but could not (pick#693)

use super::toast::{toast_css, Toast, ToastContainer, ToastVariant};
use dioxus::prelude::*;
use pentest_core::capture_cleanup::{NotRemoved, Running};
use pentest_core::terminal::TerminalLine;

/// Write each file to the Logs page and return the text for the notice, or
/// `None` when everything was removed.
fn report_not_removed(not_removed: &[NotRemoved]) -> Option<String> {
    if not_removed.is_empty() {
        return None;
    }
    let mut text = String::new();
    for item in not_removed {
        pentest_core::ui_log::emit(TerminalLine::error(item.to_string()));
        text.push_str(&format!("{item}. "));
    }
    text.push_str("Delete it yourself if you do not want to keep it.");
    Some(text)
}

/// The notice for the start of the app: what is left over, and whether Pick
/// could look for leftovers at all.
pub fn report_start(running: &std::io::Result<Running>, left: &[NotRemoved]) -> Option<String> {
    let mut text = report_not_removed(left);
    if let Err(error) = running {
        let failed = format!(
            "Pick could not check {} for captures left from an earlier run: {error}.",
            pentest_core::workspace::workspace_root().display()
        );
        pentest_core::ui_log::emit(TerminalLine::error(failed.clone()));
        text = Some(join(text, &failed));
    }
    text
}

/// Report what is left, after any earlier notice the user has not closed.
pub fn add_not_removed(mut notice: Signal<Option<String>>, not_removed: &[NotRemoved]) {
    if let Some(text) = report_not_removed(not_removed) {
        let earlier = notice.peek().clone();
        notice.set(Some(join(earlier, &text)));
    }
}

fn join(earlier: Option<String>, text: &str) -> String {
    match earlier {
        Some(earlier) => format!("{earlier} {text}"),
        None => text.to_string(),
    }
}

/// Stays until the user clicks it, because the sign-in screen has no Logs page
/// to find the location in again.
#[component]
pub fn NotRemovedNotice(message: Signal<Option<String>>) -> Element {
    let Some(text) = message() else {
        return rsx! {};
    };
    rsx! {
        // The desktop and web apps do not load the toast styles.
        style { {toast_css()} }
        ToastContainer {
            div { role: "alert", style: "overflow-wrap: anywhere;",
                Toast {
                    message: text,
                    variant: ToastVariant::Error,
                    on_dismiss: move |_| message.set(None),
                    auto_dismiss_ms: None,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn not_removed() -> Vec<NotRemoved> {
        vec![NotRemoved {
            path: PathBuf::from("/data/workspaces/pick/captures/imported/a.pcap"),
            source: std::io::Error::other("file is in use"),
        }]
    }

    #[component]
    fn Harness(failed: bool) -> Element {
        let message = use_signal(|| {
            let items = if failed { not_removed() } else { Vec::new() };
            report_not_removed(&items)
        });
        rsx! {
            NotRemovedNotice { message }
        }
    }

    fn render(failed: bool) -> String {
        let mut dom = VirtualDom::new_with_props(Harness, HarnessProps { failed });
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn notice_shows_where_the_file_is() {
        let html = render(true);
        assert!(html.contains("captures"), "{html}");
        assert!(html.contains("a.pcap"), "{html}");
        assert!(html.contains("file is in use"), "{html}");
    }

    #[test]
    fn notice_is_absent_when_everything_was_removed() {
        let html = render(false);
        assert!(!html.contains("alert"), "{html}");
    }

    #[test]
    fn report_writes_the_location_to_the_logs_page() {
        report_not_removed(&[NotRemoved {
            path: PathBuf::from("/data/only-in-the-log-test.pcap"),
            source: std::io::Error::other("file is in use"),
        }]);
        let (lines, _) = pentest_core::ui_log::global().since(0);
        assert!(lines
            .iter()
            .any(|line| line.message.contains("only-in-the-log-test.pcap")));
    }

    #[test]
    fn start_reports_that_pick_could_not_look_for_leftovers() {
        let failed = Err(std::io::Error::other("no locks here"));
        let text = report_start(&failed, &[]).unwrap();
        assert!(text.contains("no locks here"), "{text}");

        let text = report_start(&failed, &not_removed()).unwrap();
        assert!(text.contains("a.pcap"), "{text}");
        assert!(text.contains("no locks here"), "{text}");
    }

    #[test]
    fn a_later_failure_is_added_to_the_open_notice() {
        #[component]
        fn Twice() -> Element {
            let notice = use_signal(|| Some("first failure".to_string()));
            use_hook(|| add_not_removed(notice, &not_removed()));
            rsx! {
                NotRemovedNotice { message: notice }
            }
        }
        let mut dom = VirtualDom::new(Twice);
        dom.rebuild_in_place();
        let html = dioxus_ssr::render(&dom);
        assert!(html.contains("first failure"), "{html}");
        assert!(html.contains("a.pcap"), "{html}");
    }
}

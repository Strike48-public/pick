use super::*;

const PCAP: &[u8] = b"\xd4\xc3\xb2\xa1the rest of the capture";

fn capture_file(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, PCAP).unwrap();
    path
}

fn request(file: &str, path: impl Into<PathBuf>) -> CaptureRequest {
    CaptureRequest {
        file: file.to_string(),
        path: path.into(),
    }
}

fn imports(workspace: &Path) -> usize {
    std::fs::read_dir(workspace.join("captures/imported")).map_or(0, |entries| entries.count())
}

async fn found() -> Result<(), String> {
    Ok(())
}

async fn not_found() -> Result<(), String> {
    Err("no tshark here".to_string())
}

fn check(files: &[&str], status: ConnectorStatus) -> Result<(PathBuf, PathBuf), String> {
    let files = files.iter().map(PathBuf::from).collect();
    let session = check_session(&status, false);
    check_files(files, session, Some("/workspace".to_string()))
}

#[test]
fn several_files_are_refused() {
    assert_eq!(
        check(&["a.pcap", "b.pcap"], ConnectorStatus::Registered),
        Err(ONE_AT_A_TIME.to_string())
    );
}

#[test]
fn one_file_is_taken_when_connected() {
    assert_eq!(
        check(&["a.pcap"], ConnectorStatus::Registered),
        Ok(("a.pcap".into(), "/workspace".into()))
    );
}

#[test]
fn a_file_is_refused_while_not_connected() {
    let refused = Err(NOT_CONNECTED.to_string());
    assert_eq!(
        check(&["a.pcap"], ConnectorStatus::Disconnected),
        refused.clone()
    );
    assert_eq!(
        check(&["a.pcap"], ConnectorStatus::Reconnecting),
        refused.clone()
    );
    let no_workspace = check_files(vec!["a.pcap".into()], Ok(()), None);
    assert_eq!(no_workspace, refused);
}

#[test]
fn an_expired_sign_in_is_not_called_a_lost_connection() {
    let expired = check_session(&ConnectorStatus::Registered, true);
    assert_eq!(expired, Err(SIGN_IN_EXPIRED.to_string()));
    let disconnected = check_session(&ConnectorStatus::Disconnected, true);
    assert_eq!(disconnected, Err(NOT_CONNECTED.to_string()));
}

#[tokio::test]
async fn import_copies_the_capture_and_keeps_the_original() {
    let (from, workspace) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let source = capture_file(from.path(), "office.pcap");
    let capture = import(
        source.clone(),
        workspace.path().into(),
        false,
        found(),
        || Ok(()),
    )
    .await
    .unwrap();
    assert!(capture.file.starts_with("captures/imported/office-"));
    assert_eq!(capture.path, workspace.path().join(&capture.file));
    assert_eq!(std::fs::read(&capture.path).unwrap(), PCAP);
    assert_eq!(std::fs::read(&source).unwrap(), PCAP);

    let again = import(source, workspace.path().into(), false, found(), || Ok(()))
        .await
        .unwrap();
    assert_ne!(again, capture);
}

#[tokio::test]
async fn import_without_the_sandbox_needs_tshark_and_copies_nothing() {
    let (from, workspace) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let source = capture_file(from.path(), "office.pcap");
    let refused = import(
        source.clone(),
        workspace.path().into(),
        false,
        not_found(),
        || Ok(()),
    )
    .await;
    assert_eq!(refused, Err(TSHARK_MISSING.to_string()));
    assert_eq!(imports(workspace.path()), 0);

    // The sandbox installs it later, so it is not looked for yet.
    let taken = import(
        source,
        workspace.path().into(),
        true,
        not_found(),
        || Ok(()),
    )
    .await;
    assert!(taken.is_ok(), "{taken:?}");
}

#[tokio::test]
async fn a_copy_that_finishes_after_the_session_ended_is_removed() {
    let (from, workspace) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let source = capture_file(from.path(), "office.pcap");
    let refused = import(
        source.clone(),
        workspace.path().into(),
        false,
        found(),
        || Err(SIGN_IN_EXPIRED.to_string()),
    )
    .await;
    assert_eq!(refused, Err(SIGN_IN_EXPIRED.to_string()));
    assert_eq!(imports(workspace.path()), 0);
    assert!(source.exists());
}

#[tokio::test]
async fn a_capture_without_an_extension_is_taken() {
    let (from, workspace) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let source = capture_file(from.path(), "office");
    let taken = import(source, workspace.path().into(), false, found(), || Ok(())).await;
    assert!(taken.is_ok(), "{taken:?}");
}

#[tokio::test]
async fn import_names_the_accepted_formats_for_another_kind_of_file() {
    let (from, workspace) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let text = from.path().join("notes.pcap");
    std::fs::write(&text, "these are notes").unwrap();
    for source in [text, from.path().to_path_buf()] {
        let error = import(source, workspace.path().into(), false, found(), || Ok(()))
            .await
            .unwrap_err();
        assert!(
            error.contains("pcap") && error.contains("pcapng"),
            "{error}"
        );
    }
    assert_eq!(imports(workspace.path()), 0);
}

#[tokio::test]
async fn import_states_the_size_limit() {
    let (from, workspace) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let source = capture_file(from.path(), "big.pcap");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&source)
        .unwrap();
    // Sparse, so it takes no disk space.
    file.set_len(pentest_core::capture_import::MAX_CAPTURE_BYTES + 1)
        .unwrap();
    let error = import(source, workspace.path().into(), false, found(), || Ok(()))
        .await
        .unwrap_err();
    assert!(error.contains("200 MB"), "{error}");
    assert!(error.contains("smaller part"), "{error}");
    assert_eq!(imports(workspace.path()), 0);
}

#[tokio::test]
async fn import_reports_a_failed_copy() {
    let from = tempfile::tempdir().unwrap();
    let source = capture_file(from.path(), "office.pcap");
    // A file where the workspace should be makes every write fail.
    let error = import(source.clone(), source, false, found(), || Ok(()))
        .await
        .unwrap_err();
    assert!(!error.is_empty());
    assert_ne!(error, TSHARK_MISSING);
}

#[test]
fn a_copied_capture_waits_for_the_user_to_agree() {
    let capture = request("office.pcap", "/workspace/office.pcap");
    let asked = CaptureStage::Confirm(capture.clone());
    assert_eq!(after_import(Ok(capture)), asked);
    let failed = CaptureStage::Failed("disk is full".to_string());
    assert_eq!(after_import(Err("disk is full".to_string())), failed);
}

fn copied(workspace: &Path) -> CaptureRequest {
    let path = capture_file(workspace, "copy.pcap");
    request("copy.pcap", path)
}

#[tokio::test]
async fn an_agreed_capture_is_handed_over_and_kept() {
    let workspace = tempfile::tempdir().unwrap();
    let capture = copied(workspace.path());
    let ready = make_ready(capture.clone(), true, found(), || Ok(())).await;
    assert_eq!(ready, Ok(capture.clone()));
    assert!(capture.path.exists());
}

#[tokio::test]
async fn a_failed_install_or_ended_session_removes_the_copy() {
    let workspace = tempfile::tempdir().unwrap();
    let capture = copied(workspace.path());
    let error = make_ready(capture.clone(), true, not_found(), || Ok(()))
        .await
        .unwrap_err();
    assert!(error.contains("no tshark here"), "{error}");
    assert!(!capture.path.exists());

    let capture = copied(workspace.path());
    let ended = || Err(SIGN_IN_EXPIRED.to_string());
    let refused = make_ready(capture.clone(), true, found(), ended).await;
    assert_eq!(refused, Err(SIGN_IN_EXPIRED.to_string()));
    assert!(!capture.path.exists());
}

#[tokio::test]
async fn a_copy_that_is_gone_is_not_handed_over() {
    let workspace = tempfile::tempdir().unwrap();
    let capture = copied(workspace.path());
    std::fs::remove_file(&capture.path).unwrap();
    let refused = make_ready(capture, true, found(), || Ok(())).await;
    assert_eq!(refused, Err(format!("{COPY_GONE} Add the capture again.")));
}

/// A capture whose copy Pick refuses to remove: its folder is a link to
/// `elsewhere`.
#[cfg(unix)]
fn behind_a_link(workspace: &Path, elsewhere: &Path) -> CaptureRequest {
    std::fs::create_dir(workspace.join("captures")).unwrap();
    let folder = workspace.join(IMPORT_DIR);
    std::os::unix::fs::symlink(elsewhere, &folder).unwrap();
    request("office.pcap", folder.join("office.pcap"))
}

#[cfg(unix)]
#[test]
fn a_folder_that_became_a_link_keeps_its_files() {
    let (workspace, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let not_the_copy = capture_file(elsewhere.path(), "office.pcap");
    let capture = behind_a_link(workspace.path(), elsewhere.path());
    let problem = remove_copy(&capture).unwrap_err();
    assert!(problem.contains("replaced by a link"), "{problem}");
    assert!(not_the_copy.exists());
}

// ---- components ----

use std::cell::RefCell;
use std::rc::Rc;

use dioxus::dioxus_core::{ElementId, Mutation, Mutations};
use dioxus::html::{
    set_event_converter, PlatformEventData, SerializedDragData, SerializedHtmlEventConverter,
    SerializedMouseData,
};

/// The elements that listen for `event`, in the order they were created.
fn listeners(mutations: &Mutations, event: &str) -> Vec<ElementId> {
    mutations
        .edits
        .iter()
        .filter_map(|edit| match edit {
            Mutation::NewEventListener { name, id } if name == event => Some(*id),
            _ => None,
        })
        .collect()
}

/// Returns whether the page took the event over from the browser.
fn fire(dom: &VirtualDom, name: &str, id: ElementId, data: Box<dyn std::any::Any>) -> bool {
    set_event_converter(Box::new(SerializedHtmlEventConverter));
    let data: Rc<dyn std::any::Any> = Rc::new(PlatformEventData::new(data));
    let event = Event::new(data, true);
    dom.runtime().handle_event(name, event.clone(), id);
    !event.default_action_enabled()
}

type Seen<T> = Rc<RefCell<Vec<T>>>;

#[derive(Props, Clone)]
struct DialogHarnessProps {
    start: CaptureStage,
    agreed: Seen<()>,
    signals: Seen<DialogSignals>,
}

type DialogSignals = (Signal<CaptureStage>, Signal<ConnectorStatus>, Signal<bool>);

impl PartialEq for DialogHarnessProps {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

#[allow(non_snake_case)]
fn DialogHarness(props: DialogHarnessProps) -> Element {
    let stage = use_signal(|| props.start.clone());
    let status = use_signal(|| ConnectorStatus::Registered);
    let session_expired = use_signal(|| false);
    use_hook(|| {
        let signals = (stage, status, session_expired);
        props.signals.borrow_mut().push(signals)
    });
    let agreed = props.agreed.clone();
    rsx! {
        CaptureDialog {
            stage,
            status,
            session_expired,
            open_chat: move |_| agreed.borrow_mut().push(()),
        }
    }
}

// Dioxus creates the listeners of the last button first.
const ANALYZE: usize = 0;
const CANCEL: usize = 1;

struct Dialog {
    dom: VirtualDom,
    buttons: Vec<ElementId>,
    agreed: Seen<()>,
    stage: Signal<CaptureStage>,
    status: Signal<ConnectorStatus>,
    session_expired: Signal<bool>,
}

impl Dialog {
    fn new(start: CaptureStage) -> Self {
        let agreed = Seen::default();
        let signals: Seen<DialogSignals> = Seen::default();
        let mut dom = VirtualDom::new_with_props(
            DialogHarness,
            DialogHarnessProps {
                start,
                agreed: agreed.clone(),
                signals: signals.clone(),
            },
        );
        let buttons = listeners(&dom.rebuild_to_vec(), "click");
        let (stage, status, session_expired) = signals.borrow()[0];
        Self {
            dom,
            buttons,
            agreed,
            stage,
            status,
            session_expired,
        }
    }

    fn html(&self) -> String {
        dioxus_ssr::render(&self.dom)
    }

    fn stage(&self) -> CaptureStage {
        self.dom.in_runtime(|| self.stage.peek().clone())
    }

    fn click(&self, button: usize) {
        let data = Box::new(SerializedMouseData::default());
        fire(&self.dom, "click", self.buttons[button], data);
    }

    /// Run the effects that a changed connection status triggers.
    async fn set_status(&mut self, to: ConnectorStatus) {
        let mut status = self.status;
        self.dom.in_runtime(|| status.set(to));
        self.run_effects().await;
    }

    async fn expire_session(&mut self) {
        let mut session_expired = self.session_expired;
        self.dom.in_runtime(|| session_expired.set(true));
        self.run_effects().await;
    }

    async fn run_effects(&mut self) {
        let wait = std::time::Duration::from_millis(50);
        let _ = tokio::time::timeout(wait, async {
            loop {
                self.dom.wait_for_work().await;
                self.dom.render_immediate_to_vec();
            }
        })
        .await;
    }
}

#[test]
fn cancel_removes_the_copy_and_hands_nothing_over() {
    let workspace = tempfile::tempdir().unwrap();
    let capture = copied(workspace.path());
    let dialog = Dialog::new(CaptureStage::Confirm(capture.clone()));
    assert_eq!(dialog.buttons.len(), 2);
    dialog.click(CANCEL);
    assert!(!capture.path.exists());
    assert_eq!(dialog.stage(), CaptureStage::Idle);
    assert!(dialog.agreed.borrow().is_empty());
}

#[test]
fn a_waiting_capture_is_shown_and_can_be_cancelled() {
    let workspace = tempfile::tempdir().unwrap();
    for (start, line) in [
        (
            CaptureStage::Preparing as fn(CaptureRequest) -> CaptureStage,
            PREPARING,
        ),
        (CaptureStage::Agreed, WAITING),
        (CaptureStage::Starting, WAITING),
    ] {
        let capture = copied(workspace.path());
        let dialog = Dialog::new(start(capture.clone()));
        assert!(dialog.html().contains(line), "{}", dialog.html());
        dialog.click(0);
        assert!(!capture.path.exists());
        assert_eq!(dialog.stage(), CaptureStage::Idle);
    }
}

#[test]
fn a_capture_cannot_be_cancelled_once_its_message_is_on_the_way() {
    let workspace = tempfile::tempdir().unwrap();
    let dialog = Dialog::new(CaptureStage::Sending(copied(workspace.path())));
    assert!(dialog.html().contains(SENDING), "{}", dialog.html());
    assert!(dialog.buttons.is_empty());
}

fn started() -> CaptureStage {
    CaptureStage::Started(CaptureChat {
        agent: AgentInfo {
            id: "agent".to_string(),
            name: "pick-capture".to_string(),
            description: None,
            greeting: None,
        },
        conversation_id: "conversation".to_string(),
        unconfirmed: None,
    })
}

#[test]
fn a_started_chat_can_be_opened_from_another_page() {
    let dialog = Dialog::new(started());
    assert!(dialog.html().contains(STARTED), "{}", dialog.html());
    dialog.click(0);
    assert_eq!(dialog.agreed.borrow().len(), 1);
}

#[test]
fn a_start_that_was_not_confirmed_is_not_called_a_failure() {
    let CaptureStage::Started(chat) = started() else {
        unreachable!()
    };
    let dialog = Dialog::new(CaptureStage::Started(CaptureChat {
        unconfirmed: Some("no answer".to_string()),
        ..chat
    }));
    let html = dialog.html();
    assert!(html.contains("may be running"), "{html}");
    assert!(!html.contains("not analyzed"), "{html}");
    assert!(!html.contains(STARTED), "{html}");
}

#[test]
fn a_started_chat_can_be_dismissed() {
    let dialog = Dialog::new(started());
    dialog.click(1);
    assert_eq!(dialog.stage(), CaptureStage::Idle);
    assert!(dialog.agreed.borrow().is_empty());
}

#[tokio::test]
async fn disconnecting_forgets_a_started_chat() {
    let mut dialog = Dialog::new(started());
    dialog.set_status(ConnectorStatus::Disconnected).await;
    assert_eq!(dialog.stage(), CaptureStage::Idle);
}

#[tokio::test]
async fn a_disconnect_or_an_expired_session_drops_a_capture_that_waits() {
    let workspace = tempfile::tempdir().unwrap();
    for start in [
        CaptureStage::Confirm,
        CaptureStage::Preparing,
        CaptureStage::Agreed,
        CaptureStage::Starting,
        CaptureStage::Sending,
    ] {
        let capture = copied(workspace.path());
        let mut dialog = Dialog::new(start(capture.clone()));
        dialog.expire_session().await;
        assert_eq!(dialog.stage(), CaptureStage::Idle);
        assert!(!capture.path.exists());

        let capture = copied(workspace.path());
        let mut dialog = Dialog::new(start(capture.clone()));
        dialog.set_status(ConnectorStatus::Reconnecting).await;
        assert_eq!(dialog.stage(), start(capture.clone()));
        dialog.set_status(ConnectorStatus::Disconnected).await;
        assert_eq!(dialog.stage(), CaptureStage::Idle);
        assert!(!capture.path.exists());
    }
}

// The message may have gone out by then.
#[cfg(unix)]
#[tokio::test]
async fn a_copy_left_behind_while_sending_is_not_called_unanalyzed() {
    let (workspace, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let capture = behind_a_link(workspace.path(), elsewhere.path());
    let mut dialog = Dialog::new(CaptureStage::Sending(capture));
    dialog.expire_session().await;
    let html = dialog.html();
    assert!(html.contains("could not remove its copy"), "{html}");
    assert!(!html.to_lowercase().contains("not analyzed"), "{html}");
}

#[test]
fn a_capture_goes_on_after_the_install_unless_it_was_withdrawn() {
    let capture = request("a.pcap", "/workspace/a.pcap");
    let other = request("b.pcap", "/workspace/b.pcap");
    let preparing = CaptureStage::Preparing(capture.clone());
    let failed = Err("no tshark".to_string());
    for (start, ready, end, opened) in [
        (
            preparing.clone(),
            Ok(capture.clone()),
            CaptureStage::Agreed(capture.clone()),
            1,
        ),
        (
            preparing,
            failed.clone(),
            CaptureStage::Failed("no tshark".to_string()),
            0,
        ),
        (
            CaptureStage::Idle,
            Ok(capture.clone()),
            CaptureStage::Idle,
            0,
        ),
        (
            CaptureStage::Preparing(other.clone()),
            failed,
            CaptureStage::Preparing(other),
            0,
        ),
    ] {
        let dialog = Dialog::new(start);
        let chats = std::cell::Cell::new(0);
        dialog.dom.in_runtime(|| {
            finish_preparing(dialog.stage, capture.clone(), ready, || {
                chats.set(chats.get() + 1)
            })
        });
        assert_eq!(dialog.stage(), end);
        assert_eq!(chats.get(), opened);
    }
}

// The work after the click is not run here: with the sandbox on it would
// install tshark. `make_ready` has its own tests.
#[test]
fn analyze_keeps_the_copy_and_starts_the_work() {
    let workspace = tempfile::tempdir().unwrap();
    let capture = copied(workspace.path());
    let dialog = Dialog::new(CaptureStage::Confirm(capture.clone()));
    dialog.click(ANALYZE);
    assert!(capture.path.exists());
    assert_eq!(dialog.stage(), CaptureStage::Preparing(capture));
}

#[test]
fn the_notice_makes_all_four_statements_and_sends_nothing() {
    let workspace = tempfile::tempdir().unwrap();
    let dialog = Dialog::new(CaptureStage::Confirm(copied(workspace.path())));
    let html = dialog.html();
    for statement in [
        "Analyze copy.pcap?",
        "does not upload the capture file",
        "which can include passwords, are sent to the AI model through Strike48",
        "other people in your Strike48 tenant who can use this Pick may be able to read it",
        "stays in Strike48 until you delete it, also after the copy is removed",
        "removes its copy when you disconnect or sign out",
        "the next time it starts while no other Pick is running",
    ] {
        assert!(html.contains(statement), "missing {statement:?} in {html}");
    }
    assert!(dialog.agreed.borrow().is_empty());
}

#[test]
fn progress_and_errors_are_shown_and_idle_shows_nothing() {
    assert!(Dialog::new(CaptureStage::Copying).html().contains(COPYING));
    let capture = request("a.pcap", "/workspace/a.pcap");
    assert!(Dialog::new(CaptureStage::Preparing(capture))
        .html()
        .contains("can take a few minutes"));
    assert!(Dialog::new(CaptureStage::Failed("disk is full".into()))
        .html()
        .contains("disk is full"));
    let idle = Dialog::new(CaptureStage::Idle).html();
    assert!(!idle.contains("alert-dialog") && !idle.contains("capture-progress"));
}

#[component]
fn PageHarness(capture: bool) -> Element {
    let on_files = use_callback(|_: Vec<PathBuf>| {});
    let on_files = capture.then_some(on_files);
    rsx! {
        CaptureDropArea { class: "tab-content", active: true, on_files,
            crate::components::Dashboard {
                host: "",
                on_open_chat: |_| {},
                on_open_shell: |_| {},
                recent_lines: Vec::new(),
                on_capture_files: on_files,
            }
        }
    }
}

fn page(capture: bool) -> String {
    let mut dom = VirtualDom::new_with_props(PageHarness, PageHarnessProps { capture });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_card_is_on_the_desktop_dashboard_only() {
    let desktop = page(true);
    assert!(desktop.contains("Analyze a capture"), "{desktop}");
    assert!(desktop.contains(r#"type="file""#), "{desktop}");
    // It would stop the picker from taking a capture without an extension.
    assert!(!desktop.contains("accept="), "{desktop}");

    let browser = page(false);
    assert!(browser.contains("Safety Check"), "{browser}");
    assert!(!browser.contains("Analyze a capture"), "{browser}");
    assert!(!browser.contains(r#"type="file""#), "{browser}");
}

#[derive(Props, Clone)]
struct DropHarnessProps {
    active: bool,
    dropped: Seen<Vec<PathBuf>>,
}

impl PartialEq for DropHarnessProps {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

#[allow(non_snake_case)]
fn DropHarness(props: DropHarnessProps) -> Element {
    let dropped = props.dropped.clone();
    let on_files = use_callback(move |files| dropped.borrow_mut().push(files));
    rsx! {
        CaptureDropArea { class: "tab-content", active: props.active, on_files: Some(on_files), "page" }
    }
}

fn drag_data(files: &[&str]) -> Box<SerializedDragData> {
    let files: Vec<_> = files
        .iter()
        .map(|path| {
            serde_json::json!({
                "path": path, "size": 1, "last_modified": 0,
                "content_type": null, "contents": null,
            })
        })
        .collect();
    let data = serde_json::json!({
        "mouse": SerializedMouseData::default(),
        "data_transfer": {
            "items": [], "files": files, "effect_allowed": "all", "drop_effect": "copy",
        },
    });
    Box::new(serde_json::from_value(data).unwrap())
}

/// Drag over the area and drop. Returns the page during the drag and what the
/// handler got.
fn drop_on_area(active: bool, files: &[&str]) -> (String, Vec<Vec<PathBuf>>) {
    let dropped = Seen::default();
    let props = DropHarnessProps {
        active,
        dropped: dropped.clone(),
    };
    let mut dom = VirtualDom::new_with_props(DropHarness, props);
    let mutations = dom.rebuild_to_vec();
    let area = listeners(&mutations, "drop")[0];
    fire(&dom, "dragover", area, drag_data(files));
    dom.render_immediate_to_vec();
    let during = dioxus_ssr::render(&dom);
    fire(&dom, "drop", area, drag_data(files));
    let dropped = dropped.borrow().clone();
    (during, dropped)
}

#[test]
fn a_drop_hands_every_file_over_only_while_active() {
    let (during, dropped) = drop_on_area(true, &["/a/one.pcap", "/a/two.pcap"]);
    assert!(during.contains("Drop a pcap or pcapng file"), "{during}");
    assert_eq!(
        dropped,
        [["/a/one.pcap", "/a/two.pcap"].map(PathBuf::from).to_vec()]
    );

    let (during, dropped) = drop_on_area(false, &["/a/one.pcap"]);
    assert!(!during.contains("Drop a pcap"), "{during}");
    assert!(dropped.is_empty());
}

#[test]
fn a_drag_is_accepted_as_soon_as_it_enters_an_element() {
    let props = DropHarnessProps {
        active: true,
        dropped: Seen::default(),
    };
    let mut dom = VirtualDom::new_with_props(DropHarness, props);
    let mutations = dom.rebuild_to_vec();
    for event in ["dragenter", "dragover"] {
        let area = listeners(&mutations, event);
        assert_eq!(area.len(), 1, "no {event} listener");
        assert!(fire(&dom, event, area[0], drag_data(&["/a/one.pcap"])));
    }
}

#[component]
fn AddHarness(
    files: Vec<PathBuf>,
    start: CaptureStage,
    status: ConnectorStatus,
    expired: bool,
) -> Element {
    let stage = use_signal(|| start.clone());
    let status = use_signal(|| status.clone());
    let expired = use_signal(|| expired);
    use_hook(|| {
        add_capture(
            stage,
            files.clone(),
            status,
            expired,
            Some("/workspace".into()),
        )
    });
    rsx! { "{stage:?}" }
}

/// The stage right after `add_capture`, before its copy task runs.
fn stage_after_adding(
    files: &[&str],
    start: CaptureStage,
    status: ConnectorStatus,
    expired: bool,
) -> String {
    let files = files.iter().map(PathBuf::from).collect();
    let props = AddHarnessProps {
        files,
        start,
        status,
        expired,
    };
    let mut dom = VirtualDom::new_with_props(AddHarness, props);
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn adding_starts_a_copy_or_says_why_not() {
    let add = |files: &[&str], status| stage_after_adding(files, CaptureStage::Idle, status, false);
    assert!(add(&["a.pcap"], ConnectorStatus::Registered).contains("Copying"));
    assert!(add(&["a", "b"], ConnectorStatus::Registered).contains(ONE_AT_A_TIME));
    assert!(add(&["a.pcap"], ConnectorStatus::Disconnected).contains(NOT_CONNECTED));
    let idle = CaptureStage::Idle;
    let expired = stage_after_adding(&["a.pcap"], idle, ConnectorStatus::Registered, true);
    assert!(expired.contains("sign-in expired"), "{expired}");
    // Closing the picker without a choice.
    assert_eq!(add(&[], ConnectorStatus::Registered), "Idle");
}

#[test]
fn a_second_capture_does_not_replace_one_that_waits() {
    let first = request("first.pcap", "/workspace/first.pcap");
    let waiting = CaptureStage::Agreed(first);
    let after = stage_after_adding(&["b.pcap"], waiting, ConnectorStatus::Registered, false);
    assert!(after.contains("first.pcap"), "{after}");
}

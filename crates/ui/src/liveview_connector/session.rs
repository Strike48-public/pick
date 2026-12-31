//! One connection of the app: its connector, and the way to end it.

use super::LiveViewConnector;
use pentest_core::capture_cleanup::NotRemoved;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, RwLock};

/// How long a connection may take to end by itself once it was asked to.
const STOP_GRACE: Duration = Duration::from_secs(5);

/// A connector together with the flag that ends its run.
///
/// The run holds the connector's write lock until it ends, so anything that
/// waits for the lock before setting the flag waits forever.
#[derive(Clone)]
pub struct ConnectorSession {
    connector: Arc<RwLock<LiveViewConnector>>,
    /// Names the workspace folder.
    instance_id: String,
    stop: Arc<AtomicBool>,
    /// The workspace goes too, not just the run.
    closing: Arc<AtomicBool>,
    closed: Arc<Mutex<bool>>,
}

impl ConnectorSession {
    pub fn new(connector: LiveViewConnector) -> Self {
        Self {
            instance_id: connector.config.instance_id.clone(),
            stop: connector.shutdown.clone(),
            closing: Arc::new(AtomicBool::new(false)),
            connector: Arc::new(RwLock::new(connector)),
            closed: Arc::new(Mutex::new(false)),
        }
    }

    /// Mark the connection as ended by the user, without waiting for it.
    /// [`Self::close`] does the work.
    pub fn request_close(&self) {
        self.closing.store(true, Ordering::SeqCst);
        self.stop.store(true, Ordering::SeqCst);
    }

    /// True once this connection was ended or replaced. What it still reports
    /// is then out of date.
    pub fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// The flag behind [`Self::is_stopped`], for a task that must not keep the
    /// connector itself alive.
    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        self.stop.clone()
    }

    /// See [`LiveViewConnector::start_liveview_server`].
    #[cfg(feature = "shell-ws")]
    pub async fn start_liveview_server(&self, extra_routes: axum::Router) -> Result<(), String> {
        let mut connector = self.connector.write().await;
        connector.start_liveview_server(extra_routes).await
    }

    /// Connect and stay connected until the run fails or is asked to stop.
    pub async fn run(&self) -> Result<(), String> {
        let mut connector = self.connector.write().await;
        run_until_stopped(connector.connect_and_run(), &self.stop, STOP_GRACE).await
    }

    /// End the run, remove the workspace and return what could not be removed.
    ///
    /// The workspace is removed once, however many callers there are, and all
    /// of them wait for it: the next connection to the same host uses the same
    /// folder.
    #[must_use = "the user has to be told about a file that was left behind"]
    pub async fn close(&self) -> Vec<NotRemoved> {
        self.request_close();
        let mut closed = self.closed.lock().await;
        if *closed {
            return Vec::new();
        }
        let connector = self.connector.read().await;
        connector.stop_liveview_server().await;
        let not_removed = connector.shutdown();
        *closed = true;
        not_removed
    }

    /// End this connection because the connection `next_instance_id` replaces
    /// it, and return what could not be removed.
    ///
    /// The same id means the same folder. The user did not disconnect then, for
    /// example when only the sign-in had expired, so the files stay, and the
    /// next connection removes them when it is closed.
    #[must_use = "the user has to be told about a file that was left behind"]
    pub async fn make_way_for(&self, next_instance_id: &str) -> Vec<NotRemoved> {
        if self.closing.load(Ordering::SeqCst) || self.instance_id != next_instance_id {
            return self.close().await;
        }
        self.stop.store(true, Ordering::SeqCst);
        self.connector.read().await.stop_liveview_server().await;
        Vec::new()
    }
}

/// Run `run` until it ends. Once `stop` is set it has `grace` left, because a
/// sign-in or a connection attempt does not look at the flag.
async fn run_until_stopped(
    run: impl Future<Output = Result<(), String>>,
    stop: &AtomicBool,
    grace: Duration,
) -> Result<(), String> {
    if stop.load(Ordering::SeqCst) {
        return Ok(());
    }
    let overdue = async {
        while !stop.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(grace).await;
    };
    tokio::select! {
        result = run => result,
        () = overdue => {
            tracing::warn!("the connection did not end by itself, so Pick dropped it");
            Ok(())
        }
    }
}

#[cfg(test)]
impl ConnectorSession {
    /// Hold the connector the way a run does, until `after` the stop.
    pub(crate) async fn hold_like_a_run(&self, after: Duration) -> tokio::task::JoinHandle<()> {
        let guard = self.connector.clone().write_owned().await;
        let stop = self.stop.clone();
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::sleep(after).await;
            drop(guard);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::env_lock;
    use super::*;
    use pentest_core::config::ConnectorConfig;
    use pentest_core::tools::ToolRegistry;
    use std::path::PathBuf;

    /// A session with an imported capture in its workspace. The test holds
    /// `env_lock`, because the workspace depends on `HOME`.
    fn session_with_a_capture() -> (ConnectorSession, PathBuf) {
        let config = ConnectorConfig {
            instance_id: format!("session-test-{}", uuid::Uuid::new_v4()),
            ..ConnectorConfig::default()
        };
        let connector = LiveViewConnector::new(config, ToolRegistry::new());
        let workspace = connector.workspace_path().expect("a workspace").clone();
        let capture = workspace.join("capture-import-test.pcap");
        std::fs::write(&capture, b"packets").unwrap();
        (ConnectorSession::new(connector), capture)
    }

    #[tokio::test]
    async fn closing_a_connected_session_removes_the_capture() {
        let _env = env_lock().await;
        let (session, capture) = session_with_a_capture();
        let run = session.hold_like_a_run(Duration::ZERO).await;

        let left = tokio::time::timeout(Duration::from_secs(10), session.close())
            .await
            .expect("close must not wait for a run that nobody ended");

        assert!(left.is_empty());
        assert!(!capture.exists());
        run.await.unwrap();
    }

    #[tokio::test]
    async fn closing_twice_leaves_the_next_session_its_workspace() {
        let _env = env_lock().await;
        let (session, capture) = session_with_a_capture();
        assert!(session.close().await.is_empty());

        let workspace = capture.parent().unwrap();
        std::fs::create_dir_all(workspace).unwrap();
        std::fs::write(&capture, b"of the next session").unwrap();
        assert!(session.close().await.is_empty());

        assert!(capture.exists());
        std::fs::remove_dir_all(workspace).unwrap();
    }

    #[tokio::test]
    async fn the_next_connection_to_the_same_host_keeps_the_files() {
        let _env = env_lock().await;
        let (session, capture) = session_with_a_capture();
        let run = session.hold_like_a_run(Duration::from_millis(100)).await;

        let made_way = session.make_way_for(&session.instance_id);
        let left = tokio::time::timeout(Duration::from_secs(10), made_way).await;

        assert!(left.expect("the run was asked to end").is_empty());
        assert!(run.is_finished(), "two runs must not share an identity");
        assert!(capture.exists());

        // The user can still end it, for example before the next one starts.
        assert!(session.close().await.is_empty());
        assert!(!capture.exists());
    }

    #[tokio::test]
    async fn the_next_connection_to_another_host_removes_the_files() {
        let _env = env_lock().await;
        let (session, capture) = session_with_a_capture();
        let _run = session.hold_like_a_run(Duration::ZERO).await;

        let made_way = session.make_way_for("another-instance");
        let left = tokio::time::timeout(Duration::from_secs(10), made_way).await;

        assert!(left.expect("the run was asked to end").is_empty());
        assert!(!capture.exists());
    }

    #[tokio::test]
    async fn a_reconnect_after_a_disconnect_does_not_keep_the_files() {
        let _env = env_lock().await;
        let (session, capture) = session_with_a_capture();
        session.request_close();
        assert!(session.make_way_for(&session.instance_id).await.is_empty());
        assert!(!capture.exists());
    }

    #[cfg(all(unix, feature = "shell-ws"))]
    #[tokio::test]
    async fn the_page_server_of_the_next_connection_keeps_its_socket() {
        let _env = env_lock().await;
        for same_host in [true, false] {
            let (old, _) = session_with_a_capture();
            let (next, _) = session_with_a_capture();
            let next_id = if same_host {
                &old.instance_id
            } else {
                &next.instance_id
            };
            old.start_liveview_server(axum::Router::new())
                .await
                .unwrap();

            assert!(old.make_way_for(next_id).await.is_empty());
            next.start_liveview_server(axum::Router::new())
                .await
                .unwrap();
            // Longer than a server takes to notice that it was stopped.
            tokio::time::sleep(Duration::from_millis(400)).await;

            let address = {
                let connector = next.connector.read().await;
                connector.liveview_handle.as_ref().unwrap().base_url()
            };
            let path = address.strip_prefix("unix://").unwrap();
            let connected = tokio::net::UnixStream::connect(path).await;
            assert!(connected.is_ok(), "same host: {same_host}: {connected:?}");

            assert!(next.close().await.is_empty());
            assert!(old.close().await.is_empty());
        }
    }

    #[tokio::test]
    async fn a_second_close_waits_for_the_first() {
        let _env = env_lock().await;
        let (session, capture) = session_with_a_capture();
        let guard = session.connector.clone().write_owned().await;
        let first = tokio::spawn({
            let session = session.clone();
            async move { session.close().await.len() }
        });
        tokio::time::timeout(Duration::from_secs(10), async {
            while !session.is_stopped() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("close asks the run to stop before it waits");
        let second = session.close();
        tokio::pin!(second);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut second)
                .await
                .is_err(),
            "the workspace is still there"
        );

        drop(guard);
        assert!(second.await.is_empty());
        assert!(!capture.exists());
        assert_eq!(first.await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_run_that_ignores_the_stop_is_dropped() {
        let stop = AtomicBool::new(false);
        let run = run_until_stopped(std::future::pending(), &stop, Duration::from_millis(50));
        tokio::pin!(run);
        assert!(
            tokio::time::timeout(Duration::from_millis(400), &mut run)
                .await
                .is_err(),
            "a run that nobody stopped goes on"
        );

        stop.store(true, Ordering::SeqCst);
        let stopped = tokio::time::timeout(Duration::from_secs(10), run).await;
        assert_eq!(stopped, Ok(Ok(())));
    }

    #[tokio::test]
    async fn a_run_may_end_by_itself_after_the_stop() {
        let stop = AtomicBool::new(false);
        let run = async {
            while !stop.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            Err("its own result".to_string())
        };
        let (result, ()) = tokio::join!(
            run_until_stopped(run, &stop, Duration::from_secs(30)),
            async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                stop.store(true, Ordering::SeqCst);
            }
        );
        assert_eq!(result, Err("its own result".to_string()));
    }

    #[tokio::test]
    async fn a_session_stopped_before_its_run_never_connects() {
        let stop = AtomicBool::new(true);
        let connected = AtomicBool::new(false);
        let run = async {
            connected.store(true, Ordering::SeqCst);
            Ok(())
        };
        assert_eq!(run_until_stopped(run, &stop, STOP_GRACE).await, Ok(()));
        assert!(!connected.load(Ordering::SeqCst));
    }
}

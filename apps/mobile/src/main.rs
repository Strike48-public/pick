//! Pentest Connector Mobile Application Entry Point

use dioxus::prelude::*;

use pentest_core::config::ShellMode;
use pentest_ui::{connector_app, ConnectorAppConfig};

const MOBILE_CONFIG: ConnectorAppConfig = ConnectorAppConfig {
    platform_name: "Mobile",
    container_class: "app-container",
    shell_route_mode: ShellMode::Proot,
    default_proot: true,
    remove_leftover_captures: false,
    capture_import: false,
    start_liveview_server: true,
    inject_css: true,
    extra_init_messages: &[],
    create_tools: pentest_tools::create_tool_registry,
    set_sandbox: None,
    sandbox_available: None,
    run_wsl_install: None,
    poll_wsl_install_result: None,
    // Per-app fallback default only. The effective mode is resolved at runtime
    // as persisted-setting > build-time PICK_EASY_MODE env > this literal, so the
    // mobile builds turn easy mode on via PICK_EASY_MODE=true (see the just
    // build recipe) rather than hardcoding it, and the in-app Settings toggle
    // overrides either. Mobile has no runtime env, so PICK_EASY_MODE must be
    // baked at build time — same mechanism as STRIKE48_HOST / the Sentry DSN.
    easy_mode: false,
};

fn main() {
    #[cfg(target_os = "android")]
    {
        android_logger::init_once(
            android_logger::Config::default()
                .with_max_level(log::LevelFilter::Debug)
                .with_tag("PentestConnector"),
        );

        // Dev-only: propagate the BUILD-TIME baked MATRIX_TLS_INSECURE into the
        // process env so the strike48-connector SDK — which reads it via
        // std::env::var when it builds its WebSocket/gRPC/OTT HTTP clients — can
        // see it. Mobile apps have no runtime environment, so without this the
        // SDK's register-with-ott call verify-fails against the local mkcert dev
        // cluster ("error sending request"), even though our own baked reqwest
        // clients (GraphQL, pre-approve) succeed. Always `None` in a release
        // build, even one compiled with the variable set.
        if let Some(v) = pentest_core::matrix::baked_tls_insecure() {
            if !v.is_empty() && std::env::var_os("MATRIX_TLS_INSECURE").is_none() {
                std::env::set_var("MATRIX_TLS_INSECURE", v);
            }
        }

        pentest_platform::android::init();

        // Register Android-specific browser opener for OAuth flows
        pentest_core::matrix::set_browser_opener(|url| {
            pentest_platform::android::open_browser(url).map_err(|e| e.to_string())
        });

        // Register share handler
        pentest_core::share::set_share_handler(|text| {
            pentest_platform::android::share_text(text).map_err(|e| e.to_string())
        });

        // Secure token storage via Android EncryptedSharedPreferences (Keystore).
        pentest_core::secure_store::set_backend(
            |k, v| pentest_platform::android::secure_set(k, v).map_err(|e| e.to_string()),
            |k| pentest_platform::android::secure_get(k).map_err(|e| e.to_string()),
            |k| pentest_platform::android::secure_delete(k).map_err(|e| e.to_string()),
        );

        // Native OAuth: OAuthCallbackActivity delivers the token straight into
        // the core via the JNI export in this lib (see the
        // Java_..._OAuthCallbackActivity_deliverOAuthToken symbol below), so no
        // loopback callback server or port hand-off is needed on Android.
    }

    #[cfg(target_os = "ios")]
    {
        // Route `tracing` into Apple's unified log (OSLog) so the app's logs are
        // visible via `xcrun simctl spawn booted log stream --predicate
        // 'subsystem == "com.strike48.pick"'`. Without this, iOS had NO logging
        // init at all and every tracing event was silently dropped (Android has
        // android_logger). Default to debug; overridable via RUST_LOG. `try_init`
        // so a double-launch can't panic.
        {
            use tracing_subscriber::prelude::*;
            let filter = tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("debug"));
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(tracing_oslog::OsLogger::new("com.strike48.pick", "default"))
                .with(pentest_core::ui_log::layer())
                .try_init();
        }

        // Register the iOS native OIDC session (ASWebAuthenticationSession).
        // The loopback-callback flow can't work on iOS — launching a browser
        // backgrounds the app and suspends the callback server — so iOS uses
        // this in-app auth session with a custom-scheme callback instead. It's
        // the iOS analog of Android's OAuthCallbackActivity. The callback scheme
        // (com.strike48.pentest) is declared in the Info.plist via Dioxus.toml.
        pentest_core::matrix::set_web_auth_session(|url, scheme| {
            pentest_platform::ios::present_web_auth_session(url, scheme).map_err(|e| e.to_string())
        });

        // Secure token storage via the iOS Keychain (so the chat token survives
        // relaunch without any plaintext on disk).
        pentest_core::secure_store::set_backend(
            |k, v| pentest_platform::ios::keychain::set(k, v),
            |k| pentest_platform::ios::keychain::get(k),
            |k| pentest_platform::ios::keychain::delete(k),
        );

        // Register iOS browser opener for opening report URLs
        pentest_core::matrix::set_browser_opener(|url| {
            pentest_platform::ios::open_url(url).map_err(|e| e.to_string())
        });

        // Register share handler
        pentest_core::share::set_share_handler(|text| {
            pentest_platform::ios::share_text(text).map_err(|e| e.to_string())
        });
    }

    // Android: feed warnings and errors to the in-app Logs page. Installed
    // last so the init above still reaches logcat through tracing's `log`
    // bridge, which only runs while no subscriber is set. Installing one also
    // stops `dioxus::launch` from adding its own stdout subscriber, which goes
    // nowhere on Android. WARN keeps every other callsite disabled.
    #[cfg(target_os = "android")]
    {
        use tracing_subscriber::prelude::*;
        let _ = tracing_subscriber::registry()
            .with(pentest_core::ui_log::layer())
            .with(tracing_subscriber::filter::LevelFilter::WARN)
            .try_init();
    }

    dioxus::launch(MobileApp);
}

#[component]
fn MobileApp() -> Element {
    connector_app(MOBILE_CONFIG)
}

/// JNI entrypoint: `OAuthCallbackActivity` calls this with the full
/// custom-scheme callback URL (`com.strike48.pentest://oauth/callback?...`)
/// after the OS routes the browser's OAuth redirect back to the app. We hand it
/// to the core, which parses the `access_token` and completes the in-flight
/// login. This replaces the loopback HTTP hand-off, which can't work on Android
/// (launching the browser backgrounds the app and suspends the callback
/// server).
///
/// The JNI symbol encodes the Kotlin package (com.strike48.pick ->
/// `Java_com_strike48_pick_...`). Runs on the JVM thread — we only send on a
/// channel, so no thread affinity is required.
///
/// # Safety
/// Standard JNI ABI contract: `env`/`url` are valid handles supplied by the JVM.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_strike48_pick_OAuthCallbackActivity_deliverOAuthToken(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    url: jni::objects::JString,
) -> jni::sys::jboolean {
    let callback_url = match env.get_string(&url) {
        Ok(s) => String::from(s),
        Err(e) => {
            tracing::error!("deliverOAuthToken: failed to read callback URL: {e}");
            return false as jni::sys::jboolean;
        }
    };
    pentest_core::matrix::deliver_native_oauth_callback(&callback_url) as jni::sys::jboolean
}

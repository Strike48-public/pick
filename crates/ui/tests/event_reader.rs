//! The desktop window and the built-in LiveView server run in one process, and
//! each needs its own event converter. Upstream dioxus has one process-wide
//! converter, so starting the server broke the window: text fields read as empty
//! and a file drop could abort the app.
//!
//! This is its own test binary because the process-wide converter is shared by
//! every test in a binary.

use std::pin::Pin;
use std::task::{Context, Poll};

use dioxus::html::*;
use dioxus::prelude::*;
use dioxus_liveview::{LiveViewError, LiveViewPool};
use futures::{Sink, Stream};
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};

/// An event type that only the desktop converter can read.
struct DesktopEvent;

/// Stand-in for the converter of `dioxus-desktop`, which is private and needs a
/// real window.
struct DesktopConverter;

macro_rules! not_used {
    ($($name:ident -> $data:ty,)*) => {
        $(fn $name(&self, _: &PlatformEventData) -> $data {
            unimplemented!(stringify!($name))
        })*
    };
}

impl HtmlEventConverter for DesktopConverter {
    fn convert_form_data(&self, event: &PlatformEventData) -> FormData {
        assert!(
            event.downcast::<DesktopEvent>().is_some(),
            "a web page event reached the desktop converter"
        );
        SerializedFormData::new("typed in the window".into(), Vec::new()).into()
    }

    not_used! {
        convert_animation_data -> AnimationData,
        convert_cancel_data -> CancelData,
        convert_clipboard_data -> ClipboardData,
        convert_composition_data -> CompositionData,
        convert_drag_data -> DragData,
        convert_focus_data -> FocusData,
        convert_image_data -> ImageData,
        convert_keyboard_data -> KeyboardData,
        convert_media_data -> MediaData,
        convert_mounted_data -> MountedData,
        convert_mouse_data -> MouseData,
        convert_pointer_data -> PointerData,
        convert_resize_data -> ResizeData,
        convert_scroll_data -> ScrollData,
        convert_selection_data -> SelectionData,
        convert_toggle_data -> ToggleData,
        convert_touch_data -> TouchData,
        convert_transition_data -> TransitionData,
        convert_visible_data -> VisibleData,
        convert_wheel_data -> WheelData,
    }
}

fn type_in_desktop_window() -> String {
    FormData::from(&PlatformEventData::new(Box::new(DesktopEvent))).value()
}

/// A browser that sends one message and then closes the page.
struct Browser(Option<Vec<u8>>);

impl Stream for Browser {
    type Item = Result<Vec<u8>, LiveViewError>;

    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(self.0.take().map(Ok))
    }
}

impl Sink<Vec<u8>> for Browser {
    type Error = LiveViewError;

    fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn start_send(self: Pin<&mut Self>, _: Vec<u8>) -> Result<(), Self::Error> {
        Ok(())
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

#[component]
fn WebPage() -> Element {
    let typed = use_context::<UnboundedSender<String>>();
    rsx! {
        input {
            oninput: move |e| {
                let _ = typed.send(e.value());
            },
        }
    }
}

#[tokio::test]
async fn desktop_and_web_events_each_use_their_own_converter() {
    set_event_converter(Box::new(DesktopConverter));

    let pool = LiveViewPool::new();
    assert_eq!(
        type_in_desktop_window(),
        "typed in the window",
        "starting the LiveView server replaced the desktop converter"
    );

    let (typed_tx, mut typed_rx) = unbounded_channel::<String>();
    let input = serde_json::json!({
        "method": "user_event",
        "params": {
            "element": 1,
            "name": "input",
            "bubbles": true,
            "data": { "value": "typed in the browser", "values": [], "valid": true },
        },
    });
    pool.launch_virtualdom(Browser(Some(input.to_string().into_bytes())), move || {
        VirtualDom::new(WebPage).with_root_context(typed_tx)
    })
    .await
    .expect("the web page should run until the browser closes it");

    assert_eq!(
        typed_rx.recv().await.as_deref(),
        Some("typed in the browser"),
        "the web page did not read its own event"
    );
    assert_eq!(
        type_in_desktop_window(),
        "typed in the window",
        "running a web page replaced the desktop converter"
    );
}

# Strike48 patches to vendored `dioxus-html`

Vendored from crates.io **dioxus-html 0.7.10** (see `Cargo.toml.orig` for the
pristine manifest). Wired in via `[patch.crates-io]` in the repo-root `Cargo.toml`.

**How to find every local change:** `git grep -n "STRIKE48-PATCH" vendor/dioxus-html`
— every divergence from upstream carries a `[STRIKE48-PATCH <slug>]` marker at the
edit site. This file is the index; the markers are the source of truth.

**On upgrade:** re-vendor the new upstream version, then re-apply each patch below
by searching the new source for the described location. Delete a row here (and its
marker) if the corresponding fix has landed upstream.

| slug | file | what & why | upstream status |
|------|------|-----------|-----------------|
| `thread-event-converter` | `src/events/mod.rs` (`set_thread_event_converter`, `with_event_converter`) | Upstream keeps one process-wide event converter. Pick runs two renderers in one process: the desktop window, and the LiveView server that starts on connect. The server replaced the converter of the window, so text fields in the window read as empty. On a page that takes files, the picker returns no files and a drop aborts the app. A thread can now have its own converter, which is used before the process-wide one. `vendor/dioxus-liveview` sets it on the threads of its pool. | Not fixed in 0.7.10, or on main at 6fb42d6 (2026-12-22). DioxusLabs/dioxus #6119 (merged, not in 0.7.10) added `swap_event_converter`, so an app can combine converters, but `LiveViewPool::new` still replaces the current one. On upgrade, check if that helper can replace this patch. |

Remove this patch together with the `thread-event-converter` row in
`vendor/dioxus-liveview/PATCHES.md`. The test is `crates/ui/tests/event_reader.rs`.

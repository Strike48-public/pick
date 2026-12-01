//! Decisions behind the chat panel's Stop control (pick#490).
//!
//! The Stop handler in `mod.rs` is a thin shell: it calls [`begin_stop`] on the
//! press, awaits `MatrixChatClient::stop_agent` (bounded by a per-call
//! timeout in core), then calls [`finish_stop`] and finishes the telemetry span
//! with the label it returns. Every decision — whether a press is ignored,
//! what local state the press hands back, whether a result still applies to
//! what is on screen, and what each result does — lives here, written against
//! the [`StopState`] trait so the unit tests drive it with a plain struct
//! instead of Dioxus signals.

use pentest_core::error::Error;
use pentest_core::matrix::{ChatNotice, ChatNoticeKind};

/// The chat-panel state the Stop handler reads and writes. Implemented over
/// the panel's signals in `mod.rs` and over a plain struct in the tests.
pub(super) trait StopState {
    /// A stop request is in flight (makes Stop idempotent).
    fn stop_pending(&self) -> bool;
    fn agent_thinking(&self) -> bool;
    fn status_text(&self) -> String;
    fn conversation_id(&self) -> Option<String>;
    /// The turn counter: bumped whenever a new turn starts (a send) or the
    /// panel's turn state is reset (conversation switch, new chat). Never
    /// bumped by the stream, so the same turn re-arming "thinking" keeps it.
    fn turn(&self) -> u64;
    fn set_stop_pending(&mut self, pending: bool);
    fn set_agent_thinking(&mut self, thinking: bool);
    fn set_status_text(&mut self, text: String);
    fn set_turn_stopped(&mut self, stopped: bool);
    fn set_notice(&mut self, notice: Option<ChatNotice>);
}

/// What an accepted press captured; needed to resolve its result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StopTicket {
    pub(super) conversation_id: String,
    turn: u64,
    /// The status text on screen at the press, restored if the stop fails.
    status_text: String,
}

/// Status text shown when a failed stop gives the turn back and the press
/// captured none.
const RESTORED_STATUS_FALLBACK: &str = "Thinking...";

/// Handle a Stop press. Returns `None` — and changes nothing — when the press
/// must be ignored: a stop is already in flight (idempotency), no agent or
/// conversation is selected, or no turn is in flight locally (the button only
/// renders while thinking; this guards programmatic calls).
///
/// Otherwise hands local control back immediately (thinking off, status text
/// cleared, the transcript optimistically flagged "Stopped"), marks the stop
/// pending, and returns the ticket the result is resolved against.
pub(super) fn begin_stop(state: &mut impl StopState, has_agent: bool) -> Option<StopTicket> {
    if state.stop_pending() || !has_agent || !state.agent_thinking() {
        return None;
    }
    let conversation_id = state.conversation_id()?;
    let ticket = StopTicket {
        conversation_id,
        turn: state.turn(),
        status_text: state.status_text(),
    };
    state.set_stop_pending(true);
    state.set_agent_thinking(false);
    state.set_status_text(String::new());
    state.set_turn_stopped(true);
    Some(ticket)
}

/// Whether a resolved stop still belongs to what is on screen: the same
/// conversation and the same turn (by counter, not by `agent_thinking`, which
/// the same turn's stream re-arms when a stop did not take).
pub(super) fn stop_result_applies(
    ticket: &StopTicket,
    conversation_id: Option<&str>,
    turn: u64,
) -> bool {
    conversation_id == Some(ticket.conversation_id.as_str()) && turn == ticket.turn
}

/// Whether the transcript "Stopped" flag survives the stop's result. Only an
/// accepted stop (`Ok(true)`) keeps the optimistic flag: `Ok(false)` (nothing
/// was in flight) and `Err(..)` (failed or rejected — the turn may still be
/// running) clear it, so the operator is never shown a false "Stopped".
pub(super) fn keep_stopped_flag(outcome: &Result<bool, Error>) -> bool {
    matches!(outcome, Ok(true))
}

/// Telemetry outcome for the `stop_agent` UI span.
pub(super) fn span_outcome(outcome: &Result<bool, Error>) -> &'static str {
    match outcome {
        Ok(true) => "accepted",
        Ok(false) => "nothing_in_flight",
        Err(Error::Timeout(_)) => "timeout",
        Err(_) => "error",
    }
}

/// Span outcome when the result arrived after a newer turn or a conversation
/// switch and was therefore not applied.
pub(super) const SPAN_SUPERSEDED: &str = "superseded";

/// Apply a stop's result and return the telemetry outcome for its span.
///
/// Always clears `stop_pending`, whatever the result, so a later press is never
/// blocked. If the result no longer applies (see [`stop_result_applies`]) it
/// changes nothing else and returns [`SPAN_SUPERSEDED`]. Otherwise:
///
/// * `Ok(true)` — stop accepted: keep "Stopped", tell the operator the stop
///   was accepted (the stream's `CANCELLED` is the real confirmation).
/// * `Ok(false)` — nothing was in flight: clear "Stopped", say so.
/// * `Err(..)` — failed or rejected (including the timeout): clear
///   "Stopped" and give the turn back — thinking on, so the Stop button
///   returns — and say the turn may still be running.
pub(super) fn finish_stop(
    state: &mut impl StopState,
    ticket: &StopTicket,
    outcome: &Result<bool, Error>,
) -> &'static str {
    state.set_stop_pending(false);
    if !stop_result_applies(ticket, state.conversation_id().as_deref(), state.turn()) {
        return SPAN_SUPERSEDED;
    }
    state.set_turn_stopped(keep_stopped_flag(outcome));
    let notice = match outcome {
        Ok(true) => ChatNotice {
            kind: ChatNoticeKind::Success,
            title: "Stop accepted".to_string(),
            detail: "Strike48 accepted the stop. The turn is marked Stopped once the \
                     server confirms it ended; tools that cannot be interrupted may \
                     finish first."
                .to_string(),
            studio_url: None,
        },
        Ok(false) => ChatNotice {
            kind: ChatNoticeKind::Info,
            title: "Nothing to stop".to_string(),
            detail: "No agent turn was in flight.".to_string(),
            studio_url: None,
        },
        Err(e) => {
            // Give the turn back: the button renders only while thinking, so
            // without this a failed stop would leave no way to retry. If the
            // same turn's stream already re-armed thinking, keep its status.
            if !state.agent_thinking() {
                state.set_agent_thinking(true);
                let text = if ticket.status_text.is_empty() {
                    RESTORED_STATUS_FALLBACK.to_string()
                } else {
                    ticket.status_text.clone()
                };
                state.set_status_text(text);
            }
            ChatNotice {
                kind: ChatNoticeKind::UpstreamError,
                title: "Stop request failed".to_string(),
                detail: format!(
                    "The stop request failed or was rejected — the turn may still be \
                     running server-side. Press Stop to try again. ({e})"
                ),
                studio_url: None,
            }
        }
    };
    state.set_notice(Some(notice));
    span_outcome(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plain-struct stand-in for the panel's signals.
    #[derive(Debug, Default, Clone, PartialEq)]
    struct Fake {
        stop_pending: bool,
        agent_thinking: bool,
        status_text: String,
        conversation_id: Option<String>,
        turn: u64,
        turn_stopped: bool,
        notice: Option<ChatNotice>,
    }

    impl StopState for Fake {
        fn stop_pending(&self) -> bool {
            self.stop_pending
        }
        fn agent_thinking(&self) -> bool {
            self.agent_thinking
        }
        fn status_text(&self) -> String {
            self.status_text.clone()
        }
        fn conversation_id(&self) -> Option<String> {
            self.conversation_id.clone()
        }
        fn turn(&self) -> u64 {
            self.turn
        }
        fn set_stop_pending(&mut self, pending: bool) {
            self.stop_pending = pending;
        }
        fn set_agent_thinking(&mut self, thinking: bool) {
            self.agent_thinking = thinking;
        }
        fn set_status_text(&mut self, text: String) {
            self.status_text = text;
        }
        fn set_turn_stopped(&mut self, stopped: bool) {
            self.turn_stopped = stopped;
        }
        fn set_notice(&mut self, notice: Option<ChatNotice>) {
            self.notice = notice;
        }
    }

    /// A panel with a turn in flight ("Running tools...") on conversation c1.
    fn in_flight() -> Fake {
        Fake {
            agent_thinking: true,
            status_text: "Running tools...".to_string(),
            conversation_id: Some("c1".to_string()),
            turn: 7,
            ..Fake::default()
        }
    }

    fn err() -> Result<bool, Error> {
        Err(Error::Matrix("GraphQL request failed: 502".into()))
    }

    fn timeout() -> Result<bool, Error> {
        Err(Error::Timeout("stop request got no answer".into()))
    }

    fn notice_kind(s: &Fake) -> Option<ChatNoticeKind> {
        s.notice.as_ref().map(|n| n.kind)
    }

    // --- begin_stop -------------------------------------------------------

    #[test]
    fn press_returns_local_control_and_marks_pending() {
        let mut s = in_flight();
        let ticket = begin_stop(&mut s, true).expect("press accepted");
        assert_eq!(ticket.conversation_id, "c1");
        assert!(s.stop_pending);
        assert!(!s.agent_thinking, "input must be handed back immediately");
        assert_eq!(s.status_text, "");
        assert!(s.turn_stopped, "transcript optimistically flagged Stopped");
    }

    #[test]
    fn press_while_a_stop_is_pending_is_ignored() {
        // Idempotency: the same turn's stream can re-arm thinking (so the
        // button is back) while the first stop is still in flight. A second
        // press must not issue a second request or touch state.
        let mut s = in_flight();
        s.stop_pending = true;
        let before = s.clone();
        assert_eq!(begin_stop(&mut s, true), None);
        assert_eq!(s, before);
    }

    #[test]
    fn double_press_issues_one_stop() {
        let mut s = in_flight();
        assert!(begin_stop(&mut s, true).is_some());
        s.agent_thinking = true; // stream re-armed the same turn
        assert_eq!(begin_stop(&mut s, true), None);
    }

    #[test]
    fn press_without_a_turn_agent_or_conversation_is_ignored() {
        let mut idle = in_flight();
        idle.agent_thinking = false;
        let before = idle.clone();
        assert_eq!(begin_stop(&mut idle, true), None);
        assert_eq!(idle, before);

        let mut s = in_flight();
        let before = s.clone();
        assert_eq!(begin_stop(&mut s, false), None);
        assert_eq!(s, before);

        let mut s = in_flight();
        s.conversation_id = None;
        let before = s.clone();
        assert_eq!(begin_stop(&mut s, true), None);
        assert_eq!(s, before);
    }

    // --- finish_stop: results that apply ---------------------------------

    #[test]
    fn accepted_stop_keeps_stopped_and_says_accepted() {
        let mut s = in_flight();
        let t = begin_stop(&mut s, true).unwrap();
        assert_eq!(finish_stop(&mut s, &t, &Ok(true)), "accepted");
        assert!(!s.stop_pending);
        assert!(s.turn_stopped);
        assert!(!s.agent_thinking);
        assert_eq!(notice_kind(&s), Some(ChatNoticeKind::Success));
        let n = s.notice.unwrap();
        assert_eq!(n.title, "Stop accepted");
        assert!(!n.detail.contains("confirmed the agent turn was halted"));
    }

    #[test]
    fn nothing_in_flight_clears_the_optimistic_stopped_flag() {
        let mut s = in_flight();
        let t = begin_stop(&mut s, true).unwrap();
        assert!(s.turn_stopped);
        assert_eq!(finish_stop(&mut s, &t, &Ok(false)), "nothing_in_flight");
        assert!(!s.turn_stopped, "no false Stopped when nothing was running");
        assert!(!s.stop_pending);
        assert!(!s.agent_thinking);
        assert_eq!(notice_kind(&s), Some(ChatNoticeKind::Info));
    }

    #[test]
    fn failed_stop_gives_the_stop_button_back() {
        let mut s = in_flight();
        let t = begin_stop(&mut s, true).unwrap();
        assert_eq!(finish_stop(&mut s, &t, &err()), "error");
        assert!(
            !s.stop_pending,
            "a failed stop must not block later presses"
        );
        assert!(s.agent_thinking, "thinking restored so Stop renders again");
        assert_eq!(s.status_text, "Running tools...");
        assert!(!s.turn_stopped, "no false Stopped after a failed stop");
        let n = s.notice.clone().unwrap();
        assert_eq!(n.kind, ChatNoticeKind::UpstreamError);
        assert!(n.detail.contains("failed or was rejected"), "{}", n.detail);
        assert!(!n.detail.contains("did not reach"), "{}", n.detail);
        // ...and Stop can be pressed again.
        assert!(begin_stop(&mut s, true).is_some());
    }

    #[test]
    fn failed_stop_with_no_captured_status_restores_a_fallback() {
        let mut s = in_flight();
        s.status_text = String::new();
        let t = begin_stop(&mut s, true).unwrap();
        finish_stop(&mut s, &t, &err());
        assert!(s.agent_thinking);
        assert_eq!(s.status_text, RESTORED_STATUS_FALLBACK);
    }

    #[test]
    fn timed_out_stop_is_a_failed_stop() {
        let mut s = in_flight();
        let t = begin_stop(&mut s, true).unwrap();
        assert_eq!(finish_stop(&mut s, &t, &timeout()), "timeout");
        assert!(!s.stop_pending);
        assert!(s.agent_thinking);
        assert!(!s.turn_stopped);
        assert_eq!(notice_kind(&s), Some(ChatNoticeKind::UpstreamError));
    }

    #[test]
    fn failed_stop_after_the_same_turn_re_armed_still_reports() {
        // The stop did not take, so the same turn's stream re-armed thinking
        // with a fresh status before the failure came back. The turn counter
        // is unchanged: the failure notice must still be shown (the old
        // `!agent_thinking()` guard dropped it) and the stream's status kept.
        let mut s = in_flight();
        let t = begin_stop(&mut s, true).unwrap();
        s.agent_thinking = true;
        s.status_text = "Responding...".to_string();
        assert_eq!(finish_stop(&mut s, &t, &err()), "error");
        assert_eq!(notice_kind(&s), Some(ChatNoticeKind::UpstreamError));
        assert!(s.agent_thinking);
        assert_eq!(s.status_text, "Responding...");
        assert!(!s.stop_pending);
    }

    // --- finish_stop: results that no longer apply ------------------------

    #[test]
    fn result_after_a_newer_turn_changes_nothing_but_pending() {
        let mut s = in_flight();
        let t = begin_stop(&mut s, true).unwrap();
        // The operator sent a new message: the send bumped the counter and
        // reset the turn state.
        s.turn += 1;
        s.turn_stopped = false;
        s.agent_thinking = true;
        s.status_text = "Thinking...".to_string();
        let before = Fake {
            stop_pending: false,
            ..s.clone()
        };
        for outcome in [Ok(true), Ok(false), err(), timeout()] {
            let mut s2 = s.clone();
            assert_eq!(finish_stop(&mut s2, &t, &outcome), SPAN_SUPERSEDED);
            assert_eq!(s2, before, "stale {outcome:?} must not stamp the new turn");
        }
    }

    #[test]
    fn result_after_a_conversation_switch_changes_nothing_but_pending() {
        let mut s = in_flight();
        let t = begin_stop(&mut s, true).unwrap();
        s.conversation_id = Some("c2".to_string());
        s.turn_stopped = false;
        assert_eq!(finish_stop(&mut s, &t, &err()), SPAN_SUPERSEDED);
        assert!(!s.stop_pending);
        assert!(!s.agent_thinking);
        assert!(!s.turn_stopped);
        assert_eq!(s.notice, None);
    }

    #[test]
    fn applies_only_to_the_same_conversation_and_turn() {
        let t = StopTicket {
            conversation_id: "c1".to_string(),
            turn: 3,
            status_text: String::new(),
        };
        assert!(stop_result_applies(&t, Some("c1"), 3));
        assert!(!stop_result_applies(&t, Some("c1"), 4));
        assert!(!stop_result_applies(&t, Some("c2"), 3));
        assert!(!stop_result_applies(&t, None, 3));
    }

    // --- pure classifiers -------------------------------------------------

    #[test]
    fn only_an_accepted_stop_keeps_the_stopped_flag() {
        assert!(keep_stopped_flag(&Ok(true)));
        assert!(!keep_stopped_flag(&Ok(false)));
        assert!(!keep_stopped_flag(&err()));
        assert!(!keep_stopped_flag(&timeout()));
    }

    #[test]
    fn span_outcomes_are_distinct_and_stable() {
        assert_eq!(span_outcome(&Ok(true)), "accepted");
        assert_eq!(span_outcome(&Ok(false)), "nothing_in_flight");
        assert_eq!(span_outcome(&err()), "error");
        assert_eq!(span_outcome(&timeout()), "timeout");
    }
}

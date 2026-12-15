//! Tool provenance for reproducible pentest findings.
//!
//! Every finding emitted to the Report Agent must carry `Provenance` so a
//! senior red teamer can reproduce it from the report alone. See GitHub
//! issue #52 for the contract this module fulfills.

use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// Maximum bytes of `raw_response_excerpt` retained on a `Provenance`.
/// Oversized responses are truncated with a trailing marker.
pub const RAW_RESPONSE_MAX_BYTES: usize = 2048;

const TRUNCATION_MARKER: &str = "\n…[truncated]";

/// A single probe step with both an exact and a report-safe command form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeCommand {
    /// Exact command as executed. May contain secrets (e.g. an injected
    /// `Authorization: Bearer <token>` from a differential-authz identity run,
    /// or `curl -u user:pass`), so it is **never serialized** — `skip_serializing`
    /// keeps it off every wire/agent/report boundary by construction, not by
    /// best-effort scrubbing. `effective_command` is the redacted form that does
    /// cross the boundary. `default` lets a value deserialized from the wire
    /// (where the field is now absent) round-trip to an empty string rather than
    /// failing. Back-compat: evidence files persisted *before* this field became
    /// `skip_serializing` still carry a `command` key and deserialize cleanly
    /// (serde reads it, and only downstream `effective_command` is consumed), so
    /// no schema-version bump or migration is required. See pick#162 / #317 review.
    #[serde(skip_serializing, default)]
    pub command: String,

    /// Redacted form safe to publish in reports.
    pub effective_command: String,

    /// Optional one-line purpose of this step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl ProbeCommand {
    /// Build a `ProbeCommand` from an exact command, deriving
    /// `effective_command` via [`redact`].
    pub fn from_exact(command: impl Into<String>) -> Self {
        let command = command.into();
        let effective_command = redact(&command);
        Self {
            command,
            effective_command,
            description: None,
        }
    }

    /// Build a `ProbeCommand` when a specific secret value is *known* to be
    /// present in the command (e.g. an injected differential-authz identity
    /// header). The known secret is scrubbed by exact substring BEFORE the
    /// pattern-based [`redact`] runs, so `effective_command` is safe regardless
    /// of the secret's shape — closing the gap where a short, non-hex, oddly
    /// named header value (`-H "X-Api-Id: ab12cd"`) would slip past every regex
    /// and land verbatim in a customer-facing report (#317 review, Lens 10b:
    /// security-by-construction over best-effort scrubbing). `command` (the
    /// exact form) is retained in the struct but is never serialized.
    pub fn from_exact_redacting_secret(command: impl Into<String>, secret: &str) -> Self {
        let command = command.into();

        // Exact-substring scrub of the known secret first; then the regex pass
        // catches anything else (user-supplied creds in the same command line).
        let effective_command = redact(&redact_known_secret(&command, secret));

        // Canary: the by-value scrub silently no-ops if the secret does not
        // appear verbatim in `command` (e.g. the caller escaped an embedded `"`
        // while quoting the arg), leaving only the best-effort regex pass to
        // catch it. Trip loudly in debug/test builds so a future divergence
        // surfaces here instead of leaking to a report (#317 review, LOW).
        debug_assert!(
            secret.is_empty() || !effective_command.contains(secret),
            "known-secret value scrub degraded to pattern-only: the injected \
             secret survived verbatim into effective_command"
        );

        Self {
            command,
            effective_command,
            description: None,
        }
    }

    /// Attach a one-line purpose description.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

/// Reproducibility metadata for a tool invocation that produces a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// Real tool name — `nuclei`, `nmap`, `custom-s48-<detector>`.
    /// Never a wrapper agent name like `autopwn_webapp`.
    pub underlying_tool: String,

    /// Runtime-detected tool version.
    pub tool_version: String,

    /// Ordered probe steps that produced this result.
    pub probe_commands: Vec<ProbeCommand>,

    /// First `RAW_RESPONSE_MAX_BYTES` of target response, with truncation
    /// marker if it was cut.
    pub raw_response_excerpt: String,

    /// When the probe completed.
    pub timestamp: DateTime<Utc>,
}

impl Provenance {
    /// Build a `Provenance` with a single probe command and auto-truncated
    /// raw response.
    pub fn new(
        underlying_tool: impl Into<String>,
        tool_version: impl Into<String>,
        probe: ProbeCommand,
        raw_response: impl AsRef<str>,
    ) -> Self {
        Self {
            underlying_tool: underlying_tool.into(),
            tool_version: tool_version.into(),
            probe_commands: vec![probe],
            raw_response_excerpt: truncate_excerpt(raw_response.as_ref()),
            timestamp: Utc::now(),
        }
    }

    /// Build a `Provenance` with multiple probe steps.
    pub fn multi_step(
        underlying_tool: impl Into<String>,
        tool_version: impl Into<String>,
        probes: Vec<ProbeCommand>,
        raw_response: impl AsRef<str>,
    ) -> Self {
        Self {
            underlying_tool: underlying_tool.into(),
            tool_version: tool_version.into(),
            probe_commands: probes,
            raw_response_excerpt: truncate_excerpt(raw_response.as_ref()),
            timestamp: Utc::now(),
        }
    }
}

/// Truncate a raw response to `RAW_RESPONSE_MAX_BYTES`, appending a marker
/// if anything was cut. Preserves UTF-8 boundaries. Redacts secrets before
/// storing.
pub fn truncate_excerpt(raw: &str) -> String {
    // Redact secrets first
    let redacted = redact(raw);

    if redacted.len() <= RAW_RESPONSE_MAX_BYTES {
        return redacted;
    }
    // Walk back from RAW_RESPONSE_MAX_BYTES to a valid char boundary.
    let mut end = RAW_RESPONSE_MAX_BYTES;
    while end > 0 && !redacted.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + TRUNCATION_MARKER.len());
    out.push_str(&redacted[..end]);
    out.push_str(TRUNCATION_MARKER);
    out
}

// Secret-scrubbing regex set. Built once per process via `OnceLock`.
struct RedactRegexes {
    auth_header: Regex,
    bearer: Regex,
    basic_auth_flag: Regex,
    url_userinfo: Regex,
    password_flag: Regex,
    cookie_header: Regex,
    set_cookie: Regex,
    long_hex: Regex,
    long_b64: Regex,
    /// `key: value` / `key=value` / JSON `"key":"value"` secrets, one regex
    /// per value form. See [`secret_value_regexes`].
    secret_values: [(Regex, &'static str); 5],
    jwt: Regex,
}

/// Key names whose value is a secret, in any of the value forms below.
/// `authorization` and `cookie` are here for their JSON form only; the plain
/// headers have their own regexes above.
const SECRET_KEYS_QUOTED: &str = "api[_-]?key|secret[_-]?key|private[_-]?key|access[_-]?key|\
     secret|token|password|passwd|pwd|passphrase|authorization|cookie";

/// The same keys for the bare (unquoted) form, minus the header names that
/// already have dedicated regexes.
const SECRET_KEYS_BARE: &str = "api[_-]?key|secret[_-]?key|private[_-]?key|access[_-]?key|\
     secret|token";

/// Password-type keys, whose bare value runs to the end of the line because
/// passphrases contain spaces.
const PASSWORD_KEYS: &str = "password|passwd|pwd|passphrase";

/// `key` followed by an optional closing quote (JSON `"key":`, or `\"key\":`
/// inside a JSON log line) and `=` or `:`.
fn secret_key_prefix(keys: &str) -> String {
    format!(r#"(?i)((?:{keys})(?:\\?['"])?\s*[=:]\s*)"#)
}

/// One regex per value form, each with its replacement. The quoted forms run
/// to the closing quote so a value with spaces is removed whole; the bare
/// password form runs to the end of the line or of the enclosing JSON string.
fn secret_value_regexes() -> [(Regex, &'static str); 5] {
    let quoted = secret_key_prefix(SECRET_KEYS_QUOTED);
    let compile = |pattern: String| Regex::new(&pattern).expect("valid secret value regex");
    [
        // \"value\" inside a JSON log line (must run before the plain form).
        (
            compile(format!(r#"{quoted}\\"(?:[^"\\]|\\[^"])*\\""#)),
            r#"${1}\"<REDACTED>\""#,
        ),
        (
            compile(format!(r#"{quoted}"(?:[^"\\]|\\.)*""#)),
            r#"${1}"<REDACTED>""#,
        ),
        (compile(format!(r"{quoted}'[^']*'")), r"${1}'<REDACTED>'"),
        (
            compile(format!(
                r#"{}[^\r\n"'\\]+"#,
                secret_key_prefix(PASSWORD_KEYS)
            )),
            "${1}<REDACTED>",
        ),
        (
            compile(format!(
                r#"{}[^\s'"\\,;&}}]+"#,
                secret_key_prefix(SECRET_KEYS_BARE)
            )),
            "${1}<REDACTED>",
        ),
    ]
}

static REDACT_RE: OnceLock<RedactRegexes> = OnceLock::new();

fn redact_regexes() -> &'static RedactRegexes {
    REDACT_RE.get_or_init(|| RedactRegexes {
        auth_header: Regex::new(r"(?i)(authorization:\s*)(bearer|basic|token)\s+[^\s'\x22]+")
            .expect("valid auth header regex"),
        bearer: Regex::new(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]+").expect("valid bearer regex"),
        basic_auth_flag: Regex::new(r"(-u\s+)[^\s]+:[^\s]+").expect("valid basic auth flag regex"),
        // Userinfo ends at the LAST `@` before the host, so the password class
        // must allow `@`; the old `[^/\s:@]+` anchored on the first `@` and
        // left the tail of an `@`-bearing password in every redact() sink
        // (published commands, response excerpts, evidence node fields).
        // Any scheme: Pick's own connector hosts are wss:// and grpc:// URLs.
        // Quotes and backslashes end the match so it cannot run across fields
        // of a compact JSON line and swallow the host.
        url_userinfo: Regex::new(r#"(?i)([a-z][a-z0-9+.-]*://)[^/\s"'\\]*:[^/\s"'\\]*@"#)
            .expect("valid url userinfo regex"),
        password_flag: Regex::new(
            r"(?i)(--password[=\s]+|--token[=\s]+|--api[_-]?key[=\s]+)[^\s]+",
        )
        .expect("valid password flag regex"),
        cookie_header: Regex::new(r"(?i)(cookie:\s*)[^\r\n]+").expect("valid cookie regex"),
        set_cookie: Regex::new(r"(?i)(set-cookie:\s*)[^\r\n]+").expect("valid set-cookie regex"),
        long_hex: Regex::new(r"\b[0-9a-fA-F]{32,}\b").expect("valid long hex regex"),
        long_b64: Regex::new(r"\b[A-Za-z0-9+/]{40,}={0,2}\b").expect("valid long base64 regex"),
        secret_values: secret_value_regexes(),
        // header.payload.signature, base64url. Runs before the long-hex and
        // long-base64 passes, which only catch fragments of it. No leading
        // `\b`: in a JSON log line the token may follow an escaped `\n`.
        jwt: Regex::new(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
            .expect("valid jwt regex"),
    })
}

/// Marker used by [`redact`] and [`redact_known_secret`]. Public so callers
/// building additional pattern layers on top of `redact` (e.g. the linpeas
/// free-text scrub) reuse the same marker instead of inventing their own.
pub const REDACTION: &str = "<REDACTED>";

/// Scrub a *known* secret value from `text` by exact substring, replacing it
/// with the same [`REDACTION`] marker [`redact`] uses. An empty `secret` is a
/// no-op.
///
/// This is the by-value counterpart to [`redact`]'s pattern matching: use it
/// wherever the exact injected credential is known — differential-authz
/// identity runs (#317) — so an odd-shaped header value that no regex catches
/// (`X-Api-Id: ab12cd`) is still removed before the text crosses a boundary.
/// Unlike a command line, raw process output (`stdout`/`stderr`) is unescaped,
/// so an exact match here is complete, not best-effort.
pub fn redact_known_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_string()
    } else {
        text.replace(secret, REDACTION)
    }
}

/// Redact a single argv element for logging.
///
/// This is the structured (per-argument) counterpart to formatting the whole
/// argv into one string and pattern-scrubbing it: each *known* secret (the
/// injected credential of a differential-authz identity run, pick#314/#317, or
/// a password, cookie or token a tool put on its command line) is scrubbed
/// from this argument by exact substring FIRST, so a value no regex catches
/// (`X-Api-Id: ab12cd`, a bare `-p` password) is still removed. The pattern-based
/// [`redact`] then runs as defense in depth (user-supplied creds in the same
/// argument, or a secret the caller did not know about). Arguments that carry
/// neither a known secret nor a secret-shaped pattern are returned
/// semantically unchanged, keeping them fully visible for debuggability —
/// structured redaction, not blanket argument dropping (pick#335).
///
/// `known_secrets` are scrubbed longest first, so a secret that contains a
/// shorter one is removed whole instead of leaving its tail behind.
#[must_use]
pub fn redact_arg(arg: &str, known_secrets: &[&str]) -> String {
    let mut secrets = known_secrets.to_vec();
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let value_scrubbed = secrets.iter().fold(arg.to_string(), |acc, secret| {
        redact_known_secret(&acc, secret)
    });
    redact(&value_scrubbed)
}

/// Long flags whose next argument is a credential for every tool that takes
/// them. Tools pass the flag and its value as two arguments, so the
/// flag-and-value patterns in [`redact`] never see them together. Short flags
/// stay with the tool, which marks its own secrets: `-p` is a password for
/// hydra but a port list for nmap.
const SECRET_VALUE_FLAGS: &[&str] = &[
    "--password",
    "--passwd",
    "--cookie",
    "--token",
    "--api-token",
    "--api-key",
    "--apikey",
    "--auth-cred",
    "-hashes",
];

fn is_secret_value_flag(arg: &str) -> bool {
    SECRET_VALUE_FLAGS
        .iter()
        .any(|flag| arg.eq_ignore_ascii_case(flag))
}

/// Redact an argument vector for logging, one element at a time.
///
/// Each argument is passed through [`redact_arg`] individually so non-secret
/// arguments stay fully visible as discrete list items instead of being
/// dropped or blurred into one scrubbed blob (pick#335). The argument after a
/// secret flag (`--password`, `--cookie`, `-hashes`, ...) is replaced whole, and
/// so is the value of `--cookie=<value>`, even when no caller marked it.
#[must_use]
pub fn redact_args(args: &[&str], known_secrets: &[&str]) -> Vec<String> {
    let mut previous: Option<&str> = None;
    args.iter()
        .map(|arg| {
            let logged = if previous.is_some_and(is_secret_value_flag) {
                REDACTION.to_string()
            } else {
                match arg.split_once('=') {
                    Some((flag, value)) if is_secret_value_flag(flag) && !value.is_empty() => {
                        format!("{flag}={REDACTION}")
                    }
                    _ => redact_arg(arg, known_secrets),
                }
            };
            previous = Some(arg);
            logged
        })
        .collect()
}

/// Scrub likely secrets from an exact command so it is safe to publish.
///
/// This runs at emit time so tool authors can't forget. It errs on the side
/// of over-redaction — a redacted command may not be directly runnable, but
/// a senior reviewer can still tell what structure was executed.
pub fn redact(input: &str) -> String {
    let re = redact_regexes();
    let s = input.to_string();
    let s = re
        .auth_header
        .replace_all(&s, format!("${{1}}${{2}} {REDACTION}").as_str());
    let s = re
        .bearer
        .replace_all(&s, format!("Bearer {REDACTION}").as_str());
    let s = re
        .basic_auth_flag
        .replace_all(&s, format!("${{1}}{REDACTION}").as_str());
    let s = re
        .url_userinfo
        .replace_all(&s, format!("${{1}}{REDACTION}@").as_str());
    let s = re
        .password_flag
        .replace_all(&s, format!("${{1}}{REDACTION}").as_str());
    let s = re
        .cookie_header
        .replace_all(&s, format!("${{1}}{REDACTION}").as_str());
    let s = re
        .set_cookie
        .replace_all(&s, format!("${{1}}{REDACTION}").as_str());
    let s = re
        .secret_values
        .iter()
        .fold(s.into_owned(), |acc, (regex, replacement)| {
            regex.replace_all(&acc, *replacement).into_owned()
        });
    let s = re.jwt.replace_all(&s, REDACTION);
    let s = re.long_hex.replace_all(&s, REDACTION);
    let s = re.long_b64.replace_all(&s, |caps: &regex::Captures| {
        let run = &caps[0];
        if lowercase_path(run) {
            run.to_string()
        } else {
            REDACTION.to_string()
        }
    });
    s.into_owned()
}

/// Longest `/`-separated segment a kept lowercase path may have, exclusive.
/// Path components are short words; a token in a URL path (a reset link, an
/// invite code) is one long segment.
const PATH_SEGMENT_LIMIT: usize = 24;

/// True for a `long_b64` match that is a file path, not encoded data: no
/// uppercase letter or `+`, and every `/`-separated segment shorter than
/// [`PATH_SEGMENT_LIMIT`]. A nuclei template path such as
/// `templates/http/exposures/configs/grafana` is 40 base64-alphabet characters
/// but is evidence, not a secret.
///
/// - Random base64 of that length has an uppercase letter with near
///   certainty, so a base64 value is still redacted even when it contains `/`.
/// - Lowercase base32 and base36 tokens have no uppercase letter, so the
///   segment limit is what redacts them, for example the token in
///   `/account/reset/k3j9x2m7q4w8z1v6b5n0t3r7y2u9p4s8`. A token shorter than
///   the limit is not caught.
/// - A run of 40 or more characters with every segment under the limit has a
///   `/`, so a lowercase run without one is always redacted.
/// - A mixed-case path is over-redacted, the safe direction.
fn lowercase_path(run: &str) -> bool {
    !run.chars().any(|c| c.is_ascii_uppercase() || c == '+')
        && run
            .split('/')
            .all(|segment| segment.len() < PATH_SEGMENT_LIMIT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_strips_authorization_bearer_header() {
        let cmd =
            r#"curl -H "Authorization: Bearer abc.def.ghi_SECRET_xyz" https://api.example.com"#;
        let out = redact(cmd);
        assert!(out.contains(REDACTION));
        assert!(!out.contains("SECRET_xyz"));
    }

    #[test]
    fn redact_strips_basic_auth_flag() {
        let cmd = "curl -u admin:hunter2 https://internal.example.com";
        let out = redact(cmd);
        assert!(!out.contains("hunter2"));
        assert!(out.contains(REDACTION));
    }

    #[test]
    fn redact_strips_url_userinfo() {
        let cmd = "git clone https://alice:s3cret@github.com/org/repo.git";
        let out = redact(cmd);
        assert!(!out.contains("s3cret"));
        assert!(!out.contains("alice:"));
    }

    /// Regression (pick#438): userinfo ends at the LAST `@` before the host, so
    /// a password containing `@` must be fully redacted. The prior first-`@`
    /// anchor left the password tail in every redact() sink.
    #[test]
    fn redact_strips_url_userinfo_with_at_in_password() {
        let out = redact("curl https://admin:Tr0ub@dor99@db.internal:5432/app");
        assert!(!out.contains("dor99"), "leaked password tail: {out}");
        assert!(!out.contains("Tr0ub"), "leaked password head: {out}");
        // Host survives for reviewer context.
        assert!(out.contains("db.internal"), "host lost: {out}");
    }

    #[test]
    fn redact_strips_long_hex_token() {
        let cmd = "curl -H 'X-API-Key: 0123456789abcdef0123456789abcdef0123456789abcdef' https://api.example.com";
        let out = redact(cmd);
        assert!(!out.contains("0123456789abcdef0123456789abcdef"));
    }

    #[test]
    fn redact_strips_password_flag() {
        let cmd = "nuclei --password supersecret123 -u https://target.example.com";
        let out = redact(cmd);
        assert!(!out.contains("supersecret123"));
    }

    #[test]
    fn redact_strips_cookie_header() {
        let cmd = r#"curl -H "Cookie: session=abc123; remember=deadbeef" https://app.example.com"#;
        let out = redact(cmd);
        assert!(!out.contains("abc123"));
        assert!(!out.contains("deadbeef"));
    }

    #[test]
    fn redact_strips_env_secret_assignment() {
        let cmd = "API_KEY=sk-live-xyz-1234567890 curl https://api.example.com";
        let out = redact(cmd);
        assert!(!out.contains("sk-live-xyz-1234567890"));
    }

    /// JSON puts a closing quote between the key and the colon, and a JSON
    /// log line escapes it again (`\"auth_token\":\"...\"`). Both forms must
    /// redact, or a config dumped into a log line leaks its token (pick#476).
    #[test]
    fn redact_strips_json_key_secrets_plain_and_escaped() {
        let plain = r#"{"host":"wss://studio.example.com","auth_token":"fake-token-value-1"}"#;
        let out = redact(plain);
        assert!(
            !out.contains("fake-token-value-1"),
            "plain JSON leaked: {out}"
        );
        assert!(out.contains("studio.example.com"), "host lost: {out}");

        let escaped = r#"{"fields":{"message":"cfg {\"auth_token\":\"fake-token-value-2\"}"}}"#;
        let out = redact(escaped);
        assert!(
            !out.contains("fake-token-value-2"),
            "escaped JSON leaked: {out}"
        );

        let spaced = r#"{"api_key" : "fake-key-value-3", "password":"fake-pass-4"}"#;
        let out = redact(spaced);
        assert!(!out.contains("fake-key-value-3"), "{out}");
        assert!(!out.contains("fake-pass-4"), "{out}");
    }

    /// A bare JWT's header segment is under the 40-char base64 floor and its
    /// segments are base64url (`-`, `_`), so the generic patterns leave parts
    /// of it behind. Built from parts so no JWT literal sits in the source.
    #[test]
    fn redact_strips_bare_jwt() {
        let jwt = [
            "eyJhbGciOiJIUzI1NiJ9",
            "eyJzdWIiOiJmYWtlLXVzZXIifQ",
            "ZmFrZS1zaWduYXR1cmUtdmFsdWU_-x",
        ]
        .join(".");
        let out = redact(&format!("connecting with {jwt} to studio"));
        for part in jwt.split('.') {
            assert!(!out.contains(part), "JWT segment {part} leaked: {out}");
        }
        assert!(out.contains("connecting with"), "{out}");
        assert!(out.contains("to studio"), "{out}");
    }

    /// Pick's connector hosts are wss:// and grpc:// URLs, not only http(s).
    #[test]
    fn redact_strips_userinfo_for_any_url_scheme() {
        for url in [
            "wss://alice:fake-pass-5@studio.example.com/ws",
            "grpc://bob:fake-pass-6@studio.example.com:443",
        ] {
            let out = redact(url);
            assert!(!out.contains("fake-pass"), "userinfo leaked: {out}");
            assert!(out.contains("studio.example.com"), "host lost: {out}");
        }
    }

    /// A quoted value runs to its closing quote, and a bare password runs to
    /// the end of the line: stopping at the first space leaked the rest of a
    /// passphrase (`Password: correct horse battery`, as autopwn logs a
    /// cracked one).
    #[test]
    fn redact_strips_secrets_containing_spaces() {
        for (input, leaked) in [
            ("  Password: correct horse battery", "horse"),
            (r#"{"password":"my secret pass"}"#, "secret pass"),
            (
                r#"{"m":"cfg {\"passphrase\":\"two words here\"}"}"#,
                "words here",
            ),
            ("api_key='spaced key value'", "key value"),
            (
                r#"{"message":"  Password: correct horse battery","level":"INFO"}"#,
                "battery",
            ),
        ] {
            let out = redact(input);
            assert!(
                !out.contains(leaked),
                "{leaked:?} leaked from {input:?}: {out}"
            );
        }
        // The bare form stops at the end of the JSON string, so the rest of a
        // log record survives.
        let out = redact(r#"{"message":"Password: hunter2 x","level":"INFO"}"#);
        assert!(out.contains(r#""level":"INFO""#), "{out}");
    }

    #[test]
    fn redact_strips_more_secret_key_names_and_json_auth_headers() {
        for input in [
            r#"{"authorization":"Basic ZmFrZTpwYXNz"}"#,
            r#"{"cookie":"sid=fake-sid-value"}"#,
            r#"{"set-cookie":"sid=fake-sid-value"}"#,
            r#"{"secret_key":"fake-secret-key-1"}"#,
            r#"{"secretAccessKey":"fake-secret-key-1"}"#,
            r#"{"private_key":"fake-secret-key-1"}"#,
            "PASSPHRASE=fake-secret-key-1",
        ] {
            let out = redact(input);
            for leaked in ["ZmFrZTpwYXNz", "fake-sid-value", "fake-secret-key-1"] {
                assert!(!out.contains(leaked), "{leaked} leaked from {input}: {out}");
            }
        }
    }

    /// Compact JSON has no whitespace between fields; userinfo matching must
    /// not run across quotes from one field into another and eat the host.
    #[test]
    fn redact_keeps_hosts_in_compact_json() {
        let line = r#"{"url":"wss://studio.example.com:443","owner":"a@b.example"}"#;
        assert_eq!(redact(line), line);
    }

    /// In a JSON log line a message's newline is the two characters `\n`, so
    /// a JWT right after it has a word character in front.
    #[test]
    fn redact_strips_jwt_after_an_escaped_newline() {
        let jwt = ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJ4In0", "c2lnbmF0dXJl"].join(".");
        let out = redact(&format!(r#"{{"message":"issued\n{jwt}"}}"#));
        assert!(!out.contains("eyJzdWIiOiJ4In0"), "{out}");
    }

    #[test]
    fn redact_leaves_token_lookalike_keys_alone() {
        let line = r#"{"tokens_used":42,"token_type":"bearer","max_tokens":1000}"#;
        assert_eq!(redact(line), line);
    }

    #[test]
    fn redact_preserves_non_secret_content() {
        let cmd = "nmap -sV -p 1-1024 192.168.1.1";
        let out = redact(cmd);
        assert_eq!(out, cmd);
    }

    #[test]
    fn redact_keeps_a_nuclei_template_path() {
        // The template path nuclei prints in its JSONL result. Its run
        // `templates/http/exposures/configs/grafana` is 40 base64-alphabet
        // characters and was redacted as a base64 secret.
        let line = r#"{"template-id":"grafana-metrics-exposure","template-path":"/data/connector/.local/nuclei-templates/http/exposures/configs/grafana-metrics-exposure.yaml"}"#;
        assert_eq!(redact(line), line);
    }

    #[test]
    fn redact_keeps_long_lowercase_paths() {
        let path = "/usr/share/wordlists/seclists/discovery/webcontent/common.txt";
        assert_eq!(redact(path), path);
    }

    #[test]
    fn redact_strips_long_base64_values() {
        // Mixed case with `/` and `+`: encoded data, redacted.
        let b64 = "aGVsbG8gd29ybGQ/c2VjcmV0K3Rva2VuL3ZhbHVlcw+AbCdEfGh1234==";
        let out = redact(&format!("value {b64} end"));
        assert!(out.contains(REDACTION), "{out}");
        assert!(!out.contains("c2VjcmV0K3Rva2Vu"), "{out}");

        // No `/` at all: still redacted, whatever the case.
        let plain = "QWxhZGRpbjpvcGVuIHNlc2FtZQQWxhZGRpbjpvcGVuIHNlc2FtZQ";
        assert!(redact(plain).contains(REDACTION));

        // Upper case and digits only (a base32-style secret): still redacted.
        let base32 = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
        assert!(redact(base32).contains(REDACTION));

        // Short segments but an upper-case letter: not a lowercase path,
        // redacted.
        let slashed = "abcdefghij/klmnopqrst/uvwxyzabcd/efghijklmQ";
        assert!(redact(slashed).contains(REDACTION));

        // Short segments but a `+`: not a path, redacted.
        let plus = "abcdefghij/klmnopqrst/uvwxyz+abc/efghijklmn";
        assert!(redact(&format!("x {plus} y")).contains(REDACTION));

        // Lowercase with no `/` at all (a lowercase base32 secret): redacted.
        let lower = "mfrggzdfmztwq2lknnwg23tpobyxe43uov3ho6dz";
        assert!(redact(&format!("x {lower} y")).contains(REDACTION));
    }

    /// Review of pick#662: lowercase base36/base32 tokens in URL paths have no
    /// uppercase letter, so they must be caught by their length. Both were
    /// redacted before the lowercase-path rule and must stay redacted.
    #[test]
    fn redact_strips_lowercase_tokens_in_url_paths() {
        for (url, token) in [
            (
                "https://app.example.com/account/reset/k3j9x2m7q4w8z1v6b5n0t3r7y2u9p4s8",
                "k3j9x2m7q4w8z1v6b5n0t3r7y2u9p4s8",
            ),
            (
                "http://h.example.com/invite/mfrggzdfmztwq2lknnwg23tpobyxe43uov3ho6dzpi2dgnbv",
                "mfrggzdfmztwq2lknnwg23tpobyxe43uov3ho6dzpi2dgnbv",
            ),
        ] {
            let out = redact(url);
            assert!(out.contains(REDACTION), "{out}");
            assert!(!out.contains(token), "{out}");
        }
    }

    #[test]
    fn truncate_excerpt_below_limit_is_identity() {
        let s = "hello world";
        assert_eq!(truncate_excerpt(s), s);
    }

    #[test]
    fn truncate_excerpt_over_limit_appends_marker() {
        // Use a string that won't match any redaction patterns
        let s = format!("HTTP Response: {}", "x ".repeat(RAW_RESPONSE_MAX_BYTES));
        let out = truncate_excerpt(&s);
        assert!(out.ends_with(TRUNCATION_MARKER));
        assert!(out.len() < s.len() + TRUNCATION_MARKER.len() + 4);
    }

    #[test]
    fn truncate_excerpt_respects_utf8_boundaries() {
        // Construct a string whose nth byte lands mid-char.
        let prefix = "a".repeat(RAW_RESPONSE_MAX_BYTES - 1);
        let s = format!("{prefix}中文"); // multi-byte char crosses the limit
        let out = truncate_excerpt(&s);
        // Must not panic, must be valid UTF-8 (all Rust Strings are), and
        // must be truncated since input exceeded the limit.
        assert!(out.ends_with(TRUNCATION_MARKER));
    }

    #[test]
    fn truncate_excerpt_redacts_bearer_token() {
        let response = "HTTP/1.1 200 OK\nAuthorization: Bearer sk-abc123def456ghi789\nContent-Type: application/json";
        let out = truncate_excerpt(response);
        assert!(!out.contains("sk-abc123def456ghi789"));
        assert!(out.contains(REDACTION));
    }

    #[test]
    fn truncate_excerpt_redacts_basic_auth() {
        let response = "Request: curl -u admin:hunter2 https://api.example.com\nStatus: 200";
        let out = truncate_excerpt(response);
        assert!(!out.contains("hunter2"));
        assert!(out.contains(REDACTION));
    }

    #[test]
    fn truncate_excerpt_redacts_cookie_header() {
        let response =
            "GET /api HTTP/1.1\nCookie: session=abc123; remember=deadbeef\nHost: api.example.com";
        let out = truncate_excerpt(response);
        assert!(!out.contains("abc123"));
        assert!(!out.contains("deadbeef"));
        assert!(out.contains(REDACTION));
    }

    #[test]
    fn truncate_excerpt_redacts_long_hex_tokens() {
        let response = "API Key: 0123456789abcdef0123456789abcdef0123456789abcdef";
        let out = truncate_excerpt(response);
        assert!(!out.contains("0123456789abcdef0123456789abcdef"));
        assert!(out.contains(REDACTION));
    }

    #[test]
    fn truncate_excerpt_redacts_env_secrets() {
        let response = "Environment: API_KEY=sk-live-xyz-1234567890\nStatus: starting";
        let out = truncate_excerpt(response);
        assert!(!out.contains("sk-live-xyz-1234567890"));
        assert!(out.contains(REDACTION));
    }

    #[test]
    fn truncate_excerpt_preserves_non_secret_content() {
        let response = "Nmap scan report for 192.168.1.1\nPort 443/tcp open https";
        let out = truncate_excerpt(response);
        assert_eq!(out, response); // No secrets, should be unchanged
    }

    #[test]
    fn probe_command_from_exact_derives_effective_command() {
        let p = ProbeCommand::from_exact("curl -u admin:hunter2 https://x.example.com");
        assert_eq!(p.command, "curl -u admin:hunter2 https://x.example.com");
        assert!(!p.effective_command.contains("hunter2"));
    }

    #[test]
    fn probe_command_raw_command_never_serializes() {
        // #317 review CRITICAL: the raw `command` can carry an injected
        // credential (e.g. `-H "Authorization: Bearer <token>"` from a
        // differential-authz identity run). It must never cross the wire; only
        // the redacted `effective_command` may. Guards the leak by construction
        // — removing `#[serde(skip_serializing)]` on `command` turns this red.
        let secret = "Bearer sk-super-secret-token-abcdef1234567890";
        let raw = format!(r#"curl -H "Authorization: {secret}" https://target.example"#);
        let p = ProbeCommand::from_exact(&raw);

        // In memory the exact command is retained for local traceability.
        assert!(p.command.contains(secret), "in-memory command retained");

        // On the wire it must be gone: no `command` key, and the secret must not
        // appear anywhere in the serialized form (effective_command is redacted).
        let wire = serde_json::to_value(&p).expect("serialize");
        assert!(
            wire.get("command").is_none(),
            "raw command must not serialize: {wire}"
        );
        let wire_str = serde_json::to_string(&p).expect("serialize");
        assert!(
            !wire_str.contains("sk-super-secret-token-abcdef1234567890"),
            "secret leaked onto the wire: {wire_str}"
        );
    }

    #[test]
    fn probe_command_deserializes_legacy_wire_with_command_present() {
        // #317 H2 back-compat: `command` gained `#[serde(skip_serializing,
        // default)]`, so evidence files persisted BEFORE this change still carry
        // a `command` key. They must deserialize cleanly (serde consumes the key
        // via the field, applying `default` only when absent) — never error on a
        // replayed old-format file. The redacted `effective_command` is what
        // downstream reads, and it survives regardless.
        let legacy = r#"{
            "command": "curl -H \"Authorization: Bearer old-secret\" https://x.example",
            "effective_command": "curl -H \"Authorization: <REDACTED>\" https://x.example"
        }"#;
        let back: ProbeCommand = serde_json::from_str(legacy).expect("legacy wire deserializes");
        assert_eq!(
            back.effective_command,
            r#"curl -H "Authorization: <REDACTED>" https://x.example"#
        );
        // A new-format file (no `command` key) also deserializes, defaulting to "".
        let current = r#"{"effective_command":"nmap -sV 10.0.0.1"}"#;
        let back2: ProbeCommand = serde_json::from_str(current).expect("current wire deserializes");
        assert_eq!(back2.command, "");
        assert_eq!(back2.effective_command, "nmap -sV 10.0.0.1");
    }

    #[test]
    fn from_exact_redacting_secret_scrubs_arbitrary_shape_by_value() {
        // #317 review #3: a known secret is scrubbed by exact substring BEFORE
        // pattern redaction, so it never lands in effective_command even when its
        // shape defeats every regex (short, non-hex, non-keyword header value).
        let secret = "X-Api-Id: ab12cd";
        let cmd = format!(r#"curl -H "{secret}" https://x.test"#);

        // Precondition: pattern redaction alone does not catch this shape.
        assert!(redact(&cmd).contains("ab12cd"));

        let pc = ProbeCommand::from_exact_redacting_secret(cmd, secret);
        assert!(
            !pc.effective_command.contains("ab12cd"),
            "known secret leaked: {}",
            pc.effective_command
        );
        assert!(pc.effective_command.contains(REDACTION));
        assert!(
            pc.command.contains("ab12cd"),
            "exact form retained in-memory"
        );
    }

    #[test]
    fn from_exact_redacting_empty_secret_falls_back_to_pattern_only() {
        // An anonymous identity injects no secret; the empty-secret path must not
        // blank the whole command (empty substring replace) — it just pattern-redacts.
        let pc = ProbeCommand::from_exact_redacting_secret("curl https://x.test", "");
        assert_eq!(pc.effective_command, "curl https://x.test");
    }

    #[test]
    fn redact_known_secret_scrubs_exact_value_and_no_ops_on_empty() {
        // The shared by-value scrub (used for both effective_command and, at the
        // tool layer, stdout/stderr). Removes the exact value regardless of shape;
        // an empty secret is a no-op (never a corrupting empty-substring replace).
        let secret = "X-Api-Id: ab12cd";
        let scrubbed = redact_known_secret(&format!("reflected: {secret} end"), secret);
        assert!(
            !scrubbed.contains("ab12cd"),
            "value not scrubbed: {scrubbed}"
        );
        assert!(scrubbed.contains(REDACTION));

        assert_eq!(
            redact_known_secret("nothing to hide", ""),
            "nothing to hide",
            "empty secret must be a no-op"
        );
    }

    // --- structured per-argument log redaction (pick#335) ------------------

    #[test]
    fn redact_arg_scrubs_known_secret_of_exotic_shape() {
        // An injected header value that defeats every redact() regex must still
        // be removed from the loggable argument when the secret is known.
        let secret = "X-Api-Id: ab12cd";
        let arg = "X-Api-Id: ab12cd";
        assert!(
            redact(arg).contains("ab12cd"),
            "precondition: shape is not caught by pattern redaction"
        );
        let logged = redact_arg(arg, &[secret]);
        assert!(!logged.contains("ab12cd"), "known secret leaked: {logged}");
        assert!(logged.contains(REDACTION));
    }

    #[test]
    fn redact_arg_keeps_non_secret_args_fully_visible() {
        // Structured redaction must not blur or drop arguments that carry no
        // secret — debuggability of the non-secret parts is the point.
        let secret = "X-Api-Id: ab12cd";
        let args = ["-sS", "-p-", "10.0.0.1"];
        for arg in args {
            assert_eq!(
                redact_arg(arg, &[secret]),
                arg,
                "non-secret arg must survive verbatim"
            );
        }
    }

    #[test]
    fn redact_args_redacts_only_the_credential_bearing_element() {
        let secret = "Cookie: sid=ab12cd";
        let args = ["-H", secret, "https://target.example", "-k"];
        let logged = redact_args(&args, &[secret]);
        assert_eq!(
            logged.len(),
            args.len(),
            "arg count preserved (no dropping)"
        );
        assert_eq!(logged[0], "-H", "flag name stays visible");
        assert!(
            !logged[1].contains("ab12cd"),
            "secret arg scrubbed: {}",
            logged[1]
        );
        assert_eq!(logged[2], "https://target.example");
        assert_eq!(logged[3], "-k");
    }

    #[test]
    fn redact_args_without_known_secret_still_pattern_redacts() {
        // Defense in depth: when no injected secret is known (ordinary run),
        // secret-SHAPED args still go through the pattern redactor. A standalone
        // `user:pass` value is NOT caught (the `-u` regex needs the flag in the
        // same string — exactly why by-value scrubbing matters for identity
        // runs), so use a long-hex token shape the pattern redactor does catch.
        let token = "a".repeat(40);
        let logged = redact_args(&["--token", &token], &[]);
        assert!(!logged[1].contains(&token), "pattern miss: {}", logged[1]);
        assert!(logged[1].contains(REDACTION));
    }

    #[test]
    fn redact_arg_none_and_empty_secret_behave_identically() {
        // None (no identity) and an anonymous identity (empty secret) must not
        // corrupt the argument — both fall back to pattern-only redaction.
        let arg = "just an ordinary argument";
        assert_eq!(redact_arg(arg, &[]), arg);
        assert_eq!(redact_arg(arg, &[""]), arg);
    }

    #[test]
    fn redact_args_scrubs_every_known_secret() {
        // A tool can put several credentials on one command line (a password
        // and a hash, a cookie and a token). Each is scrubbed by value, and a
        // secret that contains a shorter one goes whole, leaving no tail.
        let args = [
            "-p",
            "Summer2024x",
            "-H",
            "lm:nt",
            "CORP/admin:Summer2024x!@dc01",
        ];
        let logged = redact_args(&args, &["Summer2024x", "Summer2024x!", "lm:nt"]).join(" ");
        for (i, secret) in ["Summer2024x", "lm:nt", "!@dc01"].iter().enumerate() {
            assert!(!logged.contains(secret), "secret {i} survived");
        }
        assert!(
            logged.contains("CORP/admin:"),
            "non-secret part kept: {logged}"
        );
        assert!(logged.contains("@dc01"), "host kept: {logged}");
    }

    #[test]
    fn redact_args_redacts_the_value_after_a_secret_flag() {
        // Tools pass a flag and its value as two arguments, so no
        // flag-and-value pattern sees them together; the value goes on the
        // flag alone, in any letter case.
        for flag in [
            "--password",
            "--COOKIE",
            "--api-token",
            "--token",
            "-hashes",
            "--auth-cred",
        ] {
            let logged = redact_args(&[flag, "plainvalue", "target"], &[]);
            assert_eq!(logged, [flag, REDACTION, "target"], "after {flag}");
            let joined = format!("{flag}=plainvalue");
            let logged = redact_args(&[joined.as_str(), "target"], &[]);
            assert_eq!(logged, [format!("{flag}={REDACTION}").as_str(), "target"]);
        }
    }

    #[test]
    fn redact_args_keeps_ambiguous_short_flag_values() {
        // `-p` is a port list for nmap, so it is never redacted on the flag
        // alone; a tool that passes a password with `-p` marks it instead.
        let logged = redact_args(&["-sS", "-p", "22,80", "10.0.0.1"], &[]);
        assert_eq!(logged, ["-sS", "-p", "22,80", "10.0.0.1"]);
    }

    #[test]
    fn identity_attribution_description_survives_the_wire() {
        // #317 review #6: the identity label reaches serialized provenance via the
        // description, so a reviewer can attribute the response to a principal even
        // though the raw command (which carried the injected header) is not serialized.
        let pc = ProbeCommand::from_exact_redacting_secret(
            r#"curl -H "Cookie: sid=secret" https://x.test"#,
            "Cookie: sid=secret",
        )
        .with_description("authenticated as test identity: user_a");
        let p = Provenance::new("shell", "test", pc, "");

        let wire = serde_json::to_string(&p).expect("serialize");
        assert!(wire.contains("authenticated as test identity: user_a"));
        assert!(
            !wire.contains("sid=secret"),
            "secret leaked on the wire: {wire}"
        );
    }

    #[test]
    fn provenance_new_roundtrips_through_serde() {
        let p = Provenance::new(
            "nmap",
            "7.95",
            ProbeCommand::from_exact("nmap -sV 192.168.1.1"),
            "Nmap scan report for 192.168.1.1",
        );
        let json = serde_json::to_string(&p).unwrap();
        let back: Provenance = serde_json::from_str(&json).unwrap();
        assert_eq!(back.underlying_tool, "nmap");
        assert_eq!(back.tool_version, "7.95");
        assert_eq!(back.probe_commands.len(), 1);
    }
}

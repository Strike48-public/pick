//! Credentials a tool was called with, kept for the length of the tool run so
//! the command layer can scrub them from its log lines by value.
//!
//! Tools put passwords, hashes, cookies and tokens on the command line of the
//! binary they run (`hydra -p <password>`, `sqlmap --cookie <value>`). The
//! command layer logs each argument after pattern redaction, and a bare value
//! matches no pattern, so it reached the log in clear text (pick#685).
//! [`crate::tools::ToolRegistry::execute`] collects the sensitive parameter
//! values with [`from_params`] and runs the tool inside [`scope`]; the command
//! layer reads them back with [`current`]. No tool has to mark its own
//! secrets, and a new tool with a `password` parameter is covered as it is.
//!
//! This covers log lines only. Discovered credentials that a tool reports as
//! findings are evidence and are kept (pick#313).

use std::future::Future;

use serde_json::Value;

/// Values shorter than this are not scrubbed: replacing a one or two
/// character value everywhere would mangle unrelated text in every log line.
/// Short enough to keep the common short pentest passwords (`toor`, `admin`).
const MIN_TOOL_SECRET_LEN: usize = 4;

tokio::task_local! {
    static TOOL_SECRETS: Vec<String>;
}

/// Whether a tool parameter name holds a credential.
/// Hyphens count as underscores, so a header name such as `X-Auth-Token`
/// matches like `x_auth_token`.
fn is_secret_param(key: &str) -> bool {
    let key = key.to_ascii_lowercase().replace('-', "_");
    matches!(
        key.as_str(),
        "password"
            | "passwords"
            | "passwd"
            | "pass"
            | "hash"
            | "hashes"
            | "nthash"
            | "nt_hash"
            | "ntlm_hash"
            | "cookie"
            | "cookies"
            | "secret"
            | "token"
            | "api_token"
            | "api_key"
            | "apikey"
            | "auth_token"
            | "auth_cred"
            | "authorization"
            | "bearer"
            | "credential"
            | "credentials"
            | "passphrase"
            | "private_key"
            | "secret_key"
            | "access_key"
            | "session_id"
            | "community"
    ) || ["_password", "_passwd", "_token", "_secret", "_passphrase"]
        .iter()
        .any(|suffix| key.ends_with(suffix))
}

/// The password inside a `user:password@host` value (the impacket target
/// shape `CORP/admin:password@10.0.0.5`, or URL userinfo), if there is one.
fn userinfo_password(value: &str) -> Option<&str> {
    if value.chars().any(char::is_whitespace) {
        return None;
    }
    let (before_host, _) = value.rsplit_once('@')?;
    let userinfo = before_host
        .split_once("://")
        .map_or(before_host, |(_, rest)| rest);
    let (_, password) = userinfo.split_once(':')?;
    (!password.is_empty()).then_some(password)
}

/// The passwords an impacket `target` can hold. The tools take
/// `[[domain/]user[:password]@]host`, and GetUserSPNs takes
/// `domain/user[:password]` with no host. Nothing in the value says which one
/// it is, so `corp/alice:a@b` yields both `a` and `a@b`: losing a host from a
/// log line is better than logging a password. Unlike [`userinfo_password`]
/// this allows whitespace, since the value is a target and not prose.
fn target_passwords(target: &str) -> Vec<String> {
    if target.contains("://") {
        return userinfo_password(target)
            .map(str::to_string)
            .into_iter()
            .collect();
    }
    let Some((account, rest)) = target.split_once(':') else {
        return Vec::new();
    };
    let mut passwords = Vec::new();
    if let Some((password, _host)) = rest.rsplit_once('@') {
        passwords.push(password.to_string());
    }
    if account.contains('/') {
        passwords.push(rest.to_string());
    }
    passwords
}

fn collect(value: &Value, under_secret_key: bool, out: &mut Vec<String>) {
    match value {
        Value::String(s) if under_secret_key => out.push(s.clone()),
        Value::String(s) => out.extend(userinfo_password(s).map(str::to_string)),
        Value::Number(n) if under_secret_key => out.push(n.to_string()),
        Value::Array(items) => items
            .iter()
            .for_each(|item| collect(item, under_secret_key, out)),
        // Everything under a credential key is a credential, at any depth
        // (`"cookies": {"session": "..."}`).
        Value::Object(map) => map.iter().for_each(|(key, item)| match item {
            Value::String(s) if key == "target" && !under_secret_key => {
                out.extend(target_passwords(s));
            }
            _ => collect(item, under_secret_key || is_secret_param(key), out),
        }),
        _ => {}
    }
}

/// The credential values in a tool's parameters: every string under a
/// credential key (`password`, `hashes`, `cookie`, `api_token`, ...), at any
/// depth, and the password inside a `target` or any `user:password@host` string.
#[must_use]
pub fn from_params(params: &Value) -> Vec<String> {
    let mut secrets = Vec::new();
    collect(params, false, &mut secrets);
    // A pasted key often ends in a newline that a tool drops when it repeats
    // the key, so match without the surrounding whitespace.
    for secret in &mut secrets {
        *secret = secret.trim().to_string();
    }
    secrets.retain(|s| s.chars().count() >= MIN_TOOL_SECRET_LEN);
    secrets.sort();
    secrets.dedup();
    secrets
}

/// Run `f` with `secrets` added to the ones already in scope, so a tool that
/// runs another tool through the registry keeps the outer ones too.
pub async fn scope<F: Future>(secrets: Vec<String>, f: F) -> F::Output {
    let mut all = current();
    all.extend(secrets);
    TOOL_SECRETS.scope(all, f).await
}

/// The credentials of the tool run this task belongs to; empty outside one.
#[must_use]
pub fn current() -> Vec<String> {
    TOOL_SECRETS.try_with(Clone::clone).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn collects_credential_params_and_skips_the_rest() {
        let params = json!({
            "target": "10.0.0.5",
            "service": "ssh",
            "username": "admin",
            "password": "Summer2024x",
            "port": 22,
            "local_auth": true,
            "hashes": "aad3b435:31d6cfe0",
            "options": {"api_token": "Zz9fakeApiTok", "cookie": ["sid=f4k3s3ss10n"]},
        });
        assert_eq!(
            from_params(&params),
            [
                "Summer2024x",
                "Zz9fakeApiTok",
                "aad3b435:31d6cfe0",
                "sid=f4k3s3ss10n"
            ]
        );
    }

    #[test]
    fn takes_the_password_out_of_a_user_password_at_host_target() {
        let params = json!({"target": "CORP/admin:Pa:ss@word@10.0.0.5"});
        assert_eq!(from_params(&params), ["Pa:ss@word", "Pa:ss@word@10.0.0.5"]);
        let url = json!({"url": "http://admin:hunter22@10.0.0.5/login"});
        assert_eq!(from_params(&url), ["hunter22"]);
        let url_target = json!({"target": "http://admin:hunter22@10.0.0.5/login"});
        assert_eq!(from_params(&url_target), ["hunter22"]);
    }

    /// Both readings of `domain/user:a@b` count: a password and a host, or a
    /// password with an `@` in it and no host (the GetUserSPNs shape).
    #[test]
    fn takes_the_password_out_of_every_impacket_target_shape() {
        let cases = [
            ("corp.local/alice:hunter22", "hunter22"),
            ("corp.local/alice:P@ssw0rd", "P@ssw0rd"),
            ("corp.local/alice:correct horse", "correct horse"),
            ("CORP/admin:correct horse@10.0.0.5", "correct horse"),
            ("CORP/John Smith:hunter22@10.0.0.5", "hunter22"),
            ("admin:correct horse@10.0.0.5", "correct horse"),
        ];
        for (i, (target, password)) in cases.iter().enumerate() {
            let secrets = from_params(&json!({"target": target}));
            assert!(secrets.iter().any(|s| s == password), "target {i}: missed");
        }
    }

    #[test]
    fn leaves_targets_without_a_password_alone() {
        for target in [
            "10.0.0.5:8080",
            "10.0.0.0/24",
            "http://10.0.0.5:8080/admin",
            "10.0.0.5:8080/login",
            "corp.local/alice",
            "CORP/admin@10.0.0.5",
            "fe80::1/64",
        ] {
            assert!(
                from_params(&json!({"target": target})).is_empty(),
                "{target}"
            );
        }
    }

    #[test]
    fn leaves_hosts_emails_and_ports_alone() {
        let params = json!({
            "target": "10.0.0.5:8080",
            "email": "admin@corp.example",
            "ssh": "root@10.0.0.5:22",
            "note": "see admin:secret@host for details",
        });
        assert_eq!(from_params(&params).len(), 0);
    }

    #[test]
    fn everything_under_a_credential_key_counts_at_any_depth() {
        let params = json!({
            "cookies": {"session": "f4k3s3ss10n", "prefs": {"theme": "darkmode"}},
            "headers": {"Authorization": "Bearer abc123", "Accept": "text/html"},
            "pin": 1234,
            "password": 98765432,
        });
        assert_eq!(
            from_params(&params),
            ["98765432", "Bearer abc123", "darkmode", "f4k3s3ss10n"]
        );
    }

    #[test]
    fn skips_values_too_short_to_scrub_safely() {
        let params = json!({"password": "abc", "token": "toor", "secret": "ééé"});
        assert_eq!(from_params(&params), ["toor"]);
    }

    #[test]
    fn surrounding_whitespace_is_not_part_of_the_secret() {
        let params = json!({"private_key": "KEYBODY\n", "password": " pw12 ", "token": " ab "});
        assert_eq!(from_params(&params), ["KEYBODY", "pw12"]);
    }

    #[test]
    fn credential_keys_match_in_any_case_and_with_a_suffix() {
        for key in [
            "Password",
            "DB_PASSWORD",
            "session_token",
            "client_secret",
            "NTHASH",
            "nt_hash",
            "X-Auth-Token",
            "community",
            "passphrase",
        ] {
            assert_eq!(
                from_params(&json!({key: "value1234"})),
                ["value1234"],
                "{key}"
            );
        }
        for key in ["password_list", "hash_file", "keyword", "token_count"] {
            assert!(from_params(&json!({key: "value1234"})).is_empty(), "{key}");
        }
    }

    #[tokio::test]
    async fn secrets_are_visible_inside_the_scope_only() {
        assert!(current().is_empty());
        let inner = scope(vec!["outer-secret".into()], async {
            scope(vec!["inner-secret".into()], async { current() }).await
        })
        .await;
        assert_eq!(inner, ["outer-secret", "inner-secret"]);
        assert!(current().is_empty());
    }
}

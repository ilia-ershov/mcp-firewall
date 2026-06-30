//! Credential redaction is independent of the entropy check. Values can be short,
//! contain whitespace or be plain words, so prefer a field name or format.
use std::borrow::Cow;
use std::sync::LazyLock;

use regex::{Captures, Regex};

use super::REDACTED;

// A short suffix such as "pass" needs a word boundary. Key is case-sensitive
// in camelCase, so that ordinary words such as "monkey" remain unchanged.
const NAME: &str = concat!(
    r"(?:[a-z0-9_.-]*(?:password|passwd|secret(?:[_-]?key)?|token|api[_-]?key|",
    r"access[_-]?key(?:[_-]?id)?|private[_-]?key|[_.-]key|(?-i:[a-z0-9]Key)|session[_-]?id)",
    r"|(?:[a-z0-9_.-]*[0-9_.-])?(?:pass|pwd))"
);

static KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)^(?:{NAME}|(?:proxy-)?authorization|(?:set-)?cookie)$"
    ))
    .unwrap()
});

static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r#"(?i)\b(?P<name>{NAME})["']?[ \t]*[:=][ \t]*"#)).unwrap()
});
static QUOTED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"#).unwrap());
// Treat punctuation as part of a passphrase unless it ends a record or
// introduces another field, e.g. a semicolon-separated connection string.
static END: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"[\r\n]|[;,][ \t]*(?:[\r\n]|$|["']?[a-zA-Z0-9_.-]+["']?[ \t]*[:=])"#).unwrap()
});

pub fn is_key(key: &str) -> bool {
    KEY.is_match(key)
}

fn assignments(text: &str) -> Cow<'_, str> {
    let mut output = String::new();
    let mut copied = 0;
    let mut pos = 0;
    while let Some(c) = ASSIGNMENT.captures_at(text, pos) {
        let field = c.get(0).unwrap();
        let start = field.end();
        let rest = &text[start..];
        let (quote, len) = if let Some(value) = QUOTED.find(rest) {
            (&rest[..1], value.end())
        } else {
            ("", END.find(rest).map_or(rest.len(), |m| m.start()))
        };
        pos = start + len;
        if len == 0 {
            continue;
        }
        // PWD in an environment dump is usually the current working directory.
        let raw = &rest[..len];
        if &c["name"] == "PWD"
            && field.as_str().contains('=')
            && raw.trim_matches(['"', '\'']).starts_with('/')
            && (field.start() == 0 || text[..field.start()].ends_with('\n'))
        {
            continue;
        }
        output.push_str(&text[copied..start]);
        output.push_str(quote);
        output.push_str(REDACTED);
        output.push_str(quote);
        copied = pos;
    }
    if copied == 0 {
        return Cow::Borrowed(text);
    }
    output.push_str(&text[copied..]);
    Cow::Owned(output)
}

static LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?s:-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----)",
        r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b",
        r#"|(?i:https://hooks\.slack\.com/services/)[^\s"'<>]+"#,
        // Keep the scheme, host and path. Remove the entire URL userinfo.
        r#"|(?P<scheme>\b[A-Za-z][A-Za-z0-9+.-]*://)[^:/?#@\s"']*:[^/?#\s"']+@"#,
        r#"|(?P<header>(?i:\b(?:proxy-)?authorization)["']?[ \t]*:[ \t]*["']?(?i:basic|bearer|token)[ \t]+)[^\s"';,]+"#,
        r"|(?P<bearer>(?i:\bbearer)[ \t]+)(?P<token>[A-Za-z0-9._~+/=-]{8,})",
        // Credential fragments in config files or text logs. Never execute them.
        r"|(?P<context>(?i:\b(?:machine\s+\S+|default)\s+login\s+\S+\s+password\s+)",
        r"|\bcurl[ \t]+(?:[^\r\n;|]*?[ \t]+)?(?:-u|--user)[ \t]+",
        r"|\bmysql[ \t]+(?:[^\r\n;|]*?[ \t]+)?-p)",
        r#"(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s"';|]+)"#,
    )).unwrap()
});

fn mask_literal(c: &Captures<'_>) -> String {
    if let Some(token) = c.name("token") {
        let s = token.as_str();
        if s.len() < 20 && !s.bytes().any(|b| b.is_ascii_digit()) {
            return c[0].to_owned();
        }
    }
    if let Some(scheme) = c.name("scheme") {
        return format!("{}{REDACTED}@", scheme.as_str());
    }
    let prefix = c
        .name("header")
        .or_else(|| c.name("bearer"))
        .or_else(|| c.name("context"));
    format!("{}{REDACTED}", prefix.map_or("", |m| m.as_str()))
}

pub fn redact(text: &str) -> Cow<'_, str> {
    let masked = assignments(text);
    match LITERAL.replace_all(&masked, mask_literal) {
        Cow::Borrowed(_) => masked,
        Cow::Owned(output) => Cow::Owned(output),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::inspect;
    use serde_json::json;

    fn masked(input: &str, expected: &str) {
        let expected = expected.replace('•', REDACTED);
        assert_eq!(redact(input), expected);
        let mut data =
            json!({"content":[{"type":"text","text":input}],"structuredContent":{"message":input}});
        inspect(&mut data).unwrap();
        assert_eq!(data["content"][0]["text"], expected);
        assert_eq!(data["structuredContent"]["message"], expected);
    }

    #[test]
    fn short_names_and_key_suffixes_share_text_and_object_rules() {
        for name in [
            "DB_PASS",
            "smtp_pass",
            "SQL_PWD",
            "Pwd",
            "APP_KEY",
            "cache-key",
            "PrimaryKey",
            "AccountKey",
            "SecondaryKey",
            "SharedAccessKey",
            "ENCRYPTION_KEY",
        ] {
            masked(&format!("{name}=sample"), &format!("{name}=•"));
            masked(&format!("{name}: sample text"), &format!("{name}: •"));
            masked(
                &format!(r#"{{"{name}":"sample","ok":true}}"#),
                &format!(r#"{{"{name}":"•","ok":true}}"#),
            );
            let mut value = json!({(name):"sample","ok":true});
            assert!(inspect(&mut value).unwrap());
            assert_eq!(value, json!({(name):REDACTED,"ok":true}));
        }
    }

    #[test]
    fn preserves_record_boundaries_and_whole_passphrases() {
        masked(
            "PASSWORD=two words, with punctuation!\r\nDB_PASS=something\nHOST=demo",
            "PASSWORD=•\r\nDB_PASS=•\nHOST=demo",
        );
        masked(
            "Port=1;Pwd=with spaces;AccountKey=demo;Suffix=local;",
            "Port=1;Pwd=•;AccountKey=•;Suffix=local;",
        );
        masked("APP_KEY=base64:demo123==", "APP_KEY=•");
        masked(
            "PrimaryKey=demo;SecondaryKey=other",
            "PrimaryKey=•;SecondaryKey=•",
        );
        masked("db_pass: 'with ; punctuation, here'", "db_pass: '•'");
    }

    #[test]
    fn auth_headers_have_explicit_context() {
        masked("Authorization: Bearer short", "Authorization: Bearer •");
        masked("authorization:\tBasic abc=", "authorization:\tBasic •");
        masked(
            "Proxy-Authorization: BASIC abcde",
            "Proxy-Authorization: BASIC •",
        );
        masked("Bearer a2345678", "Bearer •");
        masked("Bearer abcdefghijklmnopqrst", "Bearer •");
        masked(
            "Cookie: sessionid=demo; csrftoken=other",
            "Cookie: sessionid=•; csrftoken=•",
        );
        let mut value = json!({"Authorization":"Basic demo","Cookie":"a=b"});
        inspect(&mut value).unwrap();
        assert_eq!(value, json!({"Authorization":REDACTED,"Cookie":REDACTED}));
    }

    #[test]
    fn urls_and_text_logs_use_format_specific_boundaries() {
        masked(
            "DB=postgres://demo:sample@localhost:5432/db",
            "DB=postgres://•@localhost:5432/db",
        );
        masked("redis://:sample@localhost/0", "redis://•@localhost/0");
        masked(
            "machine demo.invalid login user password example",
            "machine demo.invalid login user password •",
        );
        masked(
            "curl -u user:example https://demo.invalid",
            "curl -u • https://demo.invalid",
        );
        masked("mysql -u user -pexample test", "mysql -u user -p• test");
        masked("https://hooks.slack.com/services/DEMO/EXAMPLE/sample", "•");
    }

    #[test]
    fn leaves_ordinary_words_paths_and_flags_intact() {
        for text in [
            "PWD=/home/user",
            "OLDPWD=/tmp",
            "compass=north",
            "bypass=true",
            "trespass=forbidden",
            "monkey=banana",
            "Hockey: the game",
            "password_hint=two words",
            "token_url=https://demo.invalid",
            "the password policy is strict",
            "Bearer authentication is required",
            "Basic information",
            "https://demo.invalid/docs",
            "https://user@demo.invalid",
            "https://demo.invalid:8080",
            "curl https://demo.invalid",
            "mysql -p",
            "machine status: online",
            "Cookie preferences",
            "session_idle=0",
            "echo -pExample",
        ] {
            assert_eq!(redact(text), text);
        }
    }
}

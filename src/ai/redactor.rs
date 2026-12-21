use std::sync::LazyLock;

use regex::Regex;

struct RedactRule {
    regex: Regex,
    replacement: &'static str,
}

static REDACT_RULES: LazyLock<Vec<RedactRule>> = LazyLock::new(|| {
    vec![
        // 1. Multi-line PEM / OpenSSH / PGP private key blocks
        RedactRule {
            regex: Regex::new(
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
            )
            .unwrap(),
            replacement: "[REDACTED_PRIVATE_KEY]",
        },
        RedactRule {
            regex: Regex::new(r"(?im)((?:set-cookie|cookie|proxy-authorization|authorization|x-api-key)\s*:\s*)[^\r\n]+").unwrap(),
            replacement: "${1}[REDACTED]",
        },
        RedactRule {
            regex: Regex::new(r"(?i)(\b(?:bearer|token)\s+)[A-Za-z0-9._~+/=-]{8,}").unwrap(),
            replacement: "${1}[REDACTED]",
        },
        // 2. Authorization Bearer / Basic / Token headers
        RedactRule {
            regex: Regex::new(
                r#"(?i)((?:authorization|x-api-key|x-goog-api-key)\s*[:=]\s*(?:(?:Bearer|Basic|Token)\s+)?)['"]?[A-Za-z0-9._~+/=-]{8,}['"]?"#,
            )
            .unwrap(),
            replacement: "${1}[REDACTED_TOKEN]",
        },
        RedactRule {
            regex: Regex::new(r"(?:olk|ows|wsi)_[A-Za-z0-9_-]{16,}").unwrap(),
            replacement: "[REDACTED_OPSLINK_KEY]",
        },
        // Cloud account IDs with a recognizable credential prefix, and
        // cloud credentials in response bodies, command output or settings.
        RedactRule {
            regex: Regex::new(r"\b(?:LTAI|AKID|ASIA)[A-Za-z0-9]{12,}").unwrap(),
            replacement: "[REDACTED_CLOUD_KEY]",
        },
        RedactRule {
            regex: Regex::new(
                r#"(?i)((?:["'](?:key|token)["']|\b(?:token|key|cf_api_token|cloudflare_api_token|api[_-]?token|access[_-]?key(?:[_-]?id)?|secret[_-]?(?:id|key|access[_-]?key)|security[_-]?token|x-auth-key|x-tc-token|x-acs-security-token|(?:aws|aliyun|tencentcloud)_(?:secret_access_key|session_token|access_key_id|access_key_secret|secret_id|secret_key|token))\b["']?)\s*[:=]\s*)("(?:\\.|[^"\\\r\n])*"|'[^'\r\n]*'|[^\s,;#"'\r\n]+)"#,
            )
            .unwrap(),
            replacement: "${1}[REDACTED]",
        },
        // 3. Google API keys (AIza...)
        RedactRule {
            regex: Regex::new(r"\bAIza[0-9A-Za-z_-]{30,}\b").unwrap(),
            replacement: "[REDACTED_GOOGLE_API_KEY]",
        },
        // 4. OpenAI / Anthropic / Stripe style sk-... keys
        RedactRule {
            regex: Regex::new(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b").unwrap(),
            replacement: "[REDACTED_API_KEY]",
        },
        // 5. GitHub personal / fine-grained tokens
        RedactRule {
            regex: Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b").unwrap(),
            replacement: "[REDACTED_GH_TOKEN]",
        },
        // 6. AWS Access Key IDs
        RedactRule {
            regex: Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap(),
            replacement: "[REDACTED_AWS_KEY]",
        },
        // 7. JSON Web Tokens (JWT)
        RedactRule {
            regex: Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
                .unwrap(),
            replacement: "[REDACTED_JWT]",
        },
        // 8. Credentials embedded in URLs (scheme://user:password@host)
        RedactRule {
            regex: Regex::new(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/@]+:)([^@\s/]+)(@)").unwrap(),
            replacement: "${1}[REDACTED]${3}",
        },
        // 9. Key-Value secrets in JSON, YAML, TOML, .env, nginx, haproxy, ini configs
        RedactRule {
            regex: Regex::new(
                r#"(?i)(["']?(?:[a-z0-9_.-]*(?:password|passwd|pwd|secret|api_?key|access_?token|refresh_?token|auth_?token|private_?key|client_?secret|signing_?key|sso_?key|encryption_?key|master_?key|passphrase|db_?pass|macaroon_?secret|registration_?shared_?secret))["']?\s*(?:[:=]\s*|\s+))("[^"\r\n]*"|'[^'\r\n]*'|[^\s,;#"'\r\n]+)"#,
            )
            .unwrap(),
            replacement: "${1}[REDACTED]",
        },
    ]
});

/// Strips private keys, API tokens, JWTs, URL credentials, and key-value secrets before
/// any command output, config file, or monitoring snapshot is sent to an LLM provider.
pub fn redact_sensitive(input: &str) -> String {
    let mut current = input.to_string();
    for rule in REDACT_RULES.iter() {
        current = rule
            .regex
            .replace_all(&current, rule.replacement)
            .into_owned();
    }
    current
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn masks_opslink_secrets() {
        let key = format!("olk_{}", "_".repeat(43));
        let secret = "cd".repeat(32);
        let redacted = redact_sensitive(&format!("{}\nsso_key = \"{}\"", key, secret));
        assert!(!redacted.contains(&key) && !redacted.contains(&secret));
    }

    #[test]
    fn masks_team_and_cloud_credentials() {
        let secret = "fixture-Z_".repeat(4);
        let sample = format!(
            r#"ows_{secret}111 wsi_{secret}222
{{"token":"{secret}", "key":"{secret}","secret":"{secret}"}}
X-Auth-Key: {secret}
TENCENTCLOUD_SECRET_ID={secret}
ALiYUN_ACCESS_KEY_SECRET='{secret}'
AWS_SECRET_ACCESS_KEY={secret}
Cloudflare_API_TOKEN={secret}"#
        );
        let clean = redact_sensitive(&sample);
        assert!(!clean.contains(&secret));
        assert_eq!(
            redact_sensitive("key_id=123 host=host-a"),
            "key_id=123 host=host-a"
        );
    }

    #[test]
    fn redacts_private_keys_tokens_passwords_and_urls() {
        let sample = r#"
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB
-----END OPENSSH PRIVATE KEY-----
OPENAI_API_KEY=sk-proj-abc1234567890abcdef1234567890
GOOGLE_KEY="AIzaSyD1234567890abcdefghijklmnopqrstuvw"
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789
DATABASE_URL=postgres://admin:SuperSecretPass!@db.internal:5432/app
"password": "my-db-password"
registration_shared_secret: "matrix_top_secret"
safe_host = prod-eu-1
"#;

        let out = redact_sensitive(sample);
        assert!(!out.contains("b3BlbnNzaC1rZXktdjE"));
        assert!(!out.contains("sk-proj-abc1234567890"));
        assert!(!out.contains("AIzaSyD1234567890"));
        assert!(!out.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!out.contains("SuperSecretPass!"));
        assert!(!out.contains("my-db-password"));
        assert!(!out.contains("matrix_top_secret"));
        assert!(out.contains("[REDACTED_PRIVATE_KEY]"));
        assert!(out.contains("safe_host = prod-eu-1"));
    }
}

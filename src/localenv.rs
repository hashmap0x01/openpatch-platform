//! Helpers for the first connection: the admin token is an operator-chosen
//! secret on the server, so the console can offer to generate one or reuse the
//! value from the `.env` file beside this copy of OpenPatch. The token is only
//! read locally, never logged, and only placed in the masked field after an
//! explicit button press.

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

pub struct LocalToken {
    pub path: PathBuf,
    pub token: String,
    /// The Compose example ships this value, so it is useful locally but must
    /// never be treated as a production secret.
    pub placeholder: bool,
}

const PLACEHOLDER: &str = "change-me-admin-token";

impl LocalToken {
    /// A short, human-readable location such as `app/.env`, leaving the full
    /// path for the hover text.
    pub fn short_path(&self) -> String {
        short_path(&self.path)
    }
}

/// A short, human-readable location such as `app/.env`, leaving the full path
/// for hover text or a log-free diagnostic.
pub fn short_path(path: &std::path::Path) -> String {
    let file = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".env".into());
    match path.parent().and_then(|parent| parent.file_name()) {
        Some(parent) => format!("{}/{file}", parent.to_string_lossy()),
        None => file,
    }
}

fn candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join(".env"));
        candidates.push(cwd.join("app").join(".env"));
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut current = exe.parent();
        for _ in 0..5 {
            let Some(dir) = current else { break };
            candidates.push(dir.join(".env"));
            current = dir.parent();
        }
    }
    candidates
}

/// Look for `OPENPATCH_ADMIN_TOKEN` in the usual `.env` locations: the working
/// directory, its app/ child, and up to four parents of the executable.
pub fn find_admin_token() -> Option<LocalToken> {
    for path in candidates() {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        if let Some(token) = parse_admin_token(&text) {
            return Some(LocalToken {
                placeholder: token == PLACEHOLDER,
                path,
                token,
            });
        }
    }
    None
}

/// Where a generated token should be written. An existing `.env` wins; else
/// the app/ folder beside the console when it exists; else the working folder.
pub fn env_path() -> PathBuf {
    for path in candidates() {
        if path.is_file() {
            return path;
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let app = cwd.join("app");
        if app.is_dir() {
            return app.join(".env");
        }
        return cwd.join(".env");
    }
    PathBuf::from(".env")
}

/// Write `OPENPATCH_ADMIN_TOKEN` into the local environment file, preserving
/// every other line and comment. This is what makes Generate produce the
/// variable the person can actually see, instead of only copying it to the
/// clipboard. The token value is never logged.
pub fn save_admin_token(token: &str) -> Result<PathBuf, String> {
    let token = token.trim();
    if token.is_empty() {
        return Err("the generated token was empty".into());
    }
    if token.chars().any(|c| c == '\n' || c == '\r') {
        return Err("the token contains a line break".into());
    }
    let path = env_path();
    save_admin_token_at(&path, token)?;
    Ok(path)
}

fn save_admin_token_at(path: &std::path::Path, token: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("could not create {}: {error}", parent.display()))?;
        }
    }
    let existing = fs::read_to_string(path).unwrap_or_default();
    let updated = upsert_admin_token(&existing, token);
    fs::write(path, updated).map_err(|error| format!("could not write {}: {error}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Replace the active OPENPATCH_ADMIN_TOKEN line (one line only) or append it.
/// Comments and duplicate placeholder lines are removed so the file cannot
/// contain two different values after a Generate press.
pub fn upsert_admin_token(text: &str, token: &str) -> String {
    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out = String::new();
    let mut replaced = false;
    for segment in text.split_inclusive('\n') {
        let (line, ending) = if let Some(stripped) = segment.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = segment.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (segment, "")
        };
        let trimmed = line.trim();
        let is_comment = trimmed.starts_with('#');
        let is_target = !is_comment
            && trimmed
                .split_once('=')
                .is_some_and(|(key, _)| key.trim() == "OPENPATCH_ADMIN_TOKEN");
        if is_target {
            if !replaced {
                out.push_str("OPENPATCH_ADMIN_TOKEN=");
                out.push_str(token);
                replaced = true;
                if !ending.is_empty() {
                    out.push_str(ending);
                }
            }
            continue;
        }
        out.push_str(segment);
    }
    if !replaced {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push_str(newline);
        }
        out.push_str("OPENPATCH_ADMIN_TOKEN=");
        out.push_str(token);
        out.push_str(newline);
    }
    out
}

fn parse_admin_token(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "OPENPATCH_ADMIN_TOKEN" {
            continue;
        }
        let token = value
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim();
        if !token.is_empty() {
            return Some(token.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_plain_assignment() {
        let text = "# comment\nPOSTGRES_DB=openpatch\nOPENPATCH_ADMIN_TOKEN=abc123\nOTHER=x\n";
        assert_eq!(parse_admin_token(text).as_deref(), Some("abc123"));
    }

    #[test]
    fn parses_quoted_and_ignores_comments() {
        let text = "# OPENPATCH_ADMIN_TOKEN=nope\nOPENPATCH_ADMIN_TOKEN=\"quoted value\"\n";
        assert_eq!(parse_admin_token(text).as_deref(), Some("quoted value"));
    }

    #[test]
    fn empty_token_is_not_loaded() {
        assert!(parse_admin_token("OPENPATCH_ADMIN_TOKEN=\n").is_none());
        assert!(parse_admin_token("OPENPATCH_BOOTSTRAP_EMAIL=a@b.c\n").is_none());
    }

    #[test]
    fn generated_token_is_64_hex_characters() {
        let token = generate_admin_token();
        assert_eq!(token.len(), 64);
        assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(token, generate_admin_token());
    }

    #[test]
    fn upsert_replaces_the_placeholder_in_place() {
        let before = "# server\nOPENPATCH_ADMIN_TOKEN=change-me-admin-token\nPOSTGRES_DB=openpatch\n";
        let after = upsert_admin_token(before, "abc123");
        assert_eq!(
            after,
            "# server\nOPENPATCH_ADMIN_TOKEN=abc123\nPOSTGRES_DB=openpatch\n"
        );
        assert_eq!(parse_admin_token(&after).as_deref(), Some("abc123"));
    }

    #[test]
    fn upsert_appends_when_missing_and_keeps_crlf() {
        let before = "POSTGRES_DB=openpatch\r\nOPENPATCH_BOOTSTRAP_EMAIL=a@b.c\r\n";
        let after = upsert_admin_token(before, "deadbeef");
        assert!(after.contains("OPENPATCH_ADMIN_TOKEN=deadbeef\r\n"));
        assert!(after.contains("POSTGRES_DB=openpatch\r\n"));
        assert_eq!(parse_admin_token(&after).as_deref(), Some("deadbeef"));
    }

    #[test]
    fn upsert_removes_duplicate_values() {
        let before = "OPENPATCH_ADMIN_TOKEN=old\nOTHER=1\nOPENPATCH_ADMIN_TOKEN=older\n";
        let after = upsert_admin_token(before, "new");
        assert_eq!(after.matches("OPENPATCH_ADMIN_TOKEN=").count(), 1);
        assert!(after.contains("OPENPATCH_ADMIN_TOKEN=new\n"));
        assert!(after.contains("OTHER=1\n"));
    }

    #[test]
    fn saving_writes_a_readable_variable() {
        let path = std::env::temp_dir().join(format!(
            "openpatch-env-test-{}-{}.env",
            std::process::id(),
            generate_admin_token()
        ));
        save_admin_token_at(&path, "abc123").expect("write");
        let text = fs::read_to_string(&path).expect("read");
        assert_eq!(parse_admin_token(&text).as_deref(), Some("abc123"));
        save_admin_token_at(&path, "def456").expect("rewrite");
        let text = fs::read_to_string(&path).expect("read");
        assert_eq!(parse_admin_token(&text).as_deref(), Some("def456"));
        let _ = fs::remove_file(&path);
    }
}

/// 32 random bytes as 64 lowercase hex characters. Any long random string is a
/// valid `OPENPATCH_ADMIN_TOKEN`; 64 hex characters are easy to paste and type
/// into a `.env` file without quoting.
pub fn generate_admin_token() -> String {
    let mut bytes = [0u8; 32];
    if getrandom::getrandom(&mut bytes).is_err() {
        // Extremely unlikely fallback: still long, still unique enough for a
        // local development token, and never silently empty.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id() as u128;
        let mut state = now ^ (pid << 64) ^ 0x9e37_79b9_7f4a_7c15;
        for chunk in bytes.chunks_mut(16) {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let raw = state.to_le_bytes();
            chunk.copy_from_slice(&raw[..chunk.len()]);
        }
    }
    let mut out = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

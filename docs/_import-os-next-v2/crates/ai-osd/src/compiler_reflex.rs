//! Zero-prompt compiler reflex diagnostics parser (L-09).

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompilerDiagnostic {
    pub file: String,
    pub line: u32,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhostPillVerifiedEvent {
    pub repo_path: String,
    pub diagnostic_count: usize,
    pub unified_diff: String,
    pub smt_cores_used: Vec<usize>,
}

/// Parses `cargo check --message-format=json` lines to extract compiler errors.
pub fn parse_cargo_json_errors(stdout: &str) -> Vec<CompilerDiagnostic> {
    let mut errors = Vec::new();
    for line in stdout.lines() {
        if !line.contains("\"reason\":\"compiler-message\"") {
            continue;
        }
        if !line.contains("\"level\":\"error\"") {
            continue;
        }
        errors.push(CompilerDiagnostic {
            file: extract_json_str(line, "file_name").unwrap_or_else(|| "unknown".into()),
            line: extract_json_u32(line, "line_start").unwrap_or(0),
            level: "error".into(),
            message: extract_json_str(line, "message").unwrap_or_else(|| "compile error".into()),
        });
    }
    errors
}

fn extract_json_str(src: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = src.find(&needle)? + needle.len();
    let end = src[start..].find('"')? + start;
    Some(src[start..end].to_string())
}

fn extract_json_u32(src: &str, key: &str) -> Option<u32> {
    let needle = format!("\"{key}\":");
    let start = src.find(&needle)? + needle.len();
    let digits: String = src[start..].chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_compiler_error_from_cargo_json_line() {
        let sample = concat!(
            r#"{"reason":"compiler-message","message":{"level":"warning","message":"unused var","spans":[{"file_name":"src/a.rs","line_start":4}]}}"#,
            "\n",
            r#"{"reason":"compiler-message","message":{"level":"error","message":"expected semicolon","spans":[{"file_name":"src/main.rs","line_start":12}]}}"#
        );
        let errs = parse_cargo_json_errors(sample);
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].file, "src/main.rs");
        assert_eq!(errs[0].line, 12);
        assert_eq!(errs[0].message, "expected semicolon");
    }
}

//! Streaming GBNF/JSON parser for AI-OS v2.5 scene data (pure std).

/// Parses streaming JSON chunks with support for partial objects and escaped characters.
#[derive(Debug, Default)]
pub struct SceneStreamParser {
    buffer: String,
    brace_depth: usize,
    in_string: bool,
    escaped: bool,
}

impl SceneStreamParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Push a text chunk and return all completed top-level JSON objects.
    pub fn push_chunk(&mut self, chunk: &str) -> Vec<String> {
        let mut results = Vec::new();
        for ch in chunk.chars() {
            if self.brace_depth == 0 {
                if ch == '{' {
                    self.buffer.clear();
                    self.buffer.push(ch);
                    self.brace_depth = 1;
                    self.in_string = false;
                    self.escaped = false;
                }
                continue;
            }

            self.buffer.push(ch);

            if self.in_string {
                if self.escaped {
                    self.escaped = false;
                } else if ch == '\\' {
                    self.escaped = true;
                } else if ch == '"' {
                    self.in_string = false;
                }
                continue;
            }

            match ch {
                '"' => self.in_string = true,
                '{' => self.brace_depth += 1,
                '}' => {
                    self.brace_depth -= 1;
                    if self.brace_depth == 0 {
                        results.push(std::mem::take(&mut self.buffer));
                    }
                }
                _ => {}
            }
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_split_chunks_and_multiple_objects() {
        let mut p = SceneStreamParser::new();
        assert!(p.push_chunk(r#"{"kind":"card","#).is_empty());
        let done = p.push_chunk(r#""text":"ok"} {"kind":"pill"}"#);
        assert_eq!(done.len(), 2);
        assert_eq!(done[0], r#"{"kind":"card","text":"ok"}"#);
        assert_eq!(done[1], r#"{"kind":"pill"}"#);
    }

    #[test]
    fn handles_escaped_quotes_and_braces_in_strings() {
        let mut p = SceneStreamParser::new();
        let out = p.push_chunk(r#"{"msg":"hi \"}\" \\","n":1}"#);
        assert_eq!(out, vec![r#"{"msg":"hi \"}\" \\","n":1}"#]);
    }
}

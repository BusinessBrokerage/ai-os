//! Typed Varlink-style JSON-RPC protocol contract between `ai-osd` and clients (`ai-ctl`, HUD).

/// Socket path used on Linux production systems.
pub const DEFAULT_SOCKET_PATH: &str = "/run/ai-os/ai-osd.sock";

/// RPC methods exposed by `ai-osd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcMethod {
    GetStatus,
    ProbeHardware,
    EvaluateIntent,
    YieldVramForGame,
    SelectInferencePlan,
}

impl RpcMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GetStatus => "org.aios.Engine.GetStatus",
            Self::ProbeHardware => "org.aios.Engine.ProbeHardware",
            Self::EvaluateIntent => "org.aios.Engine.EvaluateIntent",
            Self::YieldVramForGame => "org.aios.Engine.YieldVramForGame",
            Self::SelectInferencePlan => "org.aios.Engine.SelectInferencePlan",
        }
    }

    /// Parses a null-terminated RPC method string into an `RpcMethod`.
    /// Returns `None` for unknown methods.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "org.aios.Engine.GetStatus" => Some(Self::GetStatus),
            "org.aios.Engine.ProbeHardware" => Some(Self::ProbeHardware),
            "org.aios.Engine.EvaluateIntent" => Some(Self::EvaluateIntent),
            "org.aios.Engine.YieldVramForGame" => Some(Self::YieldVramForGame),
            "org.aios.Engine.SelectInferencePlan" => Some(Self::SelectInferencePlan),
            _ => None,
        }
    }
}

/// Request priority levels for deterministic preemption.
/// Priority order (highest to lowest): `GameYield` > `InteractiveUser` > `BackgroundIndex`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestPriority {
    GameYield,
    InteractiveUser,
    BackgroundIndex,
}

impl RequestPriority {
    /// Returns true strictly when `incoming` has higher priority than `active`.
    pub fn should_preempt(active: Self, incoming: Self) -> bool {
        incoming.as_priority_level() > active.as_priority_level()
    }

    pub fn as_priority_level(self) -> u8 {
        match self {
            Self::GameYield => 3,
            Self::InteractiveUser => 2,
            Self::BackgroundIndex => 1,
        }
    }
}

/// Typed JSON-RPC request frame emitted by `libaios` clients (`ai-ctl`, HUD, SDK).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcRequest {
    pub method: RpcMethod,
    pub priority: RequestPriority,
    pub payload_json: String,
}

/// Formats a minimal JSON-RPC request envelope.
pub fn format_request_json(req: &RpcRequest) -> String {
    format!(
        "{{\"method\":\"{}\",\"priority\":{},\"params\":{}}}",
        req.method.as_str(),
        req.priority.as_priority_level(),
        req.payload_json
    )
}

/// Formats a minimal JSON-RPC response envelope into a caller-reused `String` buffer
/// (OPT-023). Eliminates intermediate `String` allocations per Varlink JSON-RPC frame.
///
/// # Example
/// ```rust
/// use ai_osd_core::protocol::{RpcMethod, write_response_json};
/// let mut buf = String::with_capacity(256);
/// write_response_json(RpcMethod::GetStatus, true, "{\"ready\":true}", &mut buf);
/// assert_eq!(buf, "{\"method\":\"org.aios.Engine.GetStatus\",\"ok\":true,\"result\":{\"ready\":true}}");
/// buf.clear();
/// write_response_json(RpcMethod::EvaluateIntent, false, "{\"error\":\"denied\"}", &mut buf);
/// ```
pub fn write_response_json(method: RpcMethod, ok: bool, payload_json: &str, buf: &mut String) {
    buf.clear();
    buf.reserve(payload_json.len() + 64);
    buf.push_str("{\"method\":\"");
    buf.push_str(method.as_str());
    buf.push_str("\",\"ok\":");
    buf.push_str(if ok { "true" } else { "false" });
    buf.push_str(",\"result\":");
    buf.push_str(payload_json);
    buf.push('}');
}

/// Formats a minimal JSON-RPC response envelope (convenience wrapper that allocates).
pub fn format_response_json(method: RpcMethod, ok: bool, payload_json: &str) -> String {
    let mut buf = String::with_capacity(payload_json.len() + 64);
    write_response_json(method, ok, payload_json, &mut buf);
    buf
}

/// Extracts the boolean `"ok"` field from a JSON-RPC response envelope.
pub fn parse_response_ok(raw: &str) -> Option<bool> {
    let idx = raw.find("\"ok\"")?;
    let after_key = raw[idx + 4..].trim_start();
    let after_colon = after_key.strip_prefix(':')?.trim_start();
    if let Some(rest) = after_colon.strip_prefix("true") {
        if rest.is_empty() || matches!(rest.chars().next(), Some(',' | '}' | ' ' | '\t' | '\r' | '\n')) {
            return Some(true);
        }
    } else if let Some(rest) = after_colon.strip_prefix("false") {
        if rest.is_empty() || matches!(rest.chars().next(), Some(',' | '}' | ' ' | '\t' | '\r' | '\n')) {
            return Some(false);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn higher_priority_preempts_lower_priority() {
        assert!(RequestPriority::should_preempt(
            RequestPriority::BackgroundIndex,
            RequestPriority::InteractiveUser
        ));
        assert!(RequestPriority::should_preempt(
            RequestPriority::BackgroundIndex,
            RequestPriority::GameYield
        ));
        assert!(RequestPriority::should_preempt(
            RequestPriority::InteractiveUser,
            RequestPriority::GameYield
        ));
    }

    #[test]
    fn lower_or_equal_priority_never_preempts() {
        assert!(!RequestPriority::should_preempt(
            RequestPriority::GameYield,
            RequestPriority::InteractiveUser
        ));
        assert!(!RequestPriority::should_preempt(
            RequestPriority::GameYield,
            RequestPriority::BackgroundIndex
        ));
        assert!(!RequestPriority::should_preempt(
            RequestPriority::InteractiveUser,
            RequestPriority::BackgroundIndex
        ));
        assert!(!RequestPriority::should_preempt(
            RequestPriority::GameYield,
            RequestPriority::GameYield
        ));
        assert!(!RequestPriority::should_preempt(
            RequestPriority::InteractiveUser,
            RequestPriority::InteractiveUser
        ));
    }

    #[test]
    fn formats_request_json_and_parses_response_ok() {
        let req = RpcRequest {
            method: RpcMethod::YieldVramForGame,
            priority: RequestPriority::GameYield,
            payload_json: "{\"pid\":4242}".to_string(),
        };
        assert_eq!(
            format_request_json(&req),
            "{\"method\":\"org.aios.Engine.YieldVramForGame\",\"priority\":3,\"params\":{\"pid\":4242}}"
        );

        let ok_resp = format_response_json(RpcMethod::GetStatus, true, "{\"ready\":true}");
        assert_eq!(parse_response_ok(&ok_resp), Some(true));

        let err_resp = format_response_json(RpcMethod::EvaluateIntent, false, "{\"error\":\"denied\"}");
        assert_eq!(parse_response_ok(&err_resp), Some(false));

        assert_eq!(parse_response_ok("{ \"ok\" : true , \"result\": {} }"), Some(true));
        assert_eq!(parse_response_ok("{ \"ok\" : false }"), Some(false));
        assert_eq!(parse_response_ok("{\"ok\":trueish}"), None);
        assert_eq!(parse_response_ok("{\"method\":\"org.aios.Engine.GetStatus\"}"), None);
    }

    #[test]
    fn write_response_json_reuses_buffer_without_stale_content() {
        let mut buf = String::with_capacity(256);
        write_response_json(RpcMethod::GetStatus, true, "{\"ready\":true}", &mut buf);
        assert_eq!(
            buf,
            "{\"method\":\"org.aios.Engine.GetStatus\",\"ok\":true,\"result\":{\"ready\":true}}"
        );
        let cap_after_first = buf.capacity();

        // Reusing the same buffer must clear prior content and keep the allocation.
        write_response_json(RpcMethod::EvaluateIntent, false, "{\"error\":\"denied\"}", &mut buf);
        assert_eq!(
            buf,
            "{\"method\":\"org.aios.Engine.EvaluateIntent\",\"ok\":false,\"result\":{\"error\":\"denied\"}}"
        );
        assert!(buf.capacity() >= cap_after_first);
        assert_eq!(parse_response_ok(&buf), Some(false));

        // Matches the allocating convenience wrapper byte-for-byte.
        assert_eq!(
            buf,
            format_response_json(RpcMethod::EvaluateIntent, false, "{\"error\":\"denied\"}")
        );
    }
}

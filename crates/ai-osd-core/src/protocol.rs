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
}

impl RpcMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GetStatus => "org.aios.Engine.GetStatus",
            Self::ProbeHardware => "org.aios.Engine.ProbeHardware",
            Self::EvaluateIntent => "org.aios.Engine.EvaluateIntent",
            Self::YieldVramForGame => "org.aios.Engine.YieldVramForGame",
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

/// Formats a minimal JSON-RPC response envelope.
pub fn format_response_json(method: RpcMethod, ok: bool, payload_json: &str) -> String {
    format!(
        "{{\"method\":\"{}\",\"ok\":{},\"result\":{}}}",
        method.as_str(),
        ok,
        payload_json
    )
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
}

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

/// Formats a minimal JSON-RPC response envelope.
pub fn format_response_json(method: RpcMethod, ok: bool, payload_json: &str) -> String {
    format!(
        "{{\"method\":\"{}\",\"ok\":{},\"result\":{}}}",
        method.as_str(),
        ok,
        payload_json
    )
}

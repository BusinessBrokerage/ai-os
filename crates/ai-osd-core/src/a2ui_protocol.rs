//! A2UI v1.0 Protocol primitives with AllowedCallers::RendererOnly security default (pure std).

use std::collections::BTreeMap;

/// Allowed caller types for A2UI function invocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AllowedCallers {
    /// Only human gestures in the client renderer can invoke (secure v1.0 default).
    #[default]
    RendererOnly,
    /// Only agent responses can invoke.
    AgentOnly,
    /// Both renderer and agent can invoke.
    RendererOrAgent,
}

/// Caller origin tracked outside the LLM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerKind {
    RendererHumanGesture,
    AgentLlm,
}

/// Peer attestation structure for human gesture verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerAttestation {
    pub peer_pid: u32,
    pub trusted_hud_pid: u32,
    pub input_serial: u64,
}

impl PeerAttestation {
    /// Checks field shape only; this does not authenticate a gesture.
    pub fn is_valid_human_gesture(&self) -> bool {
        self.peer_pid > 0 && self.peer_pid == self.trusted_hud_pid && self.input_serial > 0
    }
}

/// Verifies invocation permissions against AllowedCallers and CaMeL taint mask.
pub fn verify_invocation(
    allowed: AllowedCallers,
    caller: CallerKind,
    taint_mask: u8,
) -> Result<(), &'static str> {
    if caller == CallerKind::RendererHumanGesture {
        return Err("UNATTESTED_RENDERER_GESTURE");
    }
    if allowed == AllowedCallers::RendererOnly || taint_mask != 0 {
        return Err("INVALID_FUNCTION_CALL");
    }
    Ok(())
}

/// The supplied fields are only a shape check, not independently verified
/// user activation. Production renderer dispatch stays disabled until the
/// daemon can validate a fresh, session/request-bound human gesture.
pub fn verify_invocation_attested(
    allowed: AllowedCallers,
    caller: CallerKind,
    taint_mask: u8,
    _attestation: Option<PeerAttestation>,
) -> Result<(), &'static str> {
    verify_invocation(allowed, caller, taint_mask)
}

/// Validate a remote agent function against trusted catalog policy.
/// Activation-required functions must never run from remote agent calls.
pub fn verify_agent_function(
    allowed: AllowedCallers,
    requires_user_activation: bool,
    taint_mask: u8,
) -> Result<(), &'static str> {
    if requires_user_activation {
        return Err("INVALID_FUNCTION_CALL");
    }
    verify_invocation(allowed, CallerKind::AgentLlm, taint_mask)
}

/// Decoupled A2UI surface state map supporting RFC 6901-style binding paths.
#[derive(Debug, Default)]
pub struct SurfaceState {
    surfaces: BTreeMap<String, BTreeMap<String, String>>,
}

impl SurfaceState {
    pub fn create_surface(&mut self, surface_id: &str) -> Result<(), &'static str> {
        if surface_id.is_empty() {
            return Err("INVALID_FUNCTION_CALL");
        }
        self.surfaces.entry(surface_id.to_string()).or_default();
        Ok(())
    }

    pub fn update_data_model(
        &mut self,
        surface_id: &str,
        path: &str,
        value: &str,
    ) -> Result<(), &'static str> {
        let model = self
            .surfaces
            .get_mut(surface_id)
            .ok_or("INVALID_FUNCTION_CALL")?;
        if path.is_empty() {
            return Err("INVALID_FUNCTION_CALL");
        }
        model.insert(path.to_string(), value.to_string());
        Ok(())
    }

    pub fn resolve_binding(&self, surface_id: &str, path: &str) -> Option<&str> {
        self.surfaces.get(surface_id)?.get(path).map(String::as_str)
    }

    pub fn delete_surface(&mut self, surface_id: &str) -> Result<(), &'static str> {
        if self.surfaces.remove(surface_id).is_some() {
            Ok(())
        } else {
            Err("INVALID_FUNCTION_CALL")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renderer_only_default_blocks_agent_calls() {
        assert_eq!(AllowedCallers::default(), AllowedCallers::RendererOnly);
        assert_eq!(
            verify_invocation(AllowedCallers::RendererOnly, CallerKind::AgentLlm, 0),
            Err("INVALID_FUNCTION_CALL")
        );
        assert_eq!(
            verify_invocation(AllowedCallers::RendererOrAgent, CallerKind::AgentLlm, 1),
            Err("INVALID_FUNCTION_CALL")
        );
        assert_eq!(
            verify_invocation(
                AllowedCallers::RendererOnly,
                CallerKind::RendererHumanGesture,
                3
            ),
            Err("UNATTESTED_RENDERER_GESTURE")
        );
    }

    #[test]
    fn unauthenticated_renderer_enum_has_no_authority() {
        assert_eq!(
            verify_invocation(
                AllowedCallers::RendererOrAgent,
                CallerKind::RendererHumanGesture,
                0
            ),
            Err("UNATTESTED_RENDERER_GESTURE")
        );
    }

    #[test]
    fn activation_required_agent_functions_are_denied() {
        assert_eq!(
            verify_agent_function(AllowedCallers::RendererOrAgent, true, 0),
            Err("INVALID_FUNCTION_CALL")
        );
        assert_eq!(
            verify_agent_function(AllowedCallers::RendererOnly, false, 0),
            Err("INVALID_FUNCTION_CALL")
        );
        assert_eq!(
            verify_agent_function(AllowedCallers::AgentOnly, false, 1),
            Err("INVALID_FUNCTION_CALL")
        );
        assert_eq!(
            verify_agent_function(AllowedCallers::AgentOnly, false, 0),
            Ok(())
        );
    }

    #[test]
    fn surface_state_lifecycle_and_bindings() {
        let mut s = SurfaceState::default();
        s.create_surface("hud").unwrap();
        s.update_data_model("hud", "/vram_mb", "4100").unwrap();
        assert_eq!(s.resolve_binding("hud", "/vram_mb"), Some("4100"));
        s.delete_surface("hud").unwrap();
        assert_eq!(s.resolve_binding("hud", "/vram_mb"), None);
    }

    #[test]
    fn peer_attestation_validation_mismatched_pid_and_serial() {
        let att = PeerAttestation {
            peer_pid: 10,
            trusted_hud_pid: 20,
            input_serial: 0,
        };
        assert!(!att.is_valid_human_gesture());

        // Test mismatched PID and serial == 0 with human gesture caller
        let result = verify_invocation_attested(
            AllowedCallers::RendererOnly,
            CallerKind::RendererHumanGesture,
            0,
            Some(att),
        );
        assert_eq!(result, Err("UNATTESTED_RENDERER_GESTURE"));

        // Matching numbers still do not prove an independently verified gesture.
        let valid_att = PeerAttestation {
            peer_pid: 10,
            trusted_hud_pid: 10,
            input_serial: 42,
        };
        assert!(valid_att.is_valid_human_gesture());
        let result = verify_invocation_attested(
            AllowedCallers::RendererOnly,
            CallerKind::RendererHumanGesture,
            0,
            Some(valid_att),
        );
        assert_eq!(result, Err("UNATTESTED_RENDERER_GESTURE"));

        // Test None attestation with human gesture caller
        let result = verify_invocation_attested(
            AllowedCallers::RendererOnly,
            CallerKind::RendererHumanGesture,
            0,
            None,
        );
        assert_eq!(result, Err("UNATTESTED_RENDERER_GESTURE"));
    }
}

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

/// Verifies invocation permissions against AllowedCallers and CaMeL taint mask.
pub fn verify_invocation(
    allowed: AllowedCallers,
    caller: CallerKind,
    taint_mask: u8,
) -> Result<(), &'static str> {
    if allowed == AllowedCallers::RendererOnly && caller == CallerKind::AgentLlm {
        return Err("INVALID_FUNCTION_CALL");
    }
    if allowed == AllowedCallers::AgentOnly && caller == CallerKind::RendererHumanGesture {
        return Err("INVALID_FUNCTION_CALL");
    }
    if taint_mask != 0 && caller == CallerKind::AgentLlm {
        return Err("INVALID_FUNCTION_CALL");
    }
    Ok(())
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
}

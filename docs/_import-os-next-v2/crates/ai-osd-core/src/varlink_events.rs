//! Typed Varlink-style HUD events shared between ai-osd-core and stateless HUD frontends.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HudVarlinkEvent {
    /// Emitted by IntentGate (L-07) or GUI Pilot (L-08) before any sensitive/tainted mutation.
    RequireHumanApproval {
        request_id: String,
        source: String, // "intent_gate" | "gui_pilot"
        action_label: String,
        taint_mask: u8, // 0x1 EXTERNAL, 0x2 SECRET_READ, 0x3 LETHAL_TRIFECTA
        reason: String,
    },
    /// Emitted by Compiler Reflex (L-09) only after OverlayFS `cargo check` passes on a candidate patch.
    GhostPillVerified {
        repo_path: String,
        file_path: String,
        fixed_errors: usize,
        snapshot_id: String, // Btrfs rollback target in /var/lib/ai-os/snapshots/
        unified_diff: String,
    },
    /// Emitted on gamemoded / NVML trigger (L-10) confirming :8080 unloaded to 0 MB VRAM.
    GamingVramYielded {
        latency_ms: u32,
        ai_vram_mb: u32, // Must equal 0
    },
}

fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

impl HudVarlinkEvent {
    pub fn to_json(&self) -> String {
        match self {
            Self::RequireHumanApproval {
                request_id,
                source,
                action_label,
                taint_mask,
                reason,
            } => format!(
                "{{\"event\":\"RequireHumanApproval\",\"request_id\":\"{}\",\"source\":\"{}\",\"action_label\":\"{}\",\"taint_mask\":{},\"reason\":\"{}\"}}",
                json_escape(request_id),
                json_escape(source),
                json_escape(action_label),
                taint_mask,
                json_escape(reason)
            ),
            Self::GhostPillVerified {
                repo_path,
                file_path,
                fixed_errors,
                snapshot_id,
                unified_diff,
            } => format!(
                "{{\"event\":\"GhostPillVerified\",\"repo_path\":\"{}\",\"file_path\":\"{}\",\"fixed_errors\":{},\"snapshot_id\":\"{}\",\"unified_diff\":\"{}\"}}",
                json_escape(repo_path),
                json_escape(file_path),
                fixed_errors,
                json_escape(snapshot_id),
                json_escape(unified_diff)
            ),
            Self::GamingVramYielded {
                latency_ms,
                ai_vram_mb,
            } => format!(
                "{{\"event\":\"GamingVramYielded\",\"latency_ms\":{},\"ai_vram_mb\":{}}}",
                latency_ms, ai_vram_mb
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_all_hud_varlink_events_cleanly() {
        let approval = HudVarlinkEvent::RequireHumanApproval {
            request_id: "req-1".into(),
            source: "gui_pilot".into(),
            action_label: "Confirm Purchase".into(),
            taint_mask: 0x3,
            reason: "protected keyword".into(),
        };
        let j1 = approval.to_json();
        assert!(j1.contains("\"event\":\"RequireHumanApproval\""));
        assert!(j1.contains("\"taint_mask\":3"));

        let ghost = HudVarlinkEvent::GhostPillVerified {
            repo_path: "/repo".into(),
            file_path: "src/main.rs".into(),
            fixed_errors: 2,
            snapshot_id: "snap-01".into(),
            unified_diff: "+ok\n".into(),
        };
        let j2 = ghost.to_json();
        assert!(j2.contains("\"event\":\"GhostPillVerified\""));
        assert!(j2.contains("\"fixed_errors\":2"));

        let yielded = HudVarlinkEvent::GamingVramYielded {
            latency_ms: 145,
            ai_vram_mb: 0,
        };
        let j3 = yielded.to_json();
        assert!(j3.contains("\"event\":\"GamingVramYielded\""));
        assert!(j3.contains("\"ai_vram_mb\":0"));
    }
}

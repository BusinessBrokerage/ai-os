//! 3-tier bare-metal GUI pilot (AT-SPI2 semantic tree -> UI-TARS-2B-SFT -> RequireHumanApproval).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl Rect {
    pub fn center(self) -> (i32, i32) {
        (self.x + self.width / 2, self.y + self.height / 2)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct A11yNode {
    pub id: String,
    pub name: String,
    pub role: String,
    pub local_bounds: Rect,
    pub sensitive: bool,
    pub supports_do_action: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PilotTier {
    Tier1AtSpiSemantic,
    Tier2UiTarsGrounding { model: &'static str, vram_mb: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PilotActionPlan {
    RequireHumanApproval {
        control_name: String,
        reason: String,
    },
    SemanticDoAction {
        node_id: String,
    },
    VirtualPointerClick {
        tier: PilotTier,
        screen_x: i32,
        screen_y: i32,
    },
}

const SENSITIVE_KEYWORDS: &[&str] = &[
    "pay", "purchase", "delete", "send", "submit", "transfer", "confirm",
];

/// Parses Hyprland `j/activewindow` JSON payload (`"at": [x, y]`) without external JSON crates.
pub fn parse_hyprland_window_origin(active_window_json: &str) -> Result<(i32, i32), String> {
    let at_idx = active_window_json
        .find("\"at\"")
        .ok_or_else(|| "missing `at` field in Hyprland activewindow JSON".to_string())?;
    let rest = &active_window_json[at_idx..];
    let open = rest.find('[').ok_or_else(|| "missing `[`".to_string())?;
    let close = rest[open..].find(']').ok_or_else(|| "missing `]`".to_string())? + open;
    let coords: Vec<&str> = rest[open + 1..close].split(',').map(str::trim).collect();
    if coords.len() != 2 {
        return Err("expected [x, y] pair".into());
    }
    let x = coords[0].parse::<i32>().map_err(|e| format!("bad x: {e}"))?;
    let y = coords[1].parse::<i32>().map_err(|e| format!("bad y: {e}"))?;
    Ok((x, y))
}

/// Converts window-local AT-SPI2 coordinates into absolute compositor pointer coordinates.
pub fn resolve_screen_coordinates(window_origin: (i32, i32), local_bounds: Rect) -> (i32, i32) {
    let (cx, cy) = local_bounds.center();
    (window_origin.0 + cx, window_origin.1 + cy)
}

pub fn requires_human_approval(node: &A11yNode) -> Option<String> {
    if node.sensitive {
        return Some(format!("Control `{}` marked sensitive=true", node.name));
    }
    let lower = node.name.to_ascii_lowercase();
    for kw in SENSITIVE_KEYWORDS {
        if lower.contains(kw) {
            return Some(format!(
                "Control `{}` matches protected keyword `{kw}`",
                node.name
            ));
        }
    }
    None
}

/// Executes Tier 1 AT-SPI2 semantic tree when >= 3 nodes exist; escalates to Tier 2
/// UI-TARS-2B-SFT (1,120 MB VRAM) for custom canvas/WebGL surfaces.
pub fn plan_gui_action(
    tree_nodes: &[A11yNode],
    target: &A11yNode,
    window_origin: (i32, i32),
    active_vram_mb: u32,
    internal_display: bool,
) -> Result<PilotActionPlan, String> {
    if let Some(reason) = requires_human_approval(target) {
        return Ok(PilotActionPlan::RequireHumanApproval {
            control_name: target.name.clone(),
            reason,
        });
    }
    if tree_nodes.len() >= 3 {
        if target.supports_do_action {
            return Ok(PilotActionPlan::SemanticDoAction {
                node_id: target.id.clone(),
            });
        }
        let (screen_x, screen_y) = resolve_screen_coordinates(window_origin, target.local_bounds);
        return Ok(PilotActionPlan::VirtualPointerClick {
            tier: PilotTier::Tier1AtSpiSemantic,
            screen_x,
            screen_y,
        });
    }
    // Tier 2 Escalation: UI-TARS-2B-SFT (Q4_K_M = 1,120 MB) co-resident with Qwen-8B (4,100 MB)
    const UI_TARS_VRAM_MB: u32 = 1120;
    let ceiling = if internal_display { 5300 } else { 4800 };
    if active_vram_mb + UI_TARS_VRAM_MB > ceiling {
        return Err(format!(
            "VRAM ceiling exceeded: {} + {} > {} MB",
            active_vram_mb, UI_TARS_VRAM_MB, ceiling
        ));
    }
    let (screen_x, screen_y) = resolve_screen_coordinates(window_origin, target.local_bounds);
    Ok(PilotActionPlan::VirtualPointerClick {
        tier: PilotTier::Tier2UiTarsGrounding {
            model: "UI-TARS-2B-SFT-Q4_K_M",
            vram_mb: UI_TARS_VRAM_MB,
        },
        screen_x,
        screen_y,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_nodes() -> (A11yNode, A11yNode, A11yNode) {
        let safe_btn = A11yNode {
            id: "btn-1".into(),
            name: "Refresh".into(),
            role: "push-button".into(),
            local_bounds: Rect {
                x: 10,
                y: 20,
                width: 100,
                height: 40,
            },
            sensitive: false,
            supports_do_action: false,
        };
        let pay_btn = A11yNode {
            id: "btn-2".into(),
            name: "Confirm Purchase".into(),
            role: "push-button".into(),
            local_bounds: Rect {
                x: 200,
                y: 20,
                width: 120,
                height: 40,
            },
            sensitive: false,
            supports_do_action: true,
        };
        let extra = A11yNode {
            id: "lbl-3".into(),
            name: "Total".into(),
            role: "label".into(),
            local_bounds: Rect {
                x: 10,
                y: 80,
                width: 80,
                height: 20,
            },
            sensitive: false,
            supports_do_action: false,
        };
        (safe_btn, pay_btn, extra)
    }

    #[test]
    fn hyprland_offset_and_sensitive_human_approval_gate() {
        let origin = parse_hyprland_window_origin(r#"{"address":"0x1","at":[120,80],"size":[800,600]}"#)
            .expect("valid origin");
        assert_eq!(origin, (120, 80));

        let (safe_btn, pay_btn, extra) = sample_nodes();
        let tree = vec![safe_btn.clone(), pay_btn.clone(), extra];

        let plan1 = plan_gui_action(&tree, &safe_btn, origin, 4100, true).unwrap();
        assert!(matches!(
            plan1,
            PilotActionPlan::VirtualPointerClick {
                tier: PilotTier::Tier1AtSpiSemantic,
                screen_x: 180,
                screen_y: 120,
            }
        ));

        let plan2 = plan_gui_action(&tree, &pay_btn, origin, 4100, true).unwrap();
        assert!(matches!(
            plan2,
            PilotActionPlan::RequireHumanApproval { .. }
        ));
    }

    #[test]
    fn tier2_ui_tars_respects_internal_and_external_vram_caps() {
        let (safe_btn, _, _) = sample_nodes();
        let sparse_tree = vec![safe_btn.clone()];

        // Internal display: 4,100 + 1,120 = 5,220 <= 5,300 MB -> allowed
        let ok = plan_gui_action(&sparse_tree, &safe_btn, (0, 0), 4100, true).unwrap();
        assert!(matches!(
            ok,
            PilotActionPlan::VirtualPointerClick {
                tier: PilotTier::Tier2UiTarsGrounding { vram_mb: 1120, .. },
                ..
            }
        ));

        // External display: 4,100 + 1,120 = 5,220 > 4,800 MB -> blocked
        let err = plan_gui_action(&sparse_tree, &safe_btn, (0, 0), 4100, false);
        assert!(err.is_err());
    }
}

use ai_osd_core::varlink_events::HudVarlinkEvent;
use ai_osd_pilot::{
    parse_hyprland_window_origin, plan_gui_action, A11yNode, PilotActionPlan, PilotTier, Rect,
};

fn run_demo_pilot() -> String {
    let origin = parse_hyprland_window_origin(r#"{"address":"0x1","at":[120,80],"size":[800,600]}"#)
        .expect("demo Hyprland origin must parse");
    let refresh = A11yNode {
        id: "btn-refresh".into(),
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
    let purchase = A11yNode {
        id: "btn-pay".into(),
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
    let total = A11yNode {
        id: "lbl-total".into(),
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
    let tree = vec![refresh.clone(), purchase.clone(), total];

    let (tier1_x, tier1_y) = match plan_gui_action(&tree, &refresh, origin, 4100, true).unwrap() {
        PilotActionPlan::VirtualPointerClick {
            tier: PilotTier::Tier1AtSpiSemantic,
            screen_x,
            screen_y,
        } => (screen_x, screen_y),
        other => panic!("unexpected Tier 1 plan: {other:?}"),
    };

    let approval_json = match plan_gui_action(&tree, &purchase, origin, 4100, true).unwrap() {
        PilotActionPlan::RequireHumanApproval {
            control_name,
            reason,
        } => HudVarlinkEvent::RequireHumanApproval {
            request_id: "demo-pilot-1".into(),
            source: "gui_pilot".into(),
            action_label: control_name,
            taint_mask: 0x0,
            reason,
        }
        .to_json(),
        other => panic!("unexpected sensitive plan: {other:?}"),
    };

    format!(
        "{{\"ok\":true,\"origin\":[{},{}],\"tier1_click\":[{},{}],\"approval_event\":{}}}",
        origin.0, origin.1, tier1_x, tier1_y, approval_json
    )
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--demo-pilot") {
        println!("{}", run_demo_pilot());
        return;
    }
    println!("{{\"ok\":true,\"service\":\"ai-osd-pilot\",\"modes\":[\"--demo-pilot\"]}}");
}

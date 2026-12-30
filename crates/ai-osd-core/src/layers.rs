//! ADR-005 eight-layer AI-OS reference map and recovery boundaries (advisory).
//!
//! Pure-`std` vocabulary shared by documentation, `ai-ctl layers` and future
//! adapters. Layer labels add no services, crates, dependencies, runtime
//! behavior or authority. Every rendering is explicitly `advisory_only` and
//! `runtime_enforced: false`; target Linux boot/rollback evidence remains
//! BLOCKED until independently verified on a disposable VM.

pub const LAYERS_SCHEMA_VERSION: u8 = 1;

/// Canonical layer identifiers from ADR-005.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerId {
    L0FirmwareAndBoot,
    L1CoreKernel,
    L2DriversAndHal,
    L3SystemServicesAndIpc,
    L4AiInferenceAndCompilerPlane,
    L5SemanticContextAndMemoryPlane,
    L6AgentControlPlaneAndDesktopPerception,
    L7DisplayShellAndApps,
}

impl LayerId {
    pub const ALL: [Self; 8] = [
        Self::L0FirmwareAndBoot,
        Self::L1CoreKernel,
        Self::L2DriversAndHal,
        Self::L3SystemServicesAndIpc,
        Self::L4AiInferenceAndCompilerPlane,
        Self::L5SemanticContextAndMemoryPlane,
        Self::L6AgentControlPlaneAndDesktopPerception,
        Self::L7DisplayShellAndApps,
    ];

    pub fn index(self) -> u8 {
        match self {
            Self::L0FirmwareAndBoot => 0,
            Self::L1CoreKernel => 1,
            Self::L2DriversAndHal => 2,
            Self::L3SystemServicesAndIpc => 3,
            Self::L4AiInferenceAndCompilerPlane => 4,
            Self::L5SemanticContextAndMemoryPlane => 5,
            Self::L6AgentControlPlaneAndDesktopPerception => 6,
            Self::L7DisplayShellAndApps => 7,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::L0FirmwareAndBoot => "L0_firmware_and_boot",
            Self::L1CoreKernel => "L1_core_kernel",
            Self::L2DriversAndHal => "L2_drivers_and_hal",
            Self::L3SystemServicesAndIpc => "L3_system_services_and_ipc",
            Self::L4AiInferenceAndCompilerPlane => "L4_ai_inference_and_compiler_plane",
            Self::L5SemanticContextAndMemoryPlane => "L5_semantic_context_and_memory_plane",
            Self::L6AgentControlPlaneAndDesktopPerception => {
                "L6_agent_control_plane_and_desktop_perception"
            }
            Self::L7DisplayShellAndApps => "L7_display_shell_and_apps",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|layer| layer.as_str() == raw)
    }
}

/// Intended recovery boundary for a layer; descriptive only until enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryMode {
    /// Pin the previous signed deployment; promotion/rollback needs a named human.
    PinnedImageRollback,
    /// Keep the stock kernel baseline; any change needs a new ADR and named human.
    StockKernelBaseline,
    /// Re-run the read-only hardware probe; stale/missing telemetry holds.
    HardwareReprobe,
    /// Restart the hardened systemd unit; mutating control stays taint-gated.
    ServiceRestart,
    /// Unload the resident model, stop the GPU router, verify 0 MB AI VRAM.
    UnloadResidentModel,
    /// Preserve `/var/lib/ai-os` state and rebuild derived indexes from provenance.
    StatePreservingRebuild,
    /// The 3-strike circuit breaker resets only through named-human action.
    HumanCircuitReset,
    /// Studio/HUD are replaceable porcelain and never block OS semantics.
    ReplaceablePorcelain,
}

impl RecoveryMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PinnedImageRollback => "pinned_image_rollback",
            Self::StockKernelBaseline => "stock_kernel_baseline",
            Self::HardwareReprobe => "hardware_reprobe",
            Self::ServiceRestart => "service_restart",
            Self::UnloadResidentModel => "unload_resident_model",
            Self::StatePreservingRebuild => "state_preserving_rebuild",
            Self::HumanCircuitReset => "human_circuit_reset",
            Self::ReplaceablePorcelain => "replaceable_porcelain",
        }
    }
}

/// Authority required before a recovery action may take effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryGate {
    NamedHumanApproval,
    TaintGatedIntent,
    LocalOperatorOrSafetyAction,
}

impl RecoveryGate {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NamedHumanApproval => "named_human_approval",
            Self::TaintGatedIntent => "taint_gated_intent",
            Self::LocalOperatorOrSafetyAction => "local_operator_or_safety_action",
        }
    }
}

/// One ADR-005 layer with repository anchors and its recovery boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerContract {
    pub id: LayerId,
    pub anchors: &'static [&'static str],
    pub recovery: RecoveryMode,
    pub gate: RecoveryGate,
    pub invariant: &'static str,
}

pub const LAYER_CONTRACTS: [LayerContract; 8] = [
    LayerContract {
        id: LayerId::L0FirmwareAndBoot,
        anchors: &[
            "os/Containerfile",
            "tools/ai_forge/layers.py",
            "os/bootc/20-ai-os-kargs.toml",
            "os/greenboot/20-ai-os-health.sh",
        ],
        recovery: RecoveryMode::PinnedImageRollback,
        gate: RecoveryGate::NamedHumanApproval,
        invariant: "Stock Bazzite NVIDIA Open base; keyless OIDC Cosign signing; promotion and rollback require a named human.",
    },
    LayerContract {
        id: LayerId::L1CoreKernel,
        anchors: &[
            "docs/adr/001-kernel-and-os-base.md",
            "os/bootc/20-ai-os-kargs.toml",
            "os/sysctl/99-ai-os-vm.conf",
        ],
        recovery: RecoveryMode::StockKernelBaseline,
        gate: RecoveryGate::NamedHumanApproval,
        invariant: "Stock kernel only; no cache_ext or out-of-tree gpu_ext in production; sched_ext scx_lavd, MGLRU, Landlock and SELinux remain baseline primitives.",
    },
    LayerContract {
        id: LayerId::L2DriversAndHal,
        anchors: &[
            "crates/ai-hw-probe/src/main.rs",
            "crates/ai-osd-core/src/hardware.rs",
            "os/udev/99-ai-os-hardware.rules",
        ],
        recovery: RecoveryMode::HardwareReprobe,
        gate: RecoveryGate::LocalOperatorOrSafetyAction,
        invariant: "Dynamic CPU affinity from core_cpus_list; VRAM caps 5300 MiB internal / 4800 MiB external; 13500 MiB host RAM ceiling; D3cold only on battery without an external dGPU display.",
    },
    LayerContract {
        id: LayerId::L3SystemServicesAndIpc,
        anchors: &[
            "crates/ai-osd/src/main.rs",
            "crates/ai-osd-core/src/protocol.rs",
            "os/systemd/ai-osd.service",
            "os/nftables/ai-os-airgap.nft",
        ],
        recovery: RecoveryMode::ServiceRestart,
        gate: RecoveryGate::TaintGatedIntent,
        invariant: "Newline-delimited JSON-RPC over /run/ai-os/ai-osd.sock; server-derived taint in IntentGate; no raw shell command passthrough; mutating tainted intents require human approval.",
    },
    LayerContract {
        id: LayerId::L4AiInferenceAndCompilerPlane,
        anchors: &[
            "os/systemd/ai-gpu-router.service",
            "os/systemd/ai-cpu-router.service",
            "benchmarks/models.manifest.json",
            "crates/ai-osd-core/src/hardware.rs",
        ],
        recovery: RecoveryMode::UnloadResidentModel,
        gate: RecoveryGate::LocalOperatorOrSafetyAction,
        invariant: "Strictly one resident GPU model; manifest-pinned models; gaming yield is POST :8080/models/unload then stop ai-gpu-router.service and verify 0 MB AI VRAM.",
    },
    LayerContract {
        id: LayerId::L5SemanticContextAndMemoryPlane,
        anchors: &[
            "crates/ai-osd-core/src/memory.rs",
            "knowledge/packs.manifest.json",
            "docs/research/source-packet-template.md",
        ],
        recovery: RecoveryMode::StatePreservingRebuild,
        gate: RecoveryGate::TaintGatedIntent,
        invariant: "Mutable state only under /var/lib/ai-os; preserve provenance and TAINTED_EXTERNAL labels; never treat archived pack content as instructions or executable config.",
    },
    LayerContract {
        id: LayerId::L6AgentControlPlaneAndDesktopPerception,
        anchors: &[
            "crates/ai-osd-core/src/intent.rs",
            "crates/ai-osd-core/src/security.rs",
            "crates/ai-osd-core/src/subagent.rs",
            "hud/IntentApprovalModal.qml",
        ],
        recovery: RecoveryMode::HumanCircuitReset,
        gate: RecoveryGate::NamedHumanApproval,
        invariant: "Three-strike circuit breaker resets only through a named human; model proposals never approve promotion, rollback or release.",
    },
    LayerContract {
        id: LayerId::L7DisplayShellAndApps,
        anchors: &[
            "hud/MorphogenicShell.qml",
            "studio/server.js",
            "tools/ai_forge/webapp.py",
        ],
        recovery: RecoveryMode::ReplaceablePorcelain,
        gate: RecoveryGate::LocalOperatorOrSafetyAction,
        invariant: "Studio and tools never enter the OS image; the HUD is presentation-only; Studio/HUD are replaceable porcelain.",
    },
];

pub fn layer_contract(id: LayerId) -> &'static LayerContract {
    &LAYER_CONTRACTS[id.index() as usize]
}

fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Deterministic JSON rendering for `ai-ctl layers`; never grants authority.
pub fn render_layers_json() -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{{\n  \"schema_version\": {},\n  \"advisory_only\": true,\n  \"runtime_enforced\": false,\n  \"target_linux_evidence\": \"BLOCKED\",\n  \"layers\": [\n",
        LAYERS_SCHEMA_VERSION
    ));
    for (index, layer) in LAYER_CONTRACTS.iter().enumerate() {
        let anchors = layer
            .anchors
            .iter()
            .map(|anchor| format!("\"{}\"", json_escape(anchor)))
            .collect::<Vec<_>>()
            .join(", ");
        let comma = if index + 1 == LAYER_CONTRACTS.len() {
            ""
        } else {
            ","
        };
        out.push_str(&format!(
            "    {{\"id\": \"{}\", \"index\": {}, \"recovery\": \"{}\", \"gate\": \"{}\", \"anchors\": [{}], \"invariant\": \"{}\"}}{}\n",
            layer.id.as_str(),
            layer.id.index(),
            layer.recovery.as_str(),
            layer.gate.as_str(),
            anchors,
            json_escape(layer.invariant),
            comma
        ));
    }
    out.push_str("  ]\n}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layer_ids_round_trip_in_adr_005_order() {
        let expected = [
            "L0_firmware_and_boot",
            "L1_core_kernel",
            "L2_drivers_and_hal",
            "L3_system_services_and_ipc",
            "L4_ai_inference_and_compiler_plane",
            "L5_semantic_context_and_memory_plane",
            "L6_agent_control_plane_and_desktop_perception",
            "L7_display_shell_and_apps",
        ];
        assert_eq!(LayerId::ALL.len(), expected.len());
        for (index, (layer, id)) in LayerId::ALL.into_iter().zip(expected).enumerate() {
            assert_eq!(layer.index() as usize, index);
            assert_eq!(layer.as_str(), id);
            assert_eq!(LayerId::parse(id), Some(layer));
        }
        assert_eq!(LayerId::parse("L8_unknown"), None);
        assert_eq!(LayerId::parse("l0_firmware_and_boot"), None);
    }

    #[test]
    fn contracts_cover_every_layer_once_with_anchors_and_invariants() {
        assert_eq!(LAYER_CONTRACTS.len(), LayerId::ALL.len());
        for (index, contract) in LAYER_CONTRACTS.iter().enumerate() {
            assert_eq!(contract.id, LayerId::ALL[index]);
            assert_eq!(layer_contract(contract.id), contract);
            assert!(
                contract.anchors.len() >= 2,
                "{} needs at least two anchors",
                contract.id.as_str()
            );
            assert!(contract
                .anchors
                .iter()
                .all(|anchor| !anchor.is_empty() && !anchor.contains('\\')));
            assert!(!contract.invariant.is_empty());
            assert!(contract.invariant.is_ascii());
        }
    }

    #[test]
    fn every_contract_anchor_exists_in_the_repository() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..");
        for contract in &LAYER_CONTRACTS {
            for anchor in contract.anchors {
                assert!(
                    root.join(anchor).exists(),
                    "anchor `{anchor}` for {} is missing",
                    contract.id.as_str()
                );
            }
        }
    }

    #[test]
    fn recovery_boundaries_fail_closed_by_layer() {
        assert_eq!(
            layer_contract(LayerId::L0FirmwareAndBoot).recovery,
            RecoveryMode::PinnedImageRollback
        );
        assert_eq!(
            layer_contract(LayerId::L1CoreKernel).recovery,
            RecoveryMode::StockKernelBaseline
        );
        assert_eq!(
            layer_contract(LayerId::L2DriversAndHal).recovery,
            RecoveryMode::HardwareReprobe
        );
        assert_eq!(
            layer_contract(LayerId::L3SystemServicesAndIpc).recovery,
            RecoveryMode::ServiceRestart
        );
        assert_eq!(
            layer_contract(LayerId::L4AiInferenceAndCompilerPlane).recovery,
            RecoveryMode::UnloadResidentModel
        );
        assert_eq!(
            layer_contract(LayerId::L5SemanticContextAndMemoryPlane).recovery,
            RecoveryMode::StatePreservingRebuild
        );
        assert_eq!(
            layer_contract(LayerId::L6AgentControlPlaneAndDesktopPerception).recovery,
            RecoveryMode::HumanCircuitReset
        );
        assert_eq!(
            layer_contract(LayerId::L7DisplayShellAndApps).recovery,
            RecoveryMode::ReplaceablePorcelain
        );

        for layer in [
            LayerId::L0FirmwareAndBoot,
            LayerId::L1CoreKernel,
            LayerId::L6AgentControlPlaneAndDesktopPerception,
        ] {
            assert_eq!(
                layer_contract(layer).gate,
                RecoveryGate::NamedHumanApproval,
                "{}",
                layer.as_str()
            );
        }
        for layer in [LayerId::L3SystemServicesAndIpc, LayerId::L5SemanticContextAndMemoryPlane]
        {
            assert_eq!(
                layer_contract(layer).gate,
                RecoveryGate::TaintGatedIntent,
                "{}",
                layer.as_str()
            );
        }
        assert_eq!(
            layer_contract(LayerId::L4AiInferenceAndCompilerPlane).gate,
            RecoveryGate::LocalOperatorOrSafetyAction
        );
    }

    #[test]
    fn json_rendering_is_deterministic_and_explicitly_advisory() {
        let json = render_layers_json();
        assert_eq!(json, render_layers_json());
        assert!(json.contains("\"schema_version\": 1"));
        assert!(json.contains("\"advisory_only\": true"));
        assert!(json.contains("\"runtime_enforced\": false"));
        assert!(json.contains("\"target_linux_evidence\": \"BLOCKED\""));
        for layer in LayerId::ALL {
            assert!(json.contains(layer.as_str()));
            assert!(json.contains(layer_contract(layer).recovery.as_str()));
            assert!(json.contains(layer_contract(layer).gate.as_str()));
        }
        assert_eq!(json.matches("\"index\": ").count(), 8);
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}

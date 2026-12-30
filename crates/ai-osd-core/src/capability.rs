//! Portable device capability contract and workload fit vectors (advisory).
//!
//! Pure-`std` vocabulary derived from the device portability and scale research
//! packet. It validates versioned capability records and workload requirements,
//! fails closed on unknown versions/fields, incompatible ISA/backend, mixed
//! memory accounting, stale or partial telemetry, unsupported model contracts,
//! display/power changes, duplicate worker identity and replay. Nothing in this
//! module probes hardware, contacts a provider, grants authorization or permits
//! dispatch. A successful fit is advisory only; existing IntentGate, admission
//! and operator controls remain authoritative.

use std::collections::{BTreeMap, BTreeSet};

use crate::hardware::{compute_profile, HardwareProbeInput, MemoryTopology};

pub const CAPABILITY_SCHEMA_VERSION: u16 = 1;
pub const ADVISORY_ONLY: bool = true;
pub const RUNTIME_ENFORCED: bool = false;
pub const DISPATCH_ALLOWED: bool = false;
pub const AUTHORIZATION: &str = "NOT_AUTHORIZATION";

/// Upper bound for contract sanity so malformed records cannot cause huge
/// allocations while deriving a hardware profile.
pub const MAX_PHYSICAL_CORES: u32 = 4_096;
/// Upper bound for any memory observation in MiB (1 TiB).
pub const MAX_MEMORY_MB: u64 = 1_048_576;

pub const CAPABILITY_RECORD_KEYS: [&str; 17] = [
    "schema_version",
    "device_id",
    "trust_domain",
    "os",
    "isa",
    "backend_id",
    "memory_kind",
    "total_ram_mb",
    "uma_carveout_mb",
    "physical_cores",
    "discrete_vram_mb",
    "external_dgpu_display",
    "on_ac_power",
    "supported_model_formats",
    "supported_quantizations",
    "max_context_tokens",
    "telemetry",
];

pub const WORKLOAD_REQUIREMENT_KEYS: [&str; 14] = [
    "schema_version",
    "task_id",
    "revision",
    "model_artifact_id",
    "quantization",
    "model_format",
    "required_isa",
    "required_backend_id",
    "required_context_tokens",
    "required_output_tokens",
    "peak_ram_mb",
    "peak_vram_mb",
    "requires_gpu",
    "deterministic_verifier",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isa {
    X86_64,
    Aarch64,
}

impl Isa {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryKind {
    Discrete,
    Unified,
}

impl MemoryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Discrete => "discrete",
            Self::Unified => "unified",
        }
    }
}

/// Freshness and provenance attached to every observation in a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Telemetry {
    pub complete: bool,
    /// Monotonic sample age in the record's own clock domain; `None` is an
    /// explicit unknown and therefore HOLD.
    pub age_ms: Option<u64>,
    pub max_age_ms: u64,
    pub utc_correlated: bool,
    pub clock_domain: String,
    pub source_id: String,
}

/// Versioned snapshot of device capabilities. Observations are caller-supplied
/// contract inputs, never a certification or authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityRecord {
    pub schema_version: u16,
    pub device_id: String,
    pub trust_domain: String,
    pub os: String,
    pub isa: Isa,
    pub backend_id: String,
    pub memory_kind: MemoryKind,
    pub total_ram_mb: u64,
    pub uma_carveout_mb: u64,
    pub physical_cores: u32,
    pub discrete_vram_mb: Option<u64>,
    pub external_dgpu_display: bool,
    pub on_ac_power: bool,
    pub supported_model_formats: Vec<String>,
    pub supported_quantizations: Vec<String>,
    pub max_context_tokens: u32,
    pub telemetry: Telemetry,
}

/// Exact workload requirement used for deterministic fit vectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadRequirement {
    pub schema_version: u16,
    pub task_id: String,
    pub revision: String,
    pub model_artifact_id: String,
    pub quantization: String,
    pub model_format: String,
    pub required_isa: Isa,
    pub required_backend_id: String,
    pub required_context_tokens: u32,
    pub required_output_tokens: u32,
    pub peak_ram_mb: u64,
    pub peak_vram_mb: u64,
    pub requires_gpu: bool,
    pub deterministic_verifier: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaError {
    EmptyKey,
    DuplicateKeys(Vec<String>),
    UnknownKeys(Vec<String>),
    MissingKeys(Vec<String>),
}

/// Exact key validation for future JSON adapters: reject empty, duplicate,
/// unknown or missing keys before interpreting a record.
pub fn validate_schema_keys(expected: &[&str], actual: &[&str]) -> Result<(), SchemaError> {
    let mut seen = BTreeSet::new();
    let mut duplicates = Vec::new();
    let mut unknown = Vec::new();
    for key in actual {
        let key = key.trim();
        if key.is_empty() {
            return Err(SchemaError::EmptyKey);
        }
        if !seen.insert(key) {
            duplicates.push(key.to_string());
        } else if !expected.contains(&key) {
            unknown.push(key.to_string());
        }
    }
    if !duplicates.is_empty() {
        return Err(SchemaError::DuplicateKeys(duplicates));
    }
    if !unknown.is_empty() {
        return Err(SchemaError::UnknownKeys(unknown));
    }
    let missing: Vec<String> = expected
        .iter()
        .filter(|expected_key| !seen.iter().any(|key| key == *expected_key))
        .map(|key| (*key).to_string())
        .collect();
    if !missing.is_empty() {
        return Err(SchemaError::MissingKeys(missing));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldReason {
    UnsupportedRecordSchemaVersion { found: u16 },
    UnsupportedWorkloadSchemaVersion { found: u16 },
    MissingIdentity(&'static str),
    IncompleteTelemetry,
    UnknownTelemetryAge,
    InvalidTelemetryWindow,
    StaleTelemetry { age_ms: u64, max_age_ms: u64 },
    UncorrelatedClock,
    MissingProvenance(&'static str),
    InvalidMemoryRecord(&'static str),
    Tier0SafeFloor,
    IncompatibleIsa { record: Isa, required: Isa },
    UnsupportedBackend,
    UnsupportedModelFormat,
    UnsupportedQuantization,
    InvalidContextRequirement,
    ContextExceedsCapability { required: u64, available: u32 },
    InvalidPeaks,
    GpuRequiresAcPower,
    VramExceedsCap { required_mb: u64, cap_mb: u64 },
    RamExceedsCeiling { required_mb: u64, ceiling_mb: u64 },
}

impl HoldReason {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedRecordSchemaVersion { .. } => "unsupported_record_schema_version",
            Self::UnsupportedWorkloadSchemaVersion { .. } => "unsupported_workload_schema_version",
            Self::MissingIdentity(_) => "missing_identity",
            Self::IncompleteTelemetry => "incomplete_telemetry",
            Self::UnknownTelemetryAge => "unknown_telemetry_age",
            Self::InvalidTelemetryWindow => "invalid_telemetry_window",
            Self::StaleTelemetry { .. } => "stale_telemetry",
            Self::UncorrelatedClock => "uncorrelated_clock",
            Self::MissingProvenance(_) => "missing_provenance",
            Self::InvalidMemoryRecord(_) => "invalid_memory_record",
            Self::Tier0SafeFloor => "tier_0_safe_floor",
            Self::IncompatibleIsa { .. } => "incompatible_isa",
            Self::UnsupportedBackend => "unsupported_backend",
            Self::UnsupportedModelFormat => "unsupported_model_format",
            Self::UnsupportedQuantization => "unsupported_quantization",
            Self::InvalidContextRequirement => "invalid_context_requirement",
            Self::ContextExceedsCapability { .. } => "context_exceeds_capability",
            Self::InvalidPeaks => "invalid_peaks",
            Self::GpuRequiresAcPower => "gpu_requires_ac_power",
            Self::VramExceedsCap { .. } => "vram_exceeds_cap",
            Self::RamExceedsCeiling { .. } => "ram_exceeds_ceiling",
        }
    }
}

/// Derived envelope from the existing shared hardware policy. Advisory only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FitAdvisory {
    pub topology: MemoryTopology,
    pub vram_cap_mb: u64,
    pub ram_ceiling_mb: u64,
    pub d3cold_eligible: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FitDecision {
    AdvisoryEligible(FitAdvisory),
    Hold(HoldReason),
}

fn derive_profile(record: &CapabilityRecord) -> Result<crate::hardware::HardwareProfile, HoldReason> {
    if record.total_ram_mb == 0 || record.total_ram_mb > MAX_MEMORY_MB {
        return Err(HoldReason::InvalidMemoryRecord("total_ram_mb"));
    }
    if record.physical_cores == 0 || record.physical_cores > MAX_PHYSICAL_CORES {
        return Err(HoldReason::InvalidMemoryRecord("physical_cores"));
    }
    match record.memory_kind {
        MemoryKind::Discrete => match record.discrete_vram_mb {
            Some(vram_mb)
                if vram_mb > 0 && vram_mb <= MAX_MEMORY_MB && record.uma_carveout_mb == 0 => {}
            Some(_) if record.uma_carveout_mb != 0 => {
                return Err(HoldReason::InvalidMemoryRecord("uma_carveout_mb"));
            }
            _ => return Err(HoldReason::InvalidMemoryRecord("discrete_vram_mb")),
        },
        MemoryKind::Unified => {
            if record.discrete_vram_mb.is_some() {
                return Err(HoldReason::InvalidMemoryRecord("unified_has_discrete_vram"));
            }
            if record.uma_carveout_mb > record.total_ram_mb {
                return Err(HoldReason::InvalidMemoryRecord("uma_carveout_mb"));
            }
        }
    }

    let input = HardwareProbeInput {
        total_ram_mb: record.total_ram_mb,
        uma_carveout_mb: record.uma_carveout_mb,
        discrete_vram_mb: record.discrete_vram_mb,
        physical_core_ids: (0..record.physical_cores).collect(),
        external_dgpu_display: record.external_dgpu_display,
        on_ac_power: record.on_ac_power,
        bar1_total_mb: None,
    };
    let profile = compute_profile(&input);
    if profile.topology == MemoryTopology::Tier0SafeFloor {
        return Err(HoldReason::Tier0SafeFloor);
    }
    Ok(profile)
}

/// Evaluates a workload against a capability record using fail-closed checks.
/// The returned advisory is never authorization and never permits dispatch.
pub fn evaluate_workload(record: &CapabilityRecord, workload: &WorkloadRequirement) -> FitDecision {
    if record.schema_version != CAPABILITY_SCHEMA_VERSION {
        return FitDecision::Hold(HoldReason::UnsupportedRecordSchemaVersion {
            found: record.schema_version,
        });
    }
    if workload.schema_version != CAPABILITY_SCHEMA_VERSION {
        return FitDecision::Hold(HoldReason::UnsupportedWorkloadSchemaVersion {
            found: workload.schema_version,
        });
    }

    for (value, field) in [
        (&record.device_id, "device_id"),
        (&record.trust_domain, "trust_domain"),
        (&record.os, "os"),
        (&record.backend_id, "backend_id"),
    ] {
        if value.trim().is_empty() {
            return FitDecision::Hold(HoldReason::MissingIdentity(field));
        }
    }

    if record.telemetry.max_age_ms == 0 {
        return FitDecision::Hold(HoldReason::InvalidTelemetryWindow);
    }
    if !record.telemetry.complete {
        return FitDecision::Hold(HoldReason::IncompleteTelemetry);
    }
    let Some(age_ms) = record.telemetry.age_ms else {
        return FitDecision::Hold(HoldReason::UnknownTelemetryAge);
    };
    if age_ms > record.telemetry.max_age_ms {
        return FitDecision::Hold(HoldReason::StaleTelemetry {
            age_ms,
            max_age_ms: record.telemetry.max_age_ms,
        });
    }
    if !record.telemetry.utc_correlated {
        return FitDecision::Hold(HoldReason::UncorrelatedClock);
    }
    for (value, field) in [
        (&record.telemetry.clock_domain, "clock_domain"),
        (&record.telemetry.source_id, "source_id"),
    ] {
        if value.trim().is_empty() {
            return FitDecision::Hold(HoldReason::MissingProvenance(field));
        }
    }

    let profile = match derive_profile(record) {
        Ok(profile) => profile,
        Err(reason) => return FitDecision::Hold(reason),
    };

    for (value, field) in [
        (&workload.task_id, "task_id"),
        (&workload.revision, "revision"),
        (&workload.model_artifact_id, "model_artifact_id"),
        (&workload.quantization, "quantization"),
        (&workload.model_format, "model_format"),
        (&workload.required_backend_id, "required_backend_id"),
        (
            &workload.deterministic_verifier,
            "deterministic_verifier",
        ),
    ] {
        if value.trim().is_empty() {
            return FitDecision::Hold(HoldReason::MissingIdentity(field));
        }
    }

    if record.isa != workload.required_isa {
        return FitDecision::Hold(HoldReason::IncompatibleIsa {
            record: record.isa,
            required: workload.required_isa,
        });
    }
    if record.backend_id != workload.required_backend_id {
        return FitDecision::Hold(HoldReason::UnsupportedBackend);
    }
    if !record
        .supported_model_formats
        .contains(&workload.model_format)
    {
        return FitDecision::Hold(HoldReason::UnsupportedModelFormat);
    }
    if !record
        .supported_quantizations
        .contains(&workload.quantization)
    {
        return FitDecision::Hold(HoldReason::UnsupportedQuantization);
    }

    let Some(required_tokens) = workload
        .required_context_tokens
        .checked_add(workload.required_output_tokens)
    else {
        return FitDecision::Hold(HoldReason::ContextExceedsCapability {
            required: u64::from(u32::MAX) + 1,
            available: record.max_context_tokens,
        });
    };
    if required_tokens == 0 {
        return FitDecision::Hold(HoldReason::InvalidContextRequirement);
    }
    if required_tokens > record.max_context_tokens {
        return FitDecision::Hold(HoldReason::ContextExceedsCapability {
            required: u64::from(required_tokens),
            available: record.max_context_tokens,
        });
    }

    if workload.peak_ram_mb == 0
        || workload.peak_ram_mb > MAX_MEMORY_MB
        || workload.peak_vram_mb > MAX_MEMORY_MB
        || (workload.requires_gpu && workload.peak_vram_mb == 0)
        || (!workload.requires_gpu && workload.peak_vram_mb != 0)
    {
        return FitDecision::Hold(HoldReason::InvalidPeaks);
    }
    if workload.requires_gpu && !record.on_ac_power {
        return FitDecision::Hold(HoldReason::GpuRequiresAcPower);
    }

    if workload.requires_gpu && record.memory_kind == MemoryKind::Unified {
        // Unified memory is one physical pool: the GPU reservation is drawn
        // from the same RAM ledger and must never be counted as free twice.
        let combined_ram = workload.peak_ram_mb.saturating_add(workload.peak_vram_mb);
        if combined_ram > profile.ram_ceiling_mb {
            return FitDecision::Hold(HoldReason::RamExceedsCeiling {
                required_mb: combined_ram,
                ceiling_mb: profile.ram_ceiling_mb,
            });
        }
        if workload.peak_vram_mb > profile.vram_cap_mb {
            return FitDecision::Hold(HoldReason::VramExceedsCap {
                required_mb: workload.peak_vram_mb,
                cap_mb: profile.vram_cap_mb,
            });
        }
    } else {
        if workload.peak_ram_mb > profile.ram_ceiling_mb {
            return FitDecision::Hold(HoldReason::RamExceedsCeiling {
                required_mb: workload.peak_ram_mb,
                ceiling_mb: profile.ram_ceiling_mb,
            });
        }
        if workload.peak_vram_mb > profile.vram_cap_mb {
            return FitDecision::Hold(HoldReason::VramExceedsCap {
                required_mb: workload.peak_vram_mb,
                cap_mb: profile.vram_cap_mb,
            });
        }
    }

    FitDecision::AdvisoryEligible(FitAdvisory {
        topology: profile.topology,
        vram_cap_mb: profile.vram_cap_mb,
        ram_ceiling_mb: profile.ram_ceiling_mb,
        d3cold_eligible: profile.d3cold_eligible,
    })
}

/// Identity claim used for duplicate-identity and replay/rollback vectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerIdentityClaim {
    pub schema_version: u16,
    pub worker_id: String,
    pub trust_domain: String,
    pub generation: u64,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityHold {
    UnsupportedSchemaVersion { found: u16 },
    MissingIdentity(&'static str),
    DuplicateWorkerIdentity {
        worker_id: String,
        existing_domain: String,
        incoming_domain: String,
    },
    ReplayOrRollback {
        worker_id: String,
        last_generation: u64,
        incoming_generation: u64,
    },
}

/// In-memory, non-authorizing directory that accepts only one domain per
/// worker and strictly increasing generations. It does not enroll devices.
#[derive(Debug, Default)]
pub struct AdvisoryIdentityLedger {
    last: BTreeMap<String, WorkerIdentityClaim>,
}

impl AdvisoryIdentityLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, claim: WorkerIdentityClaim) -> Result<(), IdentityHold> {
        if claim.schema_version != CAPABILITY_SCHEMA_VERSION {
            return Err(IdentityHold::UnsupportedSchemaVersion {
                found: claim.schema_version,
            });
        }
        for (value, field) in [
            (&claim.worker_id, "worker_id"),
            (&claim.trust_domain, "trust_domain"),
            (&claim.digest, "digest"),
        ] {
            if value.trim().is_empty() {
                return Err(IdentityHold::MissingIdentity(field));
            }
        }
        if let Some(existing) = self.last.get(&claim.worker_id) {
            if existing.trust_domain != claim.trust_domain {
                return Err(IdentityHold::DuplicateWorkerIdentity {
                    worker_id: claim.worker_id.clone(),
                    existing_domain: existing.trust_domain.clone(),
                    incoming_domain: claim.trust_domain.clone(),
                });
            }
            if claim.generation <= existing.generation {
                return Err(IdentityHold::ReplayOrRollback {
                    worker_id: claim.worker_id.clone(),
                    last_generation: existing.generation,
                    incoming_generation: claim.generation,
                });
            }
        }
        self.last.insert(claim.worker_id.clone(), claim);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.last.len()
    }

    pub fn is_empty(&self) -> bool {
        self.last.is_empty()
    }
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

/// Deterministic advisory JSON for a single fit evaluation. It always reports
/// `authorization: NOT_AUTHORIZATION` and `dispatch_allowed: false`.
pub fn render_fit_json(record: &CapabilityRecord, workload: &WorkloadRequirement) -> String {
    let decision = evaluate_workload(record, workload);
    let (decision_name, hold_reason, envelope) = match decision {
        FitDecision::AdvisoryEligible(advisory) => (
            "ADVISORY_ELIGIBLE",
            "null".to_string(),
            format!(
                "{{\"topology\": \"{}\", \"vram_cap_mb\": {}, \"ram_ceiling_mb\": {}, \"d3cold_eligible\": {}}}",
                advisory.topology.as_str(),
                advisory.vram_cap_mb,
                advisory.ram_ceiling_mb,
                advisory.d3cold_eligible
            ),
        ),
        FitDecision::Hold(reason) => (
            "HOLD",
            format!("\"{}\"", reason.code()),
            "null".to_string(),
        ),
    };
    format!(
        "{{\n  \"schema_version\": {},\n  \"advisory_only\": {},\n  \"runtime_enforced\": {},\n  \"authorization\": \"{}\",\n  \"dispatch_allowed\": {},\n  \"device_id\": \"{}\",\n  \"task_id\": \"{}\",\n  \"decision\": \"{}\",\n  \"hold_reason\": {},\n  \"envelope\": {}\n}}\n",
        CAPABILITY_SCHEMA_VERSION,
        ADVISORY_ONLY,
        RUNTIME_ENFORCED,
        AUTHORIZATION,
        DISPATCH_ALLOWED,
        json_escape(&record.device_id),
        json_escape(&workload.task_id),
        decision_name,
        hold_reason,
        envelope
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_record() -> CapabilityRecord {
        CapabilityRecord {
            schema_version: CAPABILITY_SCHEMA_VERSION,
            device_id: "rtx3060-host".to_string(),
            trust_domain: "local-owner".to_string(),
            os: "bazzite-nvidia-open".to_string(),
            isa: Isa::X86_64,
            backend_id: "llama.cpp-cuda-12.4".to_string(),
            memory_kind: MemoryKind::Discrete,
            total_ram_mb: 16_384,
            uma_carveout_mb: 0,
            physical_cores: 8,
            discrete_vram_mb: Some(6_144),
            external_dgpu_display: false,
            on_ac_power: true,
            supported_model_formats: vec!["gguf".to_string()],
            supported_quantizations: vec!["Q4_K_M".to_string(), "Q8_0".to_string()],
            max_context_tokens: 32_768,
            telemetry: Telemetry {
                complete: true,
                age_ms: Some(250),
                max_age_ms: 5_000,
                utc_correlated: true,
                clock_domain: "boottime-monotonic".to_string(),
                source_id: "ai-hw-probe".to_string(),
            },
        }
    }

    fn reference_workload() -> WorkloadRequirement {
        WorkloadRequirement {
            schema_version: CAPABILITY_SCHEMA_VERSION,
            task_id: "task-1".to_string(),
            revision: "f7be400".to_string(),
            model_artifact_id: "sha256:00fe7986".to_string(),
            quantization: "Q4_K_M".to_string(),
            model_format: "gguf".to_string(),
            required_isa: Isa::X86_64,
            required_backend_id: "llama.cpp-cuda-12.4".to_string(),
            required_context_tokens: 16_384,
            required_output_tokens: 1_024,
            peak_ram_mb: 3_500,
            peak_vram_mb: 3_000,
            requires_gpu: true,
            deterministic_verifier: "cargo-test".to_string(),
        }
    }

    fn hold_reason(record: &CapabilityRecord, workload: &WorkloadRequirement) -> HoldReason {
        match evaluate_workload(record, workload) {
            FitDecision::Hold(reason) => reason,
            FitDecision::AdvisoryEligible(_) => panic!("expected HOLD"),
        }
    }

    #[test]
    fn schema_keys_reject_unknown_missing_duplicates_and_empty() {
        assert_eq!(validate_schema_keys(&["a", "b"], &["b", "a"]), Ok(()));
        assert_eq!(
            validate_schema_keys(&["a", "b"], &["a", "b", "future"]),
            Err(SchemaError::UnknownKeys(vec!["future".to_string()]))
        );
        assert_eq!(
            validate_schema_keys(&["a", "b"], &["a", "a", "b"]),
            Err(SchemaError::DuplicateKeys(vec!["a".to_string()]))
        );
        assert_eq!(
            validate_schema_keys(&["a", "b"], &["a"]),
            Err(SchemaError::MissingKeys(vec!["b".to_string()]))
        );
        assert_eq!(
            validate_schema_keys(&["a"], &[" "]),
            Err(SchemaError::EmptyKey)
        );
        for keys in [&CAPABILITY_RECORD_KEYS[..], &WORKLOAD_REQUIREMENT_KEYS[..]] {
            let mut unique = BTreeSet::new();
            for key in keys {
                assert!(unique.insert(*key), "duplicate contract key {key}");
            }
        }
    }

    #[test]
    fn unknown_schema_versions_hold_closed() {
        let record = reference_record();
        let workload = reference_workload();
        let mut bad_record = record.clone();
        bad_record.schema_version = 2;
        assert_eq!(
            hold_reason(&bad_record, &workload),
            HoldReason::UnsupportedRecordSchemaVersion { found: 2 }
        );
        let mut bad_workload = workload;
        bad_workload.schema_version = 9;
        assert_eq!(
            hold_reason(&record, &bad_workload),
            HoldReason::UnsupportedWorkloadSchemaVersion { found: 9 }
        );
    }

    #[test]
    fn incompatible_isa_backend_format_quantization_and_context_hold() {
        let record = reference_record();
        let mut workload = reference_workload();
        workload.required_isa = Isa::Aarch64;
        assert_eq!(
            hold_reason(&record, &workload),
            HoldReason::IncompatibleIsa {
                record: Isa::X86_64,
                required: Isa::Aarch64
            }
        );

        let mut workload = reference_workload();
        workload.required_backend_id = "llama.cpp-vulkan".to_string();
        assert_eq!(hold_reason(&record, &workload), HoldReason::UnsupportedBackend);

        let mut workload = reference_workload();
        workload.model_format = "safetensors".to_string();
        assert_eq!(
            hold_reason(&record, &workload),
            HoldReason::UnsupportedModelFormat
        );

        let mut workload = reference_workload();
        workload.quantization = "IQ4_XS".to_string();
        assert_eq!(
            hold_reason(&record, &workload),
            HoldReason::UnsupportedQuantization
        );

        let mut workload = reference_workload();
        workload.required_context_tokens = 32_000;
        assert_eq!(
            hold_reason(&record, &workload),
            HoldReason::ContextExceedsCapability {
                required: 33_024,
                available: 32_768
            }
        );

        let mut workload = reference_workload();
        workload.required_context_tokens = 0;
        workload.required_output_tokens = 0;
        assert_eq!(
            hold_reason(&record, &workload),
            HoldReason::InvalidContextRequirement
        );
    }

    #[test]
    fn memory_accounting_rejects_inconsistent_or_mixed_records() {
        let workload = reference_workload();
        let mut bad = reference_record();
        bad.discrete_vram_mb = None;
        assert_eq!(
            hold_reason(&bad, &workload),
            HoldReason::InvalidMemoryRecord("discrete_vram_mb")
        );

        let mut bad = reference_record();
        bad.uma_carveout_mb = 512;
        assert_eq!(
            hold_reason(&bad, &workload),
            HoldReason::InvalidMemoryRecord("uma_carveout_mb")
        );

        let mut bad = reference_record();
        bad.memory_kind = MemoryKind::Unified;
        assert_eq!(
            hold_reason(&bad, &workload),
            HoldReason::InvalidMemoryRecord("unified_has_discrete_vram")
        );

        let mut unified = reference_record();
        unified.memory_kind = MemoryKind::Unified;
        unified.discrete_vram_mb = None;
        unified.total_ram_mb = 32_768;
        unified.uma_carveout_mb = 4_096;
        unified.physical_cores = 8;
        let mut workload = reference_workload();
        workload.peak_ram_mb = 3_000;
        workload.peak_vram_mb = 8_000;
        let decision = evaluate_workload(&unified, &workload);
        match decision {
            FitDecision::AdvisoryEligible(advisory) => {
                assert_eq!(advisory.topology, MemoryTopology::UnifiedMem);
                assert_eq!(advisory.vram_cap_mb, ((32_768 - 4_096) * 45) / 100);
                assert_eq!(advisory.ram_ceiling_mb, 32_768 - 4_096 - 3_072);
            }
            other => panic!("expected unified advisory, got {other:?}"),
        }

        let mut over_ram = workload.clone();
        over_ram.peak_ram_mb = 20_000;
        assert_eq!(
            hold_reason(&unified, &over_ram),
            HoldReason::RamExceedsCeiling {
                required_mb: 28_000,
                ceiling_mb: 25_600
            }
        );

        let mut over_vram = workload.clone();
        over_vram.peak_vram_mb = 12_903;
        assert_eq!(
            hold_reason(&unified, &over_vram),
            HoldReason::VramExceedsCap {
                required_mb: 12_903,
                cap_mb: 12_902
            }
        );

        let mut bad_carveout = unified;
        bad_carveout.uma_carveout_mb = 40_000;
        assert_eq!(
            hold_reason(&bad_carveout, &workload),
            HoldReason::InvalidMemoryRecord("uma_carveout_mb")
        );
    }

    #[test]
    fn display_and_power_changes_recompute_caps_and_gate_gpu() {
        let record = reference_record();
        let mut workload = reference_workload();
        workload.peak_vram_mb = 5_000;

        match evaluate_workload(&record, &workload) {
            FitDecision::AdvisoryEligible(advisory) => {
                assert_eq!(advisory.vram_cap_mb, 5_300);
                assert!(!advisory.d3cold_eligible);
            }
            other => panic!("expected internal-display advisory, got {other:?}"),
        }

        let mut external = record.clone();
        external.external_dgpu_display = true;
        assert_eq!(
            hold_reason(&external, &workload),
            HoldReason::VramExceedsCap {
                required_mb: 5_000,
                cap_mb: 4_800
            }
        );

        let mut battery = record.clone();
        battery.on_ac_power = false;
        assert_eq!(
            hold_reason(&battery, &workload),
            HoldReason::GpuRequiresAcPower
        );

        let mut cpu_workload = reference_workload();
        cpu_workload.requires_gpu = false;
        cpu_workload.peak_vram_mb = 0;
        match evaluate_workload(&battery, &cpu_workload) {
            FitDecision::AdvisoryEligible(advisory) => assert!(advisory.d3cold_eligible),
            other => panic!("expected battery CPU advisory, got {other:?}"),
        }

        let mut battery_external = battery;
        battery_external.external_dgpu_display = true;
        match evaluate_workload(&battery_external, &cpu_workload) {
            FitDecision::AdvisoryEligible(advisory) => assert!(!advisory.d3cold_eligible),
            other => panic!("expected battery external advisory, got {other:?}"),
        }
    }

    #[test]
    fn stale_partial_and_uncorrelated_telemetry_hold() {
        let workload = reference_workload();
        let mut record = reference_record();
        record.telemetry.complete = false;
        assert_eq!(
            hold_reason(&record, &workload),
            HoldReason::IncompleteTelemetry
        );

        let mut record = reference_record();
        record.telemetry.age_ms = None;
        assert_eq!(
            hold_reason(&record, &workload),
            HoldReason::UnknownTelemetryAge
        );

        let mut record = reference_record();
        record.telemetry.age_ms = Some(5_001);
        assert_eq!(
            hold_reason(&record, &workload),
            HoldReason::StaleTelemetry {
                age_ms: 5_001,
                max_age_ms: 5_000
            }
        );

        let mut record = reference_record();
        record.telemetry.max_age_ms = 0;
        assert_eq!(
            hold_reason(&record, &workload),
            HoldReason::InvalidTelemetryWindow
        );

        let mut record = reference_record();
        record.telemetry.utc_correlated = false;
        assert_eq!(
            hold_reason(&record, &workload),
            HoldReason::UncorrelatedClock
        );

        let mut record = reference_record();
        record.telemetry.clock_domain = String::new();
        assert_eq!(
            hold_reason(&record, &workload),
            HoldReason::MissingProvenance("clock_domain")
        );

        let mut record = reference_record();
        record.telemetry.source_id = " ".to_string();
        assert_eq!(
            hold_reason(&record, &workload),
            HoldReason::MissingProvenance("source_id")
        );

        let mut record = reference_record();
        record.telemetry.age_ms = Some(5_000);
        assert!(matches!(
            evaluate_workload(&record, &workload),
            FitDecision::AdvisoryEligible(_)
        ));
    }

    #[test]
    fn tier0_floor_and_invalid_peaks_hold() {
        let workload = reference_workload();
        let mut record = reference_record();
        record.total_ram_mb = 8_191;
        assert_eq!(hold_reason(&record, &workload), HoldReason::Tier0SafeFloor);

        let mut record = reference_record();
        record.physical_cores = 3;
        assert_eq!(hold_reason(&record, &workload), HoldReason::Tier0SafeFloor);

        let mut bad = reference_workload();
        bad.peak_ram_mb = 0;
        assert_eq!(
            hold_reason(&reference_record(), &bad),
            HoldReason::InvalidPeaks
        );

        let mut bad = reference_workload();
        bad.peak_vram_mb = 0;
        assert_eq!(
            hold_reason(&reference_record(), &bad),
            HoldReason::InvalidPeaks
        );

        let mut bad = reference_workload();
        bad.requires_gpu = false;
        bad.peak_vram_mb = 128;
        assert_eq!(
            hold_reason(&reference_record(), &bad),
            HoldReason::InvalidPeaks
        );

        let mut bad = reference_workload();
        bad.peak_ram_mb = MAX_MEMORY_MB + 1;
        assert_eq!(
            hold_reason(&reference_record(), &bad),
            HoldReason::InvalidPeaks
        );

        let mut missing_identity = reference_workload();
        missing_identity.deterministic_verifier = String::new();
        assert_eq!(
            hold_reason(&reference_record(), &missing_identity),
            HoldReason::MissingIdentity("deterministic_verifier")
        );
    }

    #[test]
    fn duplicate_worker_identity_and_replay_hold_closed() {
        let base_claim = WorkerIdentityClaim {
            schema_version: CAPABILITY_SCHEMA_VERSION,
            worker_id: "worker-1".to_string(),
            trust_domain: "local-owner".to_string(),
            generation: 1,
            digest: "sha256:aaa".to_string(),
        };
        let mut ledger = AdvisoryIdentityLedger::new();
        assert!(ledger.is_empty());
        assert_eq!(ledger.observe(base_claim.clone()), Ok(()));
        assert_eq!(ledger.len(), 1);

        assert_eq!(
            ledger.observe(base_claim.clone()),
            Err(IdentityHold::ReplayOrRollback {
                worker_id: "worker-1".to_string(),
                last_generation: 1,
                incoming_generation: 1
            })
        );

        let mut rollback = base_claim.clone();
        rollback.generation = 0;
        assert_eq!(
            ledger.observe(rollback),
            Err(IdentityHold::ReplayOrRollback {
                worker_id: "worker-1".to_string(),
                last_generation: 1,
                incoming_generation: 0
            })
        );

        let mut hijack = base_claim.clone();
        hijack.generation = 2;
        hijack.trust_domain = "other-owner".to_string();
        assert_eq!(
            ledger.observe(hijack),
            Err(IdentityHold::DuplicateWorkerIdentity {
                worker_id: "worker-1".to_string(),
                existing_domain: "local-owner".to_string(),
                incoming_domain: "other-owner".to_string()
            })
        );

        let mut next = base_claim.clone();
        next.generation = 2;
        next.digest = "sha256:bbb".to_string();
        assert_eq!(ledger.observe(next), Ok(()));

        let mut other_worker = base_claim;
        other_worker.worker_id = "worker-2".to_string();
        other_worker.trust_domain = "other-owner".to_string();
        assert_eq!(ledger.observe(other_worker), Ok(()));
        assert_eq!(ledger.len(), 2);

        let mut bad_version = ledger_claim_for_test();
        bad_version.schema_version = 2;
        assert_eq!(
            ledger.observe(bad_version),
            Err(IdentityHold::UnsupportedSchemaVersion { found: 2 })
        );

        let mut empty_digest = ledger_claim_for_test();
        empty_digest.digest = String::new();
        assert_eq!(
            ledger.observe(empty_digest),
            Err(IdentityHold::MissingIdentity("digest"))
        );
    }

    fn ledger_claim_for_test() -> WorkerIdentityClaim {
        WorkerIdentityClaim {
            schema_version: CAPABILITY_SCHEMA_VERSION,
            worker_id: "worker-3".to_string(),
            trust_domain: "local-owner".to_string(),
            generation: 1,
            digest: "sha256:ccc".to_string(),
        }
    }

    #[test]
    fn fit_json_is_deterministic_advisory_and_never_authorization() {
        let record = reference_record();
        let workload = reference_workload();
        let json = render_fit_json(&record, &workload);
        assert_eq!(json, render_fit_json(&record, &workload));
        assert!(json.contains("\"schema_version\": 1"));
        assert!(json.contains("\"advisory_only\": true"));
        assert!(json.contains("\"runtime_enforced\": false"));
        assert!(json.contains("\"authorization\": \"NOT_AUTHORIZATION\""));
        assert!(json.contains("\"dispatch_allowed\": false"));
        assert!(json.contains("\"decision\": \"ADVISORY_ELIGIBLE\""));
        assert!(json.contains("\"hold_reason\": null"));
        assert!(json.contains("\"topology\": \"DISCRETE_VRAM\""));
        assert!(json.contains("\"vram_cap_mb\": 5300"));
        assert!(json.contains("\"ram_ceiling_mb\": 13500"));

        let mut stale = record;
        stale.telemetry.age_ms = Some(9_999);
        let held = render_fit_json(&stale, &workload);
        assert!(held.contains("\"decision\": \"HOLD\""));
        assert!(held.contains("\"hold_reason\": \"stale_telemetry\""));
        assert!(held.contains("\"envelope\": null"));
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}

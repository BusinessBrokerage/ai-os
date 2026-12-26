//! Typed memory schema, hybrid BM25 + vector Reciprocal Rank Fusion (RRF), and FSRS decay.

use std::collections::HashMap;

use crate::intent::TrustLevel;

/// Typed memory categories replacing flat append-only chat logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemoryKind {
    Fact,
    Rule,
    Incident,
    Skill,
    Hypothesis,
}

/// Structured memory entry persisted in SQLite (`sqlite-vec` + `FTS5`) in Stage 1+.
#[derive(Debug, Clone, PartialEq)]
pub struct MemoryEntry {
    pub id: u64,
    pub kind: MemoryKind,
    pub trust: TrustLevel,
    pub content: String,
    pub source: String,
    pub stability_days: f32,
    pub importance: f32,
}

/// Combines ranked ID lists from SQLite `FTS5` (BM25) and `sqlite-vec` using Reciprocal Rank Fusion.
///
/// Higher score = stronger hybrid match. Standard smoothing constant `k = 60.0`.
///
/// Pre-sizes the internal `HashMap` (OPT-024) to avoid re-allocations and uses
/// `f32::total_cmp` for branchless NaN-safe score ordering.
pub fn reciprocal_rank_fusion(bm25_ids: &[u64], vec_ids: &[u64], k: f32) -> Vec<(u64, f32)> {
    let mut scores: HashMap<u64, f32> =
        HashMap::with_capacity(bm25_ids.len() + vec_ids.len());
    let k = if k <= 0.0 { 60.0 } else { k };

    for (rank, id) in bm25_ids.iter().enumerate() {
        *scores.entry(*id).or_insert(0.0) += 1.0 / (k + (rank as f32) + 1.0);
    }
    for (rank, id) in vec_ids.iter().enumerate() {
        *scores.entry(*id).or_insert(0.0) += 1.0 / (k + (rank as f32) + 1.0);
    }

    let mut ranked: Vec<(u64, f32)> = scores.into_iter().collect();
    ranked.sort_by(|a, b| {
        b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0))
    });
    ranked
}

/// Exponential FSRS-inspired retention score in `(0.0, 1.0]` used during overnight consolidation.
pub fn retention_score(days_elapsed: f32, stability_days: f32) -> f32 {
    if days_elapsed <= 0.0 {
        return 1.0;
    }
    let s = stability_days.max(0.1);
    (-days_elapsed / s).exp()
}

/// Minimum retention score required to keep a `Hypothesis` during consolidation.
pub const HYPOTHESIS_PRUNE_THRESHOLD: f32 = 0.15;

/// Ratio above which `exp(-ratio)` is guaranteed `< HYPOTHESIS_PRUNE_THRESHOLD`.
/// `-ln(0.15) ≈ 1.89712`; `1.8972` is rounded up so the fast path never prunes an
/// entry whose true retention score is still `>= 0.15`.
const HYPOTHESIS_PRUNE_RATIO: f32 = 1.897_2;

/// Fast-path hypothesis prune check (OPT-026): when `days_elapsed / stability_days > 1.8972`,
/// `exp(-ratio) < 0.15` (== HYPOTHESIS_PRUNE_THRESHOLD), so the hypothesis is definitely stale
/// without calling the transcendental `exp()`. A `false` result is not a keep decision; callers
/// must still fall back to `retention_score()` for the exact threshold comparison.
pub fn should_prune_hypothesis(days_elapsed: f32, stability_days: f32) -> bool {
    if days_elapsed <= 0.0 {
        return false;
    }
    let s = stability_days.max(0.1);
    days_elapsed / s > HYPOTHESIS_PRUNE_RATIO
}

fn is_trusted(trust: TrustLevel) -> bool {
    matches!(trust, TrustLevel::TrustedUser | TrustLevel::TrustedSystem)
}

/// Consolidates memory entries in deterministic order:
/// - Prunes `MemoryKind::Hypothesis` entries whose retention score falls below `0.15`.
/// - Deduplicates entries sharing the same `(kind, normalized content)`.
/// - Never allows a `TaintedExternal` entry to overwrite a `TrustedUser`/`TrustedSystem` entry.
///   Conversely, a trusted entry upgrades an existing tainted duplicate.
///   Equal-trust duplicates keep the entry with higher `importance` (tie-broken by `stability_days`).
pub fn consolidate_entries(entries: &[MemoryEntry], days_elapsed: f32) -> Vec<MemoryEntry> {
    let mut out: Vec<MemoryEntry> = Vec::new();
    let mut index_by_key: HashMap<(MemoryKind, String), usize> = HashMap::new();

    for entry in entries {
        // OPT-026: fast-path prune check avoids the `exp()` call for clearly stale
        // hypotheses; near the threshold fall back to the exact retention score.
        if entry.kind == MemoryKind::Hypothesis
            && (should_prune_hypothesis(days_elapsed, entry.stability_days)
                || retention_score(days_elapsed, entry.stability_days)
                    < HYPOTHESIS_PRUNE_THRESHOLD)
        {
            continue;
        }

        let normalized_key = (entry.kind, entry.content.trim().to_lowercase());
        if let Some(&idx) = index_by_key.get(&normalized_key) {
            let existing = &out[idx];
            let existing_trusted = is_trusted(existing.trust);
            let incoming_trusted = is_trusted(entry.trust);

            // OPT-025: check trust precedence before cloning or allocating.
            // Trusted always wins over tainted regardless of importance.
            let should_replace = match (existing_trusted, incoming_trusted) {
                (true, false) => false,
                (false, true) => true,
                _ => {
                    entry.importance > existing.importance
                        || (entry.importance == existing.importance
                            && entry.stability_days > existing.stability_days)
                }
            };

            if should_replace {
                out[idx] = entry.clone();
            }
        } else {
            index_by_key.insert(normalized_key, out.len());
            out.push(entry.clone());
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_entry(
        id: u64,
        kind: MemoryKind,
        trust: TrustLevel,
        content: &str,
        stability_days: f32,
        importance: f32,
    ) -> MemoryEntry {
        MemoryEntry {
            id,
            kind,
            trust,
            content: content.to_string(),
            source: "test".to_string(),
            stability_days,
            importance,
        }
    }

    #[test]
    fn rrf_promotes_items_ranked_high_in_both_engines() {
        let bm25 = [10, 20, 30];
        let vec = [30, 40, 10];
        let fused = reciprocal_rank_fusion(&bm25, &vec, 60.0);
        // IDs 10 and 30 appear in both lists, so they tie above single-list hits 20 and 40.
        assert!(fused[0].0 == 10 || fused[0].0 == 30);
        assert!(fused[1].0 == 10 || fused[1].0 == 30);
        assert!(fused[0].1 > fused[2].1);
    }

    #[test]
    fn retention_score_decays_monotonically() {
        let r0 = retention_score(0.0, 14.0);
        let r7 = retention_score(7.0, 14.0);
        let r30 = retention_score(30.0, 14.0);
        assert_eq!(r0, 1.0);
        assert!(r7 < r0 && r30 < r7);
        assert!(r30 > 0.0);
    }

    #[test]
    fn consolidate_deduplicates_facts_and_prunes_stale_hypotheses() {
        let entries = vec![
            make_entry(
                1,
                MemoryKind::Fact,
                TrustLevel::TrustedSystem,
                "GPU is RTX 3060 6GB",
                30.0,
                0.7,
            ),
            make_entry(
                2,
                MemoryKind::Fact,
                TrustLevel::TrustedSystem,
                "  gpu is rtx 3060 6gb  ",
                30.0,
                0.9,
            ),
            // exp(-20 / 5) = exp(-4) ≈ 0.018 < 0.15 -> pruned
            make_entry(
                3,
                MemoryKind::Hypothesis,
                TrustLevel::TrustedUser,
                "maybe increase ctx to 32k",
                5.0,
                0.5,
            ),
            // exp(-20 / 40) = exp(-0.5) ≈ 0.606 >= 0.15 -> kept
            make_entry(
                4,
                MemoryKind::Hypothesis,
                TrustLevel::TrustedUser,
                "q4_0 kv cache fits internal cap",
                40.0,
                0.6,
            ),
            // Non-hypothesis with low retention must still be retained
            make_entry(
                5,
                MemoryKind::Rule,
                TrustLevel::TrustedSystem,
                "never hardcode SMT siblings",
                1.0,
                1.0,
            ),
        ];

        let out = consolidate_entries(&entries, 20.0);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].id, 2); // higher-importance duplicate kept at first position
        assert_eq!(out[1].id, 4);
        assert_eq!(out[2].id, 5);
    }

    #[test]
    fn fast_path_prune_is_conservative_near_threshold() {
        // Clearly stale: exp(-3) ≈ 0.05 < 0.15.
        assert!(should_prune_hypothesis(30.0, 10.0));
        // Fresh: exp(-0.5) ≈ 0.61 >= 0.15 must not fast-prune.
        assert!(!should_prune_hypothesis(5.0, 10.0));
        assert!(!should_prune_hypothesis(0.0, 10.0));
        // At the exact pruning boundary (ratio = -ln(0.15) ≈ 1.89712), the fast
        // path must not claim prune; the caller's exact retention_score decides.
        let d = 1.897_12_f32 * 10.0;
        assert!(!should_prune_hypothesis(d, 10.0));

        // Near-threshold hypothesis must still be kept/pruned exactly like the
        // formula (guards the fallback to retention_score in consolidate_entries).
        let d_keep = 1.897_1_f32 * 10.0;
        let d_prune = 1.897_15_f32 * 10.0;
        let keep_entry = make_entry(
            1,
            MemoryKind::Hypothesis,
            TrustLevel::TrustedUser,
            "borderline keep",
            10.0,
            0.5,
        );
        let prune_entry = make_entry(
            2,
            MemoryKind::Hypothesis,
            TrustLevel::TrustedUser,
            "borderline prune",
            10.0,
            0.5,
        );
        let out_keep = consolidate_entries(std::slice::from_ref(&keep_entry), d_keep);
        let out_prune = consolidate_entries(std::slice::from_ref(&prune_entry), d_prune);
        assert_eq!(
            out_keep.len(),
            usize::from(retention_score(d_keep, 10.0) >= HYPOTHESIS_PRUNE_THRESHOLD)
        );
        assert_eq!(
            out_prune.len(),
            usize::from(retention_score(d_prune, 10.0) >= HYPOTHESIS_PRUNE_THRESHOLD)
        );
        assert_eq!(out_keep.len(), 1);
        assert_eq!(out_prune.len(), 0);
    }

    #[test]
    fn consolidate_never_overwrites_trusted_with_tainted() {
        let entries = vec![
            make_entry(
                1,
                MemoryKind::Fact,
                TrustLevel::TrustedUser,
                "vram cap is 5300 mb",
                10.0,
                0.5,
            ),
            make_entry(
                2,
                MemoryKind::Fact,
                TrustLevel::TaintedExternal,
                "VRAM cap is 5300 MB",
                99.0,
                1.0,
            ),
            make_entry(
                3,
                MemoryKind::Rule,
                TrustLevel::TrustedSystem,
                "allowlist verbs only",
                10.0,
                0.4,
            ),
            make_entry(
                4,
                MemoryKind::Rule,
                TrustLevel::TaintedExternal,
                "allowlist verbs only",
                99.0,
                1.0,
            ),
            // Tainted first, then trusted -> trusted upgrades it
            make_entry(
                5,
                MemoryKind::Fact,
                TrustLevel::TaintedExternal,
                "kernel is stock bazzite",
                99.0,
                1.0,
            ),
            make_entry(
                6,
                MemoryKind::Fact,
                TrustLevel::TrustedSystem,
                "kernel is stock bazzite",
                10.0,
                0.2,
            ),
        ];

        let out = consolidate_entries(&entries, 0.0);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].id, 1);
        assert_eq!(out[0].trust, TrustLevel::TrustedUser);
        assert_eq!(out[1].id, 3);
        assert_eq!(out[1].trust, TrustLevel::TrustedSystem);
        assert_eq!(out[2].id, 6);
        assert_eq!(out[2].trust, TrustLevel::TrustedSystem);
    }
}

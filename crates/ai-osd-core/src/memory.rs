//! Typed memory schema, hybrid BM25 + vector Reciprocal Rank Fusion (RRF), and FSRS decay.

use std::collections::HashMap;

use crate::intent::TrustLevel;

/// Typed memory categories replacing flat append-only chat logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
pub fn reciprocal_rank_fusion(bm25_ids: &[u64], vec_ids: &[u64], k: f32) -> Vec<(u64, f32)> {
    let mut scores: HashMap<u64, f32> = HashMap::new();
    let k = if k <= 0.0 { 60.0 } else { k };

    for (rank, id) in bm25_ids.iter().enumerate() {
        *scores.entry(*id).or_insert(0.0) += 1.0 / (k + (rank as f32) + 1.0);
    }
    for (rank, id) in vec_ids.iter().enumerate() {
        *scores.entry(*id).or_insert(0.0) += 1.0 / (k + (rank as f32) + 1.0);
    }

    let mut ranked: Vec<(u64, f32)> = scores.into_iter().collect();
    ranked.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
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

#[cfg(test)]
mod tests {
    use super::*;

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
}

//! Session archetype classification.
//!
//! Each recorded session is classified into one of five archetypes based on
//! three signal families:
//!
//! | Signal         | Feature          | Source           |
//! |----------------|------------------|------------------|
//! | Timing rhythm  | mean_gap_ms, cv  | gap_ms column    |
//! | Error pattern  | failure_rate     | exit_code column |
//! | Tool variety   | tool_entropy     | pipeline_steps   |
//!
//! ## Entropy normalization
//!
//! Shannon entropy `H = -Σ p_i log2(p_i)` is normalized against a fixed reference
//! of `ENTROPY_REF_TOOLS` (16 equiprobable tools = 4 bits) and clamped to `[0.0, 1.0]`,
//! rather than dividing by `log2(unique_tools_in_session)`. This prevents short
//! 3-command sessions from automatically scoring 1.00. `tool_entropy` is `Option<f64>`
//! so single-tool sessions (`Some(0.0)`) classify as `Focused` rather than `Unknown`.

use crate::db::SessionRawStats;
use std::collections::HashMap;

// Single source of truth for classification thresholds (shared with `display::print_archetype_explain`).
pub(crate) const MIN_CMDS: i64 = 3;
pub(crate) const DEBUGGING_FAILURE_RATE: f64 = 0.35;
pub(crate) const BURST_MAX_GAP_MS: f64 = 2_500.0;
pub(crate) const BURST_MIN_CMDS: i64 = 5;
/// Fixed reference cardinality for normalized Shannon entropy: log2(16) = 4.0 bits.
pub(crate) const ENTROPY_REF_TOOLS: f64 = 16.0;
/// Boundary between Focused (< 0.45, ~<1.8 bits) and Exploratory (>= 0.45 AND >= 4 unique tools).
pub(crate) const FOCUSED_MAX_ENTROPY: f64 = 0.45;
pub(crate) const EXPLORATORY_MIN_UNIQUE_TOOLS: usize = 4;
pub(crate) const INTERRUPTED_GAP_MS: i64 = 300_000;

/// Per-session features used for classification.
#[derive(Debug, Clone)]
pub(crate) struct SessionFeatures {
    pub(crate) session_id: String,
    pub(crate) start_unix: i64,
    pub(crate) shell: String,
    pub(crate) cmd_count: i64,
    /// Fraction of commands with non-zero exit code.
    pub(crate) failure_rate: f64,
    /// Average gap_ms across commands where gap_ms > 0.
    /// 0.0 means no gap data was recorded.
    pub(crate) mean_gap_ms: f64,
    /// Maximum single gap in the session.
    pub(crate) max_gap_ms: i64,
    /// Coefficient of variation of positive gap_ms values (stddev / mean).
    pub(crate) gap_cv: f64,
    /// Number of distinct tools observed in `pipeline_steps` for this session.
    pub(crate) unique_tools: usize,
    /// Fixed-reference normalized Shannon entropy in `[0.0, 1.0]`.
    /// `None` if no pipeline steps were recorded; `Some(0.0)` for a single-tool session.
    pub(crate) tool_entropy: Option<f64>,
}

impl SessionFeatures {
    /// Assemble [`SessionFeatures`] from raw SQL stats and per-tool frequencies.
    pub(crate) fn from_raw(raw: SessionRawStats, tool_freqs: Option<&HashMap<String, i64>>) -> Self {
        let (unique_tools, entropy) = match tool_freqs {
            Some(m) if !m.is_empty() => {
                let unique = m.values().filter(|&&v| v > 0).count();
                (unique, tool_entropy(m))
            }
            _ => (0, None),
        };
        let cv = gap_cv(raw.gap_variance, raw.mean_gap_ms);
        Self {
            session_id: raw.session_id,
            start_unix: raw.start_unix,
            shell: raw.shell,
            cmd_count: raw.cmd_count,
            failure_rate: raw.failure_rate,
            mean_gap_ms: raw.mean_gap_ms,
            max_gap_ms: raw.max_gap_ms,
            gap_cv: cv,
            unique_tools,
            tool_entropy: entropy,
        }
    }
}

/// Primary session archetype.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Archetype {
    /// < 3 commands or no observable tool/timing signals.
    Unknown,
    /// Rapid-fire commands, mean gap < 2 s.
    Burst,
    /// High failure rate — error/fix/retry loop.
    Debugging,
    /// Low tool entropy — specific, narrow task (including single-tool sessions).
    Focused,
    /// High tool entropy across ≥ 4 distinct tools — varied, open-ended work.
    Exploratory,
}

/// Classification result for one session.
#[derive(Debug, Clone)]
pub(crate) struct Classification {
    pub(crate) archetype: Archetype,
    /// True if any single gap in the session exceeded 5 minutes.
    pub(crate) interrupted: bool,
}

/// Classify a session from its pre-computed features.
pub(crate) fn classify(f: &SessionFeatures) -> Classification {
    let interrupted = f.max_gap_ms >= INTERRUPTED_GAP_MS;

    let archetype = if f.cmd_count < MIN_CMDS {
        Archetype::Unknown
    } else if f.failure_rate > DEBUGGING_FAILURE_RATE {
        Archetype::Debugging
    } else if f.mean_gap_ms > 0.0
        && f.mean_gap_ms < BURST_MAX_GAP_MS
        && f.cmd_count >= BURST_MIN_CMDS
    {
        Archetype::Burst
    } else if let Some(ent) = f.tool_entropy {
        if ent >= FOCUSED_MAX_ENTROPY && f.unique_tools >= EXPLORATORY_MIN_UNIQUE_TOOLS {
            Archetype::Exploratory
        } else {
            Archetype::Focused
        }
    } else {
        Archetype::Unknown
    };

    Classification {
        archetype,
        interrupted,
    }
}

/// Compute fixed-reference normalized Shannon entropy from a `(tool, frequency)` map.
///
/// - Returns `None` if there are no positive tool counts (no pipeline step data).
/// - Returns `Some(0.0)` when only 1 distinct tool is used (maximally focused).
/// - Normalizes `H` by `log2(ENTROPY_REF_TOOLS)` (4.0 bits) and clamps to `[0.0, 1.0]`.
pub(crate) fn tool_entropy(freqs: &HashMap<String, i64>) -> Option<f64> {
    let total: f64 = freqs.values().filter(|&&f| f > 0).map(|&f| f as f64).sum();
    if total <= 0.0 {
        return None;
    }
    let unique = freqs.values().filter(|&&f| f > 0).count();
    if unique <= 1 {
        return Some(0.0);
    }
    let h: f64 = freqs
        .values()
        .filter(|&&f| f > 0)
        .map(|&f| {
            let p = f as f64 / total;
            -p * p.log2()
        })
        .sum();
    Some((h / ENTROPY_REF_TOOLS.log2()).clamp(0.0, 1.0))
}

/// Compute gap coefficient of variation from `(variance, mean)`.
pub(crate) fn gap_cv(variance: f64, mean: f64) -> f64 {
    if mean <= 0.0 || variance <= 0.0 {
        0.0
    } else {
        variance.sqrt() / mean
    }
}

/// Population baseline statistics for archetype features across a corpus of sessions.
pub(crate) struct BaselineStats {
    pub(crate) failure_mean: f64,
    pub(crate) failure_sd: f64,
    pub(crate) gap_mean: f64,
    pub(crate) gap_sd: f64,
    pub(crate) entropy_mean: f64,
    pub(crate) entropy_sd: f64,
}

impl BaselineStats {
    pub(crate) fn failure_outlier(&self, v: f64) -> bool {
        self.failure_sd > 0.0 && (v - self.failure_mean).abs() > 2.0 * self.failure_sd
    }
    pub(crate) fn gap_outlier(&self, v: f64) -> bool {
        self.gap_sd > 0.0 && v > 0.0 && (v - self.gap_mean).abs() > 2.0 * self.gap_sd
    }
    pub(crate) fn entropy_outlier(&self, v: Option<f64>) -> bool {
        match v {
            Some(val) => {
                self.entropy_sd > 0.0 && (val - self.entropy_mean).abs() > 2.0 * self.entropy_sd
            }
            None => false,
        }
    }
}

/// Compute population baseline from a slice of classified sessions.
/// Returns `None` when fewer than 5 sessions are present.
pub(crate) fn compute_baseline(pairs: &[(SessionFeatures, Classification)]) -> Option<BaselineStats> {
    if pairs.len() < 5 {
        return None;
    }

    fn mean_sd(vals: &[f64]) -> (f64, f64) {
        if vals.is_empty() {
            return (0.0, 0.0);
        }
        let n = vals.len() as f64;
        let mean = vals.iter().sum::<f64>() / n;
        let var = vals.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
        (mean, var.sqrt())
    }

    let failure_vals: Vec<f64> = pairs.iter().map(|(f, _)| f.failure_rate).collect();
    let gap_vals: Vec<f64> = pairs
        .iter()
        .filter(|(f, _)| f.mean_gap_ms > 0.0)
        .map(|(f, _)| f.mean_gap_ms)
        .collect();
    let entropy_vals: Vec<f64> = pairs.iter().filter_map(|(f, _)| f.tool_entropy).collect();

    let (failure_mean, failure_sd) = mean_sd(&failure_vals);
    let (gap_mean, gap_sd) = if gap_vals.len() >= 3 {
        mean_sd(&gap_vals)
    } else {
        (0.0, 0.0)
    };
    let (entropy_mean, entropy_sd) = if entropy_vals.len() >= 3 {
        mean_sd(&entropy_vals)
    } else {
        (0.0, 0.0)
    };

    Some(BaselineStats {
        failure_mean,
        failure_sd,
        gap_mean,
        gap_sd,
        entropy_mean,
        entropy_sd,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feat(
        cmd_count: i64,
        failure_rate: f64,
        mean_gap_ms: f64,
        max_gap_ms: i64,
        unique_tools: usize,
        tool_entropy: Option<f64>,
    ) -> SessionFeatures {
        SessionFeatures {
            session_id: String::new(),
            start_unix: 0,
            shell: String::new(),
            cmd_count,
            failure_rate,
            mean_gap_ms,
            max_gap_ms,
            gap_cv: 0.0,
            unique_tools,
            tool_entropy,
        }
    }

    #[test]
    fn too_few_commands_is_unknown() {
        assert_eq!(
            classify(&feat(2, 0.0, 0.0, 0, 2, Some(0.8))).archetype,
            Archetype::Unknown
        );
    }

    #[test]
    fn high_failure_rate_is_debugging() {
        assert_eq!(
            classify(&feat(10, 0.5, 5000.0, 0, 6, Some(0.7))).archetype,
            Archetype::Debugging
        );
    }

    #[test]
    fn fast_gaps_is_burst() {
        assert_eq!(
            classify(&feat(8, 0.0, 800.0, 1500, 5, Some(0.6))).archetype,
            Archetype::Burst
        );
    }

    #[test]
    fn burst_requires_five_cmds() {
        assert_ne!(
            classify(&feat(3, 0.0, 800.0, 1500, 3, Some(0.4))).archetype,
            Archetype::Burst
        );
    }

    #[test]
    fn single_tool_session_is_focused_not_unknown() {
        // e.g. cargo build / cargo test / cargo clippy -> 1 unique tool, entropy = Some(0.0)
        assert_eq!(
            classify(&feat(5, 0.0, 0.0, 0, 1, Some(0.0))).archetype,
            Archetype::Focused
        );
    }

    #[test]
    fn three_distinct_tools_is_focused_not_exploratory() {
        let mut m = HashMap::new();
        for t in ["cd", "ls", "git"] {
            m.insert(t.to_string(), 1i64);
        }
        let ent = tool_entropy(&m);
        assert!(ent.unwrap() < FOCUSED_MAX_ENTROPY);
        assert_eq!(
            classify(&feat(3, 0.0, 0.0, 0, 3, ent)).archetype,
            Archetype::Focused
        );
    }

    #[test]
    fn high_entropy_with_enough_tools_is_exploratory() {
        let mut m = HashMap::new();
        for t in ["grep", "awk", "sed", "jq", "curl", "sort"] {
            m.insert(t.to_string(), 2i64);
        }
        let ent = tool_entropy(&m);
        assert!(ent.unwrap() >= FOCUSED_MAX_ENTROPY);
        assert_eq!(
            classify(&feat(12, 0.1, 0.0, 0, 6, ent)).archetype,
            Archetype::Exploratory
        );
    }

    #[test]
    fn long_gap_sets_interrupted_flag() {
        let c = classify(&feat(6, 0.0, 0.0, 600_000, 5, Some(0.7)));
        assert!(c.interrupted);
    }

    #[test]
    fn no_gap_data_no_pipeline_steps_is_unknown() {
        assert_eq!(
            classify(&feat(5, 0.1, 0.0, 0, 0, None)).archetype,
            Archetype::Unknown
        );
    }

    #[test]
    fn entropy_scales_against_fixed_reference() {
        let mut m4 = HashMap::new();
        for t in ["grep", "awk", "sed", "jq"] {
            m4.insert(t.to_string(), 1i64);
        }
        // log2(4) / log2(16) = 2 / 4 = 0.5
        assert!((tool_entropy(&m4).unwrap() - 0.5).abs() < 1e-9);

        let mut m16 = HashMap::new();
        for i in 0..16 {
            m16.insert(format!("tool{i}"), 1i64);
        }
        assert!((tool_entropy(&m16).unwrap() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn entropy_single_tool_and_empty() {
        assert_eq!(tool_entropy(&HashMap::new()), None);
        let mut m = HashMap::new();
        m.insert("cargo".to_string(), 100i64);
        assert_eq!(tool_entropy(&m), Some(0.0));
    }

    #[test]
    fn baseline_requires_five_sessions_and_detects_outliers() {
        let make_pair = |fail: f64, gap: f64, ent: f64| {
            let f = feat(10, fail, gap, gap as i64, 5, Some(ent));
            let c = classify(&f);
            (f, c)
        };
        let too_few = vec![make_pair(0.05, 3000.0, 0.5); 4];
        assert!(compute_baseline(&too_few).is_none());

        let mut pairs: Vec<_> = (0..9).map(|_| make_pair(0.05, 3000.0, 0.5)).collect();
        pairs.push(make_pair(0.95, 60_000.0, 0.99));

        let b = compute_baseline(&pairs).unwrap();
        assert!(b.failure_outlier(0.95));
        assert!(!b.failure_outlier(0.05));
        assert!(b.gap_outlier(60_000.0));
        assert!(!b.gap_outlier(0.0));
        assert!(b.entropy_outlier(Some(0.99)));
        assert!(!b.entropy_outlier(None));
    }
}

//! Cosine similarity search over in-memory embedding corpus.

/// Compute cosine similarity between two equal-length f32 vectors.
/// Returns a value in `[-1.0, 1.0]` where `1.0` = identical direction.
#[cfg(test)]
pub(crate) fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    debug_assert_eq!(a.len(), b.len(), "embedding dimension mismatch");
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mag_a = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    if mag_a == 0.0 || !mag_a.is_finite() {
        return 0.0;
    }
    cosine_with_query_norm(a, mag_a, b)
}

#[inline]
fn cosine_with_query_norm(query: &[f32], query_norm: f32, candidate: &[f32]) -> f32 {
    let mut dot = 0.0f32;
    let mut cand_sq = 0.0f32;
    for (&x, &y) in query.iter().zip(candidate.iter()) {
        dot += x * y;
        cand_sq += y * y;
    }
    let cand_norm = cand_sq.sqrt();
    if cand_norm == 0.0 || !cand_norm.is_finite() || !dot.is_finite() {
        return 0.0;
    }
    (dot / (query_norm * cand_norm)).clamp(-1.0, 1.0)
}

/// A loaded embedding entry from the database.
pub(crate) struct EmbeddingEntry {
    pub(crate) command_id: i64,
    pub(crate) embedding: Vec<f32>,
}

/// Find the top-k most similar commands to a query embedding.
/// Pre-computes the query vector norm once across the entire corpus scan.
/// Returns `(command_id, similarity_score)` sorted descending by score.
pub(crate) fn top_k_similar(query: &[f32], corpus: &[EmbeddingEntry], k: usize) -> Vec<(i64, f32)> {
    if k == 0 || query.is_empty() {
        return vec![];
    }
    let query_norm = query.iter().map(|x| x * x).sum::<f32>().sqrt();
    if query_norm == 0.0 || !query_norm.is_finite() {
        return vec![];
    }

    let mut scores: Vec<(i64, f32)> = corpus
        .iter()
        .filter(|e| e.embedding.len() == query.len())
        .map(|e| {
            (
                e.command_id,
                cosine_with_query_norm(query, query_norm, &e.embedding),
            )
        })
        .collect();

    if scores.len() > k {
        scores.select_nth_unstable_by(k, |a, b| {
            b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal)
        });
        scores.truncate(k);
    }
    scores.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    scores
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_vectors() {
        let v = vec![1.0f32, 2.0, 3.0];
        assert!((cosine_similarity(&v, &v) - 1.0).abs() < 1e-6);
    }

    #[test]
    fn orthogonal_vectors() {
        let a = vec![1.0f32, 0.0, 0.0];
        let b = vec![0.0f32, 1.0, 0.0];
        assert!(cosine_similarity(&a, &b).abs() < 1e-6);
    }

    #[test]
    fn opposite_vectors() {
        let a = vec![1.0f32, 2.0, 3.0];
        let b = vec![-1.0f32, -2.0, -3.0];
        assert!((cosine_similarity(&a, &b) + 1.0).abs() < 1e-6);
    }

    #[test]
    fn top_k_ordering() {
        let query = vec![1.0f32, 0.0];
        let corpus = vec![
            EmbeddingEntry {
                command_id: 1,
                embedding: vec![0.9f32, 0.1],
            },
            EmbeddingEntry {
                command_id: 2,
                embedding: vec![0.0f32, 1.0],
            },
            EmbeddingEntry {
                command_id: 3,
                embedding: vec![1.0f32, 0.0],
            },
        ];
        let results = top_k_similar(&query, &corpus, 2);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, 3);
        assert_eq!(results[1].0, 1);
    }

    #[test]
    fn dimension_mismatch_skipped() {
        let query = vec![1.0f32, 0.0];
        let corpus = vec![
            EmbeddingEntry {
                command_id: 1,
                embedding: vec![1.0f32, 0.0, 0.0],
            },
            EmbeddingEntry {
                command_id: 2,
                embedding: vec![0.8f32, 0.2],
            },
        ];
        let results = top_k_similar(&query, &corpus, 5);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, 2);
    }

    #[test]
    fn non_finite_embeddings_handled_safely() {
        let query = vec![1.0f32, 0.0];
        let corpus = vec![
            EmbeddingEntry {
                command_id: 1,
                embedding: vec![f32::NAN, 0.0],
            },
            EmbeddingEntry {
                command_id: 2,
                embedding: vec![f32::INFINITY, 0.0],
            },
            EmbeddingEntry {
                command_id: 3,
                embedding: vec![1.0f32, 0.0],
            },
        ];
        let results = top_k_similar(&query, &corpus, 2);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, 3);
        assert!(results.iter().all(|(_, s)| s.is_finite()));
    }
}

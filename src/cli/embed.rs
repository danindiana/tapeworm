//! Ollama embedding batch indexing and semantic similarity search handlers.

use crate::config::Config;
use crate::{db, display, embed, semantic};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::path::Path;

pub(super) fn handle_embed(
    db_override: Option<&Path>,
    cfg: &Config,
    model: Option<String>,
    url: Option<String>,
    limit: usize,
    batch_size: usize,
) -> Result<()> {
    let model = model.unwrap_or_else(|| cfg.ollama.model.clone());
    let url = url.unwrap_or_else(|| cfg.ollama.url.clone());
    let batch_size = batch_size.max(1);
    let client = embed::OllamaClient::new(&url, &model);
    client.check_model().context("checking embedding model")?;

    let conn = db::open(db_override)?;
    let pending = db::get_unembedded(&conn, &model, limit)?;
    let total = pending.len();
    if total == 0 {
        println!("All commands already embedded for model '{model}'.");
    } else {
        println!("Embedding {total} commands with {model} (batch size {batch_size}) …");
        let mut done = 0usize;
        let mut errors = 0usize;
        for chunk in pending.chunks(batch_size) {
            let texts: Vec<String> = chunk
                .iter()
                .map(|(_, cmd, cwd)| embed::embed_text(cmd, cwd))
                .collect();
            match client.embed_batch(&texts) {
                Ok(vecs) => {
                    for ((command_id, _, _), vec) in chunk.iter().zip(vecs.iter()) {
                        match db::insert_embedding(&conn, *command_id, &model, vec) {
                            Ok(()) => done += 1,
                            Err(e) => {
                                errors += 1;
                                eprintln!(
                                    "\r  [{done}/{total}] DB error saving cmd {command_id}: {e}"
                                );
                            }
                        }
                    }
                    eprint!("\r  {done}/{total} embedded");
                }
                Err(e) => {
                    errors += chunk.len();
                    eprintln!("\r  [{done}/{total}] batch embed error: {e}");
                }
            }
        }
        eprintln!("\r  Done. {done} embedded, {errors} errors.              ");
    }
    Ok(())
}

pub(super) fn handle_semantic(
    db_override: Option<&Path>,
    cfg: &Config,
    query: &str,
    limit: usize,
    url: Option<String>,
    model: Option<String>,
) -> Result<()> {
    let model = model.unwrap_or_else(|| cfg.ollama.model.clone());
    let url = url.unwrap_or_else(|| cfg.ollama.url.clone());
    let client = embed::OllamaClient::new(&url, &model);
    let query_vec = client
        .embed(query)
        .context("embedding query — is Ollama running and model available?")?;

    let conn = db::open(db_override)?;
    let corpus = db::get_all_embeddings(&conn, &model)?;
    if corpus.is_empty() {
        bail!(
            "No embeddings stored for model '{model}'. Run `tapeworm embed --model {model}` first."
        );
    }

    let matches = semantic::top_k_similar(&query_vec, &corpus, limit);
    let ids: Vec<i64> = matches.iter().map(|(id, _)| *id).collect();
    let rank: HashMap<i64, usize> = ids.iter().enumerate().map(|(idx, &id)| (id, idx)).collect();
    let mut records = db::get_commands_by_ids(&conn, &ids)?;
    records.sort_by_key(|r| {
        r.id.and_then(|id| rank.get(&id).copied())
            .unwrap_or(usize::MAX)
    });
    display::print_semantic_results(&records, &matches);
    Ok(())
}

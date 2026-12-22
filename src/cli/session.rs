//! Session intelligence subcommand handlers (`session list/show/failures/archetype`).

use super::SessionCmd;
use crate::{archetype, db, display};
use anyhow::{bail, Result};
use std::path::Path;

fn load_single_session_classification(
    conn: &rusqlite::Connection,
    session_id: &str,
) -> Result<Option<(archetype::SessionFeatures, archetype::Classification)>> {
    let Some(raw) = db::session_raw_stats_exact(conn, session_id)? else {
        return Ok(None);
    };
    let sids = [raw.session_id.as_str()];
    let tool_map = db::session_tool_freqs(conn, &sids)?;
    let freqs = tool_map.get(&raw.session_id);
    let features = archetype::SessionFeatures::from_raw(raw, freqs);
    let classification = archetype::classify(&features);
    Ok(Some((features, classification)))
}

pub(super) fn handle_session(db_override: Option<&Path>, action: SessionCmd) -> Result<()> {
    let conn = db::open(db_override)?;
    match action {
        SessionCmd::List { limit } => {
            let sessions = db::list_sessions(&conn, limit)?;
            display::print_sessions(&sessions);
        }
        SessionCmd::Show { session_id, limit } => {
            let Some(full_sid) = db::resolve_session_id(&conn, &session_id)? else {
                display::print_session_timeline(&session_id, &[]);
                return Ok(());
            };
            let records = db::query_commands(
                &conn,
                &db::CommandFilter {
                    session_id: Some(&full_sid),
                    ascending: true,
                    limit: Some(limit),
                    ..Default::default()
                },
            )?;
            display::print_session_timeline(&full_sid, &records);
            if let Some((features, classification)) =
                load_single_session_classification(&conn, &full_sid)?
            {
                display::print_session_archetype_summary(&features, &classification);
            }
        }
        SessionCmd::Failures { limit } => {
            let chains = db::failure_chains(&conn, limit)?;
            display::print_failure_chains(&chains);
        }
        SessionCmd::Archetype { limit, explain } => {
            if let Some(sid_prefix) = explain {
                let Some(full_sid) = db::resolve_session_id(&conn, &sid_prefix)? else {
                    bail!("No session found matching prefix '{sid_prefix}'.");
                };
                let Some((features, classification)) =
                    load_single_session_classification(&conn, &full_sid)?
                else {
                    bail!("No session found matching prefix '{sid_prefix}'.");
                };
                display::print_archetype_explain(&features, &classification);
            } else {
                const BASELINE_CAP: usize = 500;
                let fetch_limit = limit.max(BASELINE_CAP);
                let all_raw = db::session_raw_stats(&conn, fetch_limit)?;
                let all_sids: Vec<&str> = all_raw.iter().map(|s| s.session_id.as_str()).collect();
                let tool_map = db::session_tool_freqs(&conn, &all_sids)?;

                let all_pairs: Vec<_> = all_raw
                    .into_iter()
                    .map(|s| {
                        let freqs = tool_map.get(&s.session_id);
                        let features = archetype::SessionFeatures::from_raw(s, freqs);
                        let classification = archetype::classify(&features);
                        (features, classification)
                    })
                    .collect();

                let baseline_slice = &all_pairs[..BASELINE_CAP.min(all_pairs.len())];
                let baseline = archetype::compute_baseline(baseline_slice);
                let display_pairs = &all_pairs[..limit.min(all_pairs.len())];
                display::print_archetypes(display_pairs, baseline.as_ref());
            }
        }
    }
    Ok(())
}

//! Tapeworm binary entrypoint: loads config, parses CLI arguments, and dispatches commands.

mod archetype;
mod cli;
mod config;
mod db;
mod display;
mod embed;
mod parse;
mod record;
mod redact;
mod semantic;
mod shell;
mod taint;
mod timefilter;

use anyhow::Result;
use clap::Parser;

fn main() -> Result<()> {
    let cfg = config::load();
    let parsed = cli::Cli::parse();
    cli::dispatch(parsed, &cfg)
}

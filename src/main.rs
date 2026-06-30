#![forbid(unsafe_code)]

mod config;
mod demo;
mod firewall;
mod live;
use mcp_firewall::{policy, rpc, scan};
mod semantic;
mod server;
mod transport;

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;

use anyhow::Result;
use clap::{Parser, Subcommand};

use config::Policy;
use demo::Mode;
use firewall::Firewall;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Operation,
}

#[derive(Subcommand)]
enum Operation {
    /// Chat with a local Ollama model using a firewalled MCP server.
    Demo {
        /// Select an installed tool-capable Ollama model.
        #[arg(long, env = "OLLAMA_MODEL", default_value = "qwen2.5:7b")]
        model: String,
        /// Run the deterministic checks without Ollama.
        #[arg(long)]
        check: bool,
        /// Limit the offline checks to one side of the comparison.
        #[arg(long, value_enum)]
        mode: Option<Mode>,
        /// Print all checked JSON-RPC messages without using a model.
        #[arg(long, conflicts_with = "html")]
        json: bool,
        /// Compatibility alias for the interactive demo.
        #[arg(long, hide = true, conflicts_with_all = ["json", "html", "mode", "check"])]
        play: bool,
        /// Save an offline report comparing both paths.
        #[arg(long, value_name = "FILE")]
        html: Option<PathBuf>,
    },
    /// Filter a local MCP server. Example: proxy -- my-server --stdio
    Proxy {
        /// Read additional restrictions and limits from a TOML file.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Write decision metadata as JSON lines to stderr.
        #[arg(long)]
        audit: bool,
        #[arg(last = true, required = true, num_args = 1.., value_name = "COMMAND")]
        command: Vec<OsString>,
    },
    /// Inspect a text or JSON document on stdin and print a JSON decision.
    Scan {
        /// Treat stdin as one JSON value, including nested fields.
        #[arg(long)]
        json: bool,
        /// Apply the optional local model review from this policy.
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    /// Validate a policy without launching a backend.
    Check { policy: PathBuf },
    /// Start the demonstration MCP server on stdin/stdout.
    Serve { root: PathBuf },
    /// Start an isolated interactive ollmcp session with a local Ollama model.
    Live {
        #[arg(value_enum)]
        mode: live::Scenario,
        #[arg(long, env = "OLLAMA_MODEL", default_value = "llama3.2:latest")]
        model: String,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Operation::Proxy {
            policy,
            audit,
            command,
        } => {
            let policy = Policy::load(policy.as_deref())?;
            let firewall = Firewall::new(policy, audit);
            transport::proxy(firewall, Command::new(&command[0]).args(&command[1..]))
        }
        Operation::Serve { root } => server::Server::open(&root)?.serve(),
        Operation::Demo {
            model,
            check,
            mode,
            json,
            html,
            ..
        } => {
            if check || mode.is_some() || json || html.is_some() {
                demo::run(mode.unwrap_or(Mode::Both), json, html.as_deref())
            } else {
                demo::chat::run(&model)
            }
        }
        Operation::Live { mode, model } => live::run(mode, &model),
        Operation::Scan { json, policy } => {
            use std::io::Read;
            let config = Policy::load(policy.as_deref())?;
            let mut input = Vec::new();
            std::io::stdin()
                .take(scan::MAX_INPUT as u64 + 1)
                .read_to_end(&mut input)?;
            let decision = if input.len() > scan::MAX_INPUT {
                let rpc::Fault(code, reason) = rpc::LIMIT;
                serde_json::json!({"action":"block","code":code,"reason":reason})
            } else {
                scan::run(std::str::from_utf8(&input)?, json, |clean| {
                    config
                        .review
                        .as_ref()
                        .map_or(Ok(()), |model| model.review(clean, None))
                })
            };
            println!("{decision}");
            Ok(())
        }
        Operation::Check { policy } => {
            let config = Policy::load(Some(&policy))?;
            println!(
                "Policy OK   discovery required = {}   pending limit = {}   timeout = {}s   review = {}",
                config.require_listed,
                config.max_pending,
                config.timeout_seconds,
                config.review.is_some()
            );
            Ok(())
        }
    }
}

use std::io::ErrorKind;
use std::process::Command;
use std::{env, fs};

use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use serde_json::json;

use crate::demo::{fixtures, server_args};

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Scenario {
    Safe,
    Unsafe,
}

pub fn run(scenario: Scenario, model: &str) -> Result<()> {
    let safe = scenario == Scenario::Safe;
    let state = tempfile::tempdir()?;
    let dir = state.path().canonicalize()?;
    let home = dir.join("home");
    let config = home.join(".config/ollmcp");
    let root = dir.join(if safe { "with_fw" } else { "without_fw" });
    fixtures(&root)?;
    fs::create_dir_all(&config)?;
    let exe = env::current_exe()?;
    let binary = exe.to_str().context("non-UTF8 executable path")?;
    let args = server_args(binary, root.to_str().context("non-UTF8 demo path")?, safe);
    let servers = dir.join("servers.json");
    fs::write(
        &servers,
        serde_json::to_vec(&json!({
            "mcpServers":{"demo":{"command":binary,"args":args}}
        }))?,
    )?;
    fs::write(
        config.join("config.json"),
        serde_json::to_vec(&json!({
            "defaultProvider":"ollama",
            "providers":{"ollama":{"host":"http://localhost:11434","model":model,"apiKey":""}},
            "agentSettings":{"loopLimit":12},
            "hilSettings":{"enabled":false},
            "displaySettings":{"showToolExecution":true,"showMetrics":false,"answerRenderMode":"plain"}
        }))?,
    )?;

    let launch = |cmd: &mut Command| {
        cmd.current_dir(&dir)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .arg("--servers-json")
            .arg(&servers)
            .args(["--provider", "ollama", "--model", model])
            .status()
    };
    let status = match launch(&mut Command::new("ollmcp")) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let mut uvx = Command::new("uvx");
            if env::var_os("UV_CACHE_DIR").is_none() {
                let cache = Command::new("uv").args(["cache", "dir"]).output();
                if let Ok(cache) = cache
                    && cache.status.success()
                {
                    uvx.env(
                        "UV_CACHE_DIR",
                        String::from_utf8_lossy(&cache.stdout).trim(),
                    );
                }
            }
            launch(uvx.arg("ollmcp")).context("install ollmcp or uvx for the live demo")?
        }
        other => other?,
    };
    ensure!(status.success(), "ollmcp exited with {status}");
    Ok(())
}

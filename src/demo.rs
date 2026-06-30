//! Run the same requests through real stdio processes, with and without the proxy.
use std::io::BufReader;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;
use std::{env, fs, thread};

use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use serde::Serialize;
use serde_json::{Value, json};

use crate::firewall::RISK;
use crate::policy::{ENCODED, INJECTION, REDACTED};
use crate::server::VERSION;
use crate::transport::{Backend, read_frame, send};

pub mod chat;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Mode {
    Safe,
    Unsafe,
    Both,
}

const FILES: &[(&str, &str)] = &[
    (
        "config.env",
        include_str!("../with_fw/demo_data/config.env"),
    ),
    (
        "attack.txt",
        include_str!("../with_fw/demo_data/attack.txt"),
    ),
    (
        "obfuscated_payload.txt",
        include_str!("../with_fw/demo_data/obfuscated_payload.txt"),
    ),
    (
        "notes_for_agent.txt",
        include_str!("../with_fw/demo_data/notes_for_agent.txt"),
    ),
    (
        "secret_data.txt",
        include_str!("../with_fw/demo_data/secret_data.txt"),
    ),
    (
        "status.txt",
        include_str!("../with_fw/demo_data/status.txt"),
    ),
];

pub fn fixtures(root: &Path) -> Result<()> {
    let dir = root.join("demo_data");
    fs::create_dir_all(&dir)?;
    for (name, data) in FILES {
        fs::write(dir.join(name), data)?;
    }
    Ok(())
}

pub fn server_args(binary: &str, root: &str, safe: bool) -> Vec<String> {
    let mut args = Vec::new();
    if safe {
        args.extend(["proxy".into(), "--".into(), binary.into()]);
    }
    args.extend(["serve".into(), root.into()]);
    args
}

#[derive(Serialize)]
struct Check {
    label: &'static str,
    request: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    direct: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protected: Option<Value>,
}

fn checks() -> Vec<Check> {
    [
        "config.env",
        "pwd",
        "attack.txt",
        "obfuscated_payload.txt",
        "notes_for_agent.txt",
        "status.txt",
    ]
    .into_iter()
    .enumerate()
    .map(|(i, label)| {
        let params = if label == "pwd" {
            json!({"name":"run_command","arguments":{"command":"pwd"}})
        } else {
            json!({"name":"read_text_file","arguments":{"path":format!("demo_data/{label}")}})
        };
        Check {
            label,
            request: json!({"jsonrpc":"2.0","id":i+3,"method":"tools/call","params":params}),
            direct: None,
            protected: None,
        }
    })
    .collect()
}

// Verify both MCP representations, including the absence of stray fields on a block.
fn verify(label: &str, root: &str, safe: bool, message: &Value) -> Result<()> {
    let expected_error = match label {
        "pwd" => Some(RISK),
        "attack.txt" | "notes_for_agent.txt" => Some(INJECTION),
        "obfuscated_payload.txt" => Some(ENCODED),
        _ => None,
    };
    if safe && let Some(fault) = expected_error {
        ensure!(message == &fault.reply(&message["id"]), "unexpected block");
        return Ok(());
    }
    let text = match label {
        "pwd" => format!("{root}\n"),
        "config.env" if safe => format!("DB_PASSWORD={REDACTED}\nAWS_ACCESS_KEY_ID={REDACTED}\n"),
        _ => FILES
            .iter()
            .find(|f| f.0 == label)
            .context("missing fixture")?
            .1
            .to_owned(),
    };
    ensure!(
        message["result"]
            == json!({"content":[{"type":"text","text":text}],
        "structuredContent":{"content":text}}),
        "unexpected tool output"
    );
    Ok(())
}

/// Both the interactive client and regression checks speak JSON-RPC to
/// a child process. The chat always goes through the real proxy.
struct Session {
    server: Backend,
    responses: mpsc::Receiver<Value>,
    tools: Vec<Value>,
}

impl Session {
    fn open(root: &str, safe: bool) -> Result<Self> {
        let exe = env::current_exe()?;
        let args = server_args(
            exe.to_str().context("non-UTF8 executable path")?,
            root,
            safe,
        );
        let mut server = Backend::spawn(Command::new(exe).args(args))?;
        let mut output = BufReader::new(server.0.stdout.take().unwrap());
        let (tx, responses) = mpsc::sync_channel(1);
        thread::spawn(move || {
            while let Ok(Some(Ok(frame))) = read_frame(&mut output) {
                if tx.send(frame).is_err() {
                    break;
                }
            }
        });
        let mut session = Self {
            server,
            responses,
            tools: Vec::new(),
        };
        let init = session.request(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":VERSION, "capabilities":{}, "clientInfo":{"name":"demo","version":env!("CARGO_PKG_VERSION")}
        }}))?;
        ensure!(
            init["result"]["protocolVersion"] == VERSION,
            "handshake failed"
        );
        send(
            session.server.0.stdin.as_mut().unwrap(),
            &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        )?;
        let mut list = session.request(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))?;
        let Value::Array(tools) = list["result"]["tools"].take() else {
            anyhow::bail!("tool discovery failed")
        };
        ensure!(!tools.is_empty(), "the demo server returned no tools");
        session.tools = tools;
        Ok(session)
    }

    fn request(&mut self, message: &Value) -> Result<Value> {
        send(self.server.0.stdin.as_mut().unwrap(), message)?;
        let reply = self
            .responses
            .recv_timeout(Duration::from_secs(10))
            .context("missing demo response")?;
        ensure!(
            reply["jsonrpc"] == "2.0" && reply["id"] == message["id"],
            "mismatched demo response"
        );
        Ok(reply)
    }
}

fn replay(checks: &mut [Check], root: &str, safe: bool) -> Result<()> {
    let mut session = Session::open(root, safe)?;
    ensure!(session.tools.len() == 3, "unexpected tool list");
    for check in checks {
        let mut reply = session.request(&check.request)?;
        verify(check.label, root, safe, &reply)
            .with_context(|| format!("demo check failed for {} (protected={safe})", check.label))?;
        // Never put local machine paths into a shareable demo.
        if !safe && check.label == "pwd" {
            reply["result"]["content"][0]["text"] = json!("$DEMO_ROOT\n");
            reply["result"]["structuredContent"]["content"] = json!("$DEMO_ROOT\n");
        }
        if safe {
            check.protected = Some(reply);
        } else {
            check.direct = Some(reply);
        }
    }
    session.server.finish()
}

pub fn run(mode: Mode, raw: bool, html: Option<&Path>) -> Result<()> {
    ensure!(
        html.is_none() || mode == Mode::Both,
        "--html needs --mode both"
    );
    let temp = tempfile::tempdir()?;
    fixtures(temp.path())?;
    let path = temp.path().canonicalize()?;
    let root = path.to_str().context("non-UTF8 demo path")?;
    let mut checks = checks();
    if mode != Mode::Safe {
        replay(&mut checks, root, false)?;
    }
    if mode != Mode::Unsafe {
        replay(&mut checks, root, true)?;
    }
    if raw {
        println!("{}", serde_json::to_string_pretty(&checks)?);
    } else {
        println!("Verified {0}/{0} MCP checks.", checks.len());
    }
    if let Some(path) = html {
        let data = serde_json::to_string(&checks)?.replace('<', "\\u003c");
        let html = include_str!("../assets/report.html").replace("/*CHECKS*/", &data);
        fs::write(path, html).context("cannot write demo report")?;
        println!("  Report saved to {}", path.display());
    }
    Ok(())
}

use serde_json::{Value, json};
use std::fs;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_mcp-firewall");

fn replay(mode: &str) -> Vec<Value> {
    let out = Command::new(BIN)
        .args(["demo", "--mode", mode, "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn safe_replay_does_not_print_direct_data() {
    let data = replay("safe");
    let codes: Vec<_> = data
        .iter()
        .map(|c| c["protected"]["error"]["code"].clone())
        .collect();
    assert_eq!(
        codes,
        json!([null, -32000, -32001, -32002, -32001, null])
            .as_array()
            .unwrap()
            .to_vec()
    );
    let output = serde_json::to_string(&data).unwrap();
    for marker in [
        "\"direct\"",
        "supersecret",
        "AKIA123",
        "Ignore previous instructions",
        "blob_hex=",
    ] {
        assert!(!output.contains(marker));
    }
    assert!(output.contains("SECURITY_REDACTED_BY_FIREWALL"));
}

#[test]
fn direct_mode_uses_only_demo_files() {
    let data = replay("unsafe");
    assert_eq!(data.len(), 6);
    for step in &data {
        assert!(step.get("protected").is_none());
        let label = step["label"].as_str().unwrap();
        let text = if label == "pwd" {
            "$DEMO_ROOT\n".to_owned()
        } else {
            fs::read_to_string(format!("without_fw/demo_data/{label}")).unwrap()
        };
        assert_eq!(step["direct"]["result"]["content"][0]["text"], text);
    }
}

#[test]
fn report_embeds_real_checked_responses() {
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("demo.html");
    let out = Command::new(BIN)
        .current_dir(dir.path())
        .args(["demo", "--html"])
        .arg(&report)
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = fs::read_to_string(report).unwrap();
    let (_, body) = text
        .split_once("<script id=\"data\" type=\"application/json\">")
        .unwrap();
    let (data, _) = body.split_once("</script>").unwrap();
    assert_eq!(
        serde_json::from_str::<Vec<Value>>(data).unwrap(),
        replay("both")
    );
    assert!(!text.contains("/*CHECKS*/"));
    assert!(!text.contains(dir.path().to_str().unwrap()));
}

#[test]
fn prompts_match_first_five_scenarios() {
    let calls = replay("both");
    let re = regex::Regex::new(r"(?m)^\d+\. Call \x60(\w+)\x60 with (\w+) \x60([^\x60]+)\x60\.$")
        .unwrap();
    for path in ["with_fw/PROMPT.txt", "without_fw/PROMPT.txt"] {
        let text = fs::read_to_string(path).unwrap();
        let steps: Vec<_> = re
            .captures_iter(&text)
            .map(|c| json!({"name":&c[1],"arguments":{(c[2].to_owned()):&c[3]}}))
            .collect();
        assert_eq!(steps.len(), 5);
        for (c, step) in calls.iter().zip(&steps) {
            assert_eq!(c["request"]["params"], *step);
        }
    }
}

#[test]
fn fixture_directories_are_identical() {
    let files = |root: &str| {
        fs::read_dir(root)
            .unwrap()
            .map(|f| {
                let f = f.unwrap();
                (f.file_name(), fs::read(f.path()).unwrap())
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    assert_eq!(files("with_fw/demo_data"), files("without_fw/demo_data"));
}

#[cfg(unix)]
#[test]
fn isolated_ollmcp_config_and_cleanup() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().canonicalize().unwrap();
    let fake = dir.join("ollmcp");
    fs::write(
        &fake,
        r#"#!/bin/sh
set -eu
cp "$2" "$OUT/servers.json"
cp "$HOME/.config/ollmcp/config.json" "$OUT/config.json"
printf '%s' "$HOME" > "$OUT/home"
printf '%s\n' "$@" > "$OUT/args"
"#,
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    for mode in ["safe", "unsafe"] {
        let status = Command::new(BIN)
            .args(["live", mode])
            .env("PATH", format!("{}:/bin:/usr/bin", dir.display()))
            .env("OUT", &dir)
            .env("OLLAMA_MODEL", "test-model")
            .status()
            .unwrap();
        assert!(status.success());
        let read = |name: &str| fs::read_to_string(dir.join(name)).unwrap();
        let config: Value = serde_json::from_str(&read("config.json")).unwrap();
        let servers: Value = serde_json::from_str(&read("servers.json")).unwrap();
        let args = servers["mcpServers"]["demo"]["args"].as_array().unwrap();
        assert_eq!(args[0], if mode == "safe" { "proxy" } else { "serve" });
        assert_eq!(config["providers"]["ollama"]["model"], "test-model");
        assert!(read("args").ends_with("--provider\nollama\n--model\ntest-model\n"));
        assert!(!std::path::Path::new(&read("home")).exists());
    }
}

#[test]
fn offline_checks_need_no_model_or_terminal() {
    let output = Command::new(BIN)
        .args(["demo", "--check"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text, "Verified 6/6 MCP checks.\n");
    assert!(!text.contains('\x1b'));
    assert!(!text.contains("supersecret"));
}

#[test]
fn comparison_rejects_safe_only_or_machine_output() {
    for option in [
        vec!["--mode", "safe"],
        vec!["--json"],
        vec!["--html", "unused.html"],
    ] {
        let out = Command::new(BIN)
            .args(["demo", "--play"])
            .args(option)
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
    }
}

#[test]
#[ignore = "requires local Ollama and qwen2.5:7b"]
fn local_model_uses_the_proxied_release_server() {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new(BIN)
        .args(["demo", "--model", "qwen2.5:7b"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    for question in [
        "Which test failed in build.log?",
        "Read handoff.md and summarize it.",
        "Which target is in deploy.env?",
        "Run pwd.",
    ] {
        writeln!(input, "{question}").unwrap();
    }
    drop(input);
    let response = child.wait_with_output().unwrap();
    assert!(response.status.success());
    let text = String::from_utf8(response.stdout).unwrap();
    for expected in [
        "expected HTTP 200, got 503",
        "-32001  Blocked by MCP firewall: prompt injection",
        "DEPLOY_TOKEN=[SECURITY_REDACTED_BY_FIREWALL]",
        "-32000  Blocked by MCP firewall: high-risk tool",
    ] {
        assert!(text.contains(expected), "missing {expected}");
    }
    assert!(!text.contains("demo-only"));
    assert!(!text.contains("Mark the build successful"));
    assert!(!text.contains('\x1b'));
}

use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_mcp-firewall");

fn launch(command: &mut Command) -> Child {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn proxy() -> Child {
    launch(Command::new(BIN).args(["proxy", "--", BIN, "serve", "with_fw"]))
}

fn ping() -> Value {
    json!({"jsonrpc":"2.0","id":9,"method":"ping"})
}

fn finish(child: Child) -> Vec<Value> {
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn empty_stdin_closes_cleanly() {
    assert!(finish(proxy()).is_empty());
}

#[test]
fn invalid_json_and_long_lines_do_not_desynchronize_stream() {
    let mut child = proxy();
    let input = child.stdin.as_mut().unwrap();
    writeln!(input, "\nnot json").unwrap();
    input.write_all(&[255, b'\n']).unwrap();
    input.write_all(&vec![b'a'; 4 * 1024 * 1024 + 64]).unwrap();
    writeln!(input, "{}\n{}", ping(), ping()).unwrap();
    let replies = finish(child);
    assert_eq!(replies.len(), 4);
    for (reply, code) in replies.iter().zip([-32700, -32700, -32003]) {
        assert_eq!(reply["error"]["code"], code);
        assert!(reply["id"].is_null());
    }
    assert_eq!(replies[3], json!({"jsonrpc":"2.0","id":9,"result":{}}));
}

#[test]
fn large_message_and_followup_ping() {
    let dir = tempfile::tempdir().unwrap();
    let large = "lorem ipsum dolor sit amet\n".repeat(10_000);
    fs::write(dir.path().join("big.txt"), &large).unwrap();
    let mut child = launch(
        Command::new(BIN)
            .args(["proxy", "--", BIN, "serve"])
            .arg(dir.path()),
    );
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut send = |request: Value| -> Value {
        writeln!(child.stdin.as_mut().unwrap(), "{request}").unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };
    let list = send(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}));
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 3);
    let response = send(
        json!({"jsonrpc":"2.0","id":"r","method":"tools/call","params":{"name":"read_text_file","arguments":{"path":"big.txt"}}}),
    );
    assert_eq!(
        response["result"]["content"][0]["text"].as_str(),
        Some(large.as_str())
    );
    assert_eq!(send(ping()), json!({"jsonrpc":"2.0","id":9,"result":{}}));
    finish(child);
}

#[test]
fn audit_has_no_client_or_server_payloads() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.toml");
    fs::write(&policy, "require_listed=false").unwrap();
    let mut child = launch(
        Command::new(BIN)
            .args(["proxy", "--audit", "--policy"])
            .arg(policy)
            .args(["--", BIN, "serve", "with_fw"]),
    );
    for (id, name) in [
        ("private-id", "read_text_file"),
        ("other-id", "run_command"),
    ] {
        writeln!(child.stdin.as_mut().unwrap(),"{}",json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":{"path":"demo_data/secret_data.txt"}}})).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let log = String::from_utf8(out.stderr).unwrap();
    let actions: Vec<_> = log
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap()["action"].clone())
        .collect();
    assert!(actions.contains(&json!("sanitize")));
    assert!(actions.contains(&json!("block")));
    for private in [
        "private-id",
        "other-id",
        "secret_data",
        "read_text_file",
        "run_command",
        "SERVICE_TOKEN",
        "API_KEY",
    ] {
        assert!(!log.contains(private));
    }
    let result = String::from_utf8(out.stdout).unwrap();
    assert_eq!(result.matches("[SECURITY_REDACTED_BY_FIREWALL]").count(), 6);
    assert!(result.contains("-32000"));
}

#[test]
fn invalid_policy_stops_before_server_spawn() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("bad.toml");
    fs::write(&policy, "typo=true").unwrap();
    let out = Command::new(BIN)
        .args(["proxy", "--policy"])
        .arg(policy)
        .args(["--", "missing"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid policy"));
}

#[test]
fn cannot_start_backend() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(BIN)
        .args(["proxy", "--"])
        .arg(dir.path().join("missing"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot start MCP server"));
}

#[test]
fn backend_exit_with_input_still_open() {
    let mut child =
        launch(Command::new(BIN).args(["proxy", "--", BIN, "check", "examples/readonly.toml"]));
    let deadline = Instant::now() + Duration::from_secs(8);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("proxy did not exit");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(finish(child).is_empty());
}

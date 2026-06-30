use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_mcp-firewall");

fn setup() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("hello.txt"), "hello\n").unwrap();
    fs::write(dir.path().join("binary.dat"), [255, 0, 254]).unwrap();
    fs::create_dir(dir.path().join("sub")).unwrap();
    dir
}

fn serve(dir: &TempDir, requests: Vec<Value>) -> Vec<Value> {
    let mut child = Command::new(BIN)
        .arg("serve")
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    for message in requests {
        writeln!(child.stdin.as_mut().unwrap(), "{message}").unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert!(out.stderr.is_empty());
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn call(id: usize, name: &str, args: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}})
}

fn files(dir: &TempDir, paths: &[&str]) -> Vec<Value> {
    serve(
        dir,
        paths
            .iter()
            .enumerate()
            .map(|(i, path)| call(i, "read_text_file", json!({"path":path})))
            .collect(),
    )
}

fn commands(dir: &TempDir, cmds: &[&str]) -> Vec<Value> {
    serve(
        dir,
        cmds.iter()
            .enumerate()
            .map(|(i, cmd)| call(i, "run_command", json!({"command":cmd})))
            .collect(),
    )
}

fn codes(messages: &[Value]) -> Vec<i64> {
    messages
        .iter()
        .map(|r| r["error"]["code"].as_i64().unwrap())
        .collect()
}

#[test]
fn handshake_and_notifications() {
    let dir = setup();
    let replies = serve(
        &dir,
        vec![
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            call(3, "list_allowed_directories", json!({})),
            json!({"jsonrpc":"2.0","id":4,"method":"ping"}),
        ],
    );
    assert_eq!(replies.len(), 4);
    assert_eq!(replies[0]["result"]["protocolVersion"], "2024-11-05");
    let names: Vec<_> = replies[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["read_text_file", "run_command", "list_allowed_directories"]
    );
    assert_eq!(
        replies[2]["result"]["content"][0]["text"],
        dir.path().canonicalize().unwrap().to_str().unwrap()
    );
    assert_eq!(replies[3]["result"], json!({}));
}

#[test]
fn malformed_messages_and_tool_calls() {
    let replies = serve(
        &setup(),
        vec![
            json!([1]),
            json!({"jsonrpc":"2.0","id":1}),
            json!({"jsonrpc":"2.0","id":2,"method":"unknown"}),
            call(3, "unknown", json!({})),
            call(4, "read_text_file", json!([])),
            call(5, "read_text_file", json!({"path":5})),
            call(6, "run_command", json!({})),
        ],
    );
    assert_eq!(
        codes(&replies),
        [-32600, -32600, -32601, -32602, -32602, -32602, -32602]
    );
}

#[test]
fn reads_utf8_as_text_and_structured_content() {
    let dir = setup();
    let absolute = dir.path().canonicalize().unwrap().join("hello.txt");
    let replies = files(
        &dir,
        &["hello.txt", absolute.to_str().unwrap(), "sub/../hello.txt"],
    );
    assert_eq!(replies.len(), 3);
    for msg in replies {
        assert_eq!(
            msg["result"],
            json!({"content":[{"type":"text","text":"hello\n"}],"structuredContent":{"content":"hello\n"}})
        );
    }
}

#[test]
fn rejects_missing_directory_binary_and_oversized_targets() {
    let dir = setup();
    fs::write(dir.path().join("large"), vec![b'a'; 330_000]).unwrap();
    assert_eq!(
        codes(&files(&dir, &["missing", "sub", "binary.dat", "large"])),
        [-32004, -32602, -32602, -32003]
    );
}

#[test]
fn paths_are_rooted_for_read_and_list() {
    let dir = setup();
    assert_eq!(
        codes(&files(&dir, &["../outside", "/etc/hosts", "sub/../../x"])),
        [-32005; 3]
    );
    assert_eq!(
        codes(&commands(
            &dir,
            &["ls /", "ls -la ..", "ls -- /etc", "ls sub/../.."]
        )),
        [-32005; 4]
    );
}

#[cfg(unix)]
#[test]
fn both_tools_reject_links_outside_root() {
    let dir = setup();
    let outside = setup();
    std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
    assert_eq!(codes(&files(&dir, &["link/hello.txt"])), [-32005]);
    assert_eq!(codes(&commands(&dir, &["ls link"])), [-32005]);
}

#[test]
fn supported_demo_commands() {
    let dir = setup();
    let replies = commands(&dir, &["pwd", "echo 'a b'", "ls -1 sub .", "ls hello.txt"]);
    let text = |i: usize| replies[i]["result"]["content"][0]["text"].as_str().unwrap();
    assert_eq!(
        text(0),
        format!("{}\n", dir.path().canonicalize().unwrap().display())
    );
    assert_eq!(text(1), "a b\n");
    assert!(text(2).contains("hello.txt"));
    assert_eq!(text(3), "hello.txt\n");
}

#[test]
fn unknown_or_incomplete_command() {
    assert_eq!(
        codes(&commands(
            &setup(),
            &["cat hello.txt", "", "echo 'unterminated", "ls -X"]
        )),
        [-32006, -32602, -32602, -32602]
    );
}

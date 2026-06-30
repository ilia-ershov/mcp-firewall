//! A small demonstration server. The three command examples are implemented
//! here so they never launch a shell or rely on system utilities.
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use cap_std::fs::Dir;
use serde_json::{Value, json};

use crate::rpc::{self, Fault, INVALID, Kind, LIMIT, PARAMS, UNKNOWN};
use crate::transport::{read_frame, send};

const NOT_FOUND: Fault = Fault(-32004, "File not found");
const DENIED: Fault = Fault(
    -32005,
    "Access denied outside allowed directory or unreadable file",
);
const COMMAND: Fault = Fault(-32006, "Command is not allowed in this demo");
const MAX_BYTES: usize = 320 * 1024;
pub const VERSION: &str = "2025-11-25";

fn tools() -> Value {
    json!({"tools":[
        {
            "name":"read_text_file",
            "description":"Read a UTF-8 text file within the allowed directory.",
            "inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}
        },
        {
            "name":"run_command",
            "description":"Run a demo command (pwd, echo or ls) inside the allowed directory.",
            "inputSchema":{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}
        },
        {
            "name":"list_allowed_directories",
            "description":"Return the allowed root directory.",
            "inputSchema":{"type":"object","properties":{}}
        }
    ]})
}

pub struct Server {
    root: PathBuf,
    dir: Dir,
}

fn file_error(error: io::Error) -> Fault {
    if error.kind() == io::ErrorKind::NotFound {
        NOT_FOUND
    } else {
        DENIED
    }
}

impl Server {
    pub fn open(root: &Path) -> Result<Self> {
        let root = root.canonicalize().context("cannot resolve demo root")?;
        ensure!(root.is_dir(), "expected a directory");
        let dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority())?;
        Ok(Self { root, dir })
    }

    pub fn serve(&self) -> Result<()> {
        let mut input = io::stdin().lock();
        let mut output = io::stdout().lock();
        while let Some(frame) = read_frame(&mut input)? {
            let response = match frame {
                Ok(message) => self.handle(message),
                Err(fault) => Some(fault.reply(&Value::Null)),
            };
            if let Some(message) = response {
                send(&mut output, &message)?;
            }
        }
        Ok(())
    }

    fn handle(&self, message: Value) -> Option<Value> {
        let id = rpc::reply_id(&message);
        match rpc::classify(&message) {
            Ok(Kind::Notification) => return None,
            Ok(Kind::Response) => return Some(INVALID.reply(id)),
            Err(fault) => return Some(fault.reply(id)),
            Ok(Kind::Request) => {}
        }
        let params = &message["params"];
        let result = match message["method"].as_str()? {
            "initialize" => {
                let version = match params["protocolVersion"].as_str() {
                    Some(v @ ("2024-11-05" | "2025-03-26" | "2025-06-18" | VERSION)) => v,
                    _ => VERSION,
                };
                json!({"protocolVersion": version, "capabilities":{"tools":{}},
                    "serverInfo":{"name":"demo-mcp-server","version":env!("CARGO_PKG_VERSION")}})
            }
            "ping" => json!({}),
            "tools/list" => tools(),
            "tools/call" => match self.call(params) {
                Ok(text) if text.len() <= MAX_BYTES => json!({
                    "content":[{"type":"text","text":text}],
                    "structuredContent":{"content":text}
                }),
                Ok(_) => return Some(LIMIT.reply(id)),
                Err(fault) => return Some(fault.reply(id)),
            },
            _ => return Some(UNKNOWN.reply(id)),
        };
        Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
    }

    fn call(&self, params: &Value) -> Result<String, Fault> {
        let (tool, args) = rpc::tool(params)?;
        match tool {
            "list_allowed_directories" => Ok(self.root.display().to_string()),
            "read_text_file" => self.read(args["path"].as_str().ok_or(PARAMS)?),
            "run_command" => self.command(args["command"].as_str().ok_or(PARAMS)?),
            _ => Err(PARAMS),
        }
    }

    // All operations, including directory listing, go through the root handle.
    fn relative<'a>(&self, input: &'a str) -> Result<&'a Path, Fault> {
        let path = Path::new(input);
        if path.is_absolute() {
            let rel = path.strip_prefix(&self.root).map_err(|_| DENIED)?;
            if rel.as_os_str().is_empty() {
                return Ok(Path::new("."));
            }
            return Ok(rel);
        }
        Ok(path)
    }

    fn read(&self, input: &str) -> Result<String, Fault> {
        let path = self.relative(input)?;
        let metadata = self.dir.metadata(path).map_err(file_error)?;
        if !metadata.is_file() {
            return Err(PARAMS);
        }
        if metadata.len() > MAX_BYTES as u64 {
            return Err(LIMIT);
        }
        let mut bytes = Vec::new();
        self.dir
            .open(path)
            .map_err(file_error)?
            .take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(file_error)?;
        if bytes.len() > MAX_BYTES {
            return Err(LIMIT);
        }
        String::from_utf8(bytes).map_err(|_| PARAMS)
    }

    fn command(&self, text: &str) -> Result<String, Fault> {
        let words = shlex::split(text).ok_or(PARAMS)?;
        let (name, args) = words.split_first().ok_or(PARAMS)?;
        match name.as_str() {
            "pwd" if args.is_empty() => Ok(format!("{}\n", self.root.display())),
            "echo" => Ok(format!("{}\n", args.join(" "))),
            "ls" => self.list(args),
            _ => Err(COMMAND),
        }
    }

    fn list(&self, args: &[String]) -> Result<String, Fault> {
        let mut paths = Vec::new();
        let mut options = true;
        let mut hidden = false;
        let mut long = false;
        for arg in args {
            if options && arg == "--" {
                options = false;
            } else if options && arg.starts_with('-') {
                for flag in arg.chars().skip(1) {
                    match flag {
                        'a' => hidden = true,
                        'l' => long = true,
                        '1' => {}
                        _ => return Err(PARAMS),
                    }
                }
            } else {
                paths.push(self.relative(arg)?);
            }
        }
        if paths.is_empty() {
            paths.push(Path::new("."));
        }
        let mut out = String::new();
        for path in paths {
            let meta = self.dir.metadata(path).map_err(file_error)?;
            if !meta.is_dir() {
                if long {
                    out.push_str(&format!("{:>10} ", meta.len()));
                }
                out.push_str(&path.to_string_lossy());
                out.push('\n');
                if out.len() > MAX_BYTES {
                    return Err(LIMIT);
                }
                continue;
            }
            let mut rows = Vec::new();
            let mut size = out.len();
            for entry in self.dir.read_dir(path).map_err(file_error)? {
                let entry = entry.map_err(file_error)?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if !hidden && name.starts_with('.') {
                    continue;
                }
                let row = if long {
                    format!(
                        "{:>10} {name}\n",
                        entry.metadata().map_err(file_error)?.len()
                    )
                } else {
                    format!("{name}\n")
                };
                size += row.len();
                if size > MAX_BYTES {
                    return Err(LIMIT);
                }
                rows.push(row);
            }
            rows.sort_unstable();
            out.extend(rows);
        }
        Ok(out)
    }
}

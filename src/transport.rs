use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

use crate::firewall::{Delivery, Firewall, Peer};
use crate::rpc::{self, Fault, LIMIT};

pub const MAX_FRAME: usize = 4 * 1024 * 1024;
const GRACE: Duration = Duration::from_secs(3);
type Frame = Result<Value, Fault>;

/// Limit allocation even when there is no newline. Drain the rest of a bad
/// frame before resuming so a suffix cannot be mistaken for another request.
pub fn read_frame(input: &mut impl BufRead) -> io::Result<Option<Frame>> {
    let mut bytes = Vec::new();
    loop {
        bytes.clear();
        let n = input
            .take(MAX_FRAME as u64 + 1)
            .read_until(b'\n', &mut bytes)?;
        if n == 0 {
            return Ok(None);
        }
        if n > MAX_FRAME {
            if bytes.last() != Some(&b'\n') {
                input.skip_until(b'\n')?;
            }
            return Ok(Some(Err(LIMIT)));
        }
        if !bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(Some(serde_json::from_slice(&bytes).map_err(|_| rpc::PARSE)));
        }
    }
}

fn encode(message: &Value) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(message)?;
    ensure!(bytes.len() < MAX_FRAME, "outgoing message too large");
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn send(output: &mut impl Write, message: &Value) -> Result<()> {
    output.write_all(&encode(message)?)?;
    output.flush()?;
    Ok(())
}

// Reap the child on all error paths, including a disconnected output pipe.
pub struct Backend(pub Child);

impl Backend {
    pub fn spawn(command: &mut Command) -> Result<Self> {
        let process = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("cannot start MCP server")?;
        Ok(Self(process))
    }

    pub fn finish(&mut self) -> Result<()> {
        self.0.stdin.take();
        let deadline = Instant::now() + GRACE;
        loop {
            if let Some(status) = self.0.try_wait()? {
                ensure!(status.success(), "MCP server exited with {status}");
                return Ok(());
            }
            ensure!(
                Instant::now() < deadline,
                "MCP server did not exit after closing stdout"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

enum Event {
    Message(Peer, Frame),
    Closed(Peer),
    Failed(io::Error),
}

fn reader(from: Peer, source: impl Read + Send + 'static, tx: SyncSender<Event>) {
    thread::spawn(move || {
        let mut input = BufReader::new(source);
        loop {
            match read_frame(&mut input) {
                Ok(Some(frame)) => {
                    if tx.send(Event::Message(from, frame)).is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = tx.send(Event::Closed(from));
                    break;
                }
                Err(error) => {
                    let _ = tx.send(Event::Failed(error));
                    break;
                }
            }
        }
    });
}

// Never block the router on a backend which is itself waiting to write.
fn writer(mut stdin: ChildStdin, tx: SyncSender<Event>) -> SyncSender<Vec<u8>> {
    let (out, rx) = mpsc::sync_channel::<Vec<u8>>(16);
    thread::spawn(move || {
        for bytes in rx {
            if let Err(error) = stdin.write_all(&bytes) {
                let _ = tx.send(Event::Failed(error));
                break;
            }
        }
    });
    out
}

fn deliver(
    (peer, message): Delivery,
    backend: &Option<SyncSender<Vec<u8>>>,
    client: &mut impl Write,
) -> Result<()> {
    match peer {
        Peer::Server => {
            if let Some(queue) = backend {
                queue
                    .try_send(encode(&message)?)
                    .context("MCP server input queue unavailable")?;
            }
        }
        Peer::Client => send(client, &message)?,
    }
    Ok(())
}

pub fn proxy(mut firewall: Firewall, command: &mut Command) -> Result<()> {
    // Third-party stderr can contain unfiltered server data. Reserve our stderr for diagnostics.
    let mut process = Backend::spawn(command.stderr(Stdio::null()))?;
    let (tx, rx) = mpsc::sync_channel(4);
    reader(Peer::Client, io::stdin(), tx.clone());
    reader(Peer::Server, process.0.stdout.take().unwrap(), tx.clone());
    let mut backend = Some(writer(process.0.stdin.take().unwrap(), tx));
    let mut client = io::stdout().lock();
    let mut closing = None;
    let mut server_closed = false;
    let tick = Duration::from_millis(100);
    let mut next_tick = Instant::now() + tick;
    loop {
        let now = Instant::now();
        if server_closed && !firewall.reviewing() {
            return Ok(());
        }
        if closing.is_some_and(|deadline| now >= deadline) {
            bail!("MCP server did not exit after client EOF");
        }
        if now >= next_tick {
            for delivery in firewall
                .expire(now)
                .into_iter()
                .chain(firewall.reviewed(now))
            {
                deliver(delivery, &backend, &mut client)?;
            }
            next_tick = now + tick;
        }
        if server_closed {
            std::thread::sleep(next_tick.saturating_duration_since(Instant::now()));
            continue;
        }
        let delivery = match rx.recv_timeout(next_tick.saturating_duration_since(now)) {
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => bail!("MCP transport disconnected"),
            Ok(Event::Closed(Peer::Client)) => {
                backend.take();
                closing = Some(Instant::now() + GRACE);
                continue;
            }
            Ok(Event::Closed(Peer::Server)) => {
                backend.take();
                process.finish()?;
                server_closed = true;
                closing = None;
                continue;
            }
            Ok(Event::Failed(error)) => return Err(error.into()),
            Ok(Event::Message(peer, Ok(message))) => firewall.route(peer, message),
            Ok(Event::Message(peer, Err(fault))) => {
                firewall.event(peer, "reject", Some(fault));
                (peer == Peer::Client).then(|| (peer, fault.reply(&Value::Null)))
            }
        };
        if let Some(delivery) = delivery {
            deliver(delivery, &backend, &mut client)?;
        }
    }
}

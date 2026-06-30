//! One owner of session state. The I/O threads never inspect or modify it.
use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::config::Policy;
use crate::policy::{high_risk, inspect};
use crate::rpc::{self, Fault, INVALID, Kind, LIMIT, PARAMS, TIMEOUT};
use crate::semantic::Worker;

pub const RISK: Fault = Fault(-32000, "Blocked by MCP firewall: high-risk tool");
const HIDDEN: Fault = Fault(-32000, "Blocked by MCP firewall: unsafe tool metadata");
const UNLISTED: Fault = Fault(
    -32000,
    "Blocked by MCP firewall: request tools/list before calling this tool",
);
const DENIED: Fault = Fault(-32000, "Blocked by MCP firewall: tool denied by policy");
const ARGUMENTS: Fault = Fault(
    -32000,
    "Blocked by MCP firewall: arguments denied by policy",
);
const STALE: Fault = Fault(-32010, "Tool list changed, request tools/list again");
const MAX_TOOLS: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Peer {
    Client,
    Server,
}

impl Peer {
    fn other(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Server => "server",
        }
    }
}

pub type Delivery = (Peer, Value);

#[derive(Default)]
struct Catalog {
    generation: u64,
    tools: HashMap<String, Option<Fault>>,
}

impl Catalog {
    fn reset(&mut self) {
        self.tools.clear();
        self.generation += 1;
    }

    fn check(&self, policy: &Policy, params: &Value) -> Result<(), Fault> {
        let (name, args) = rpc::tool(params)?;
        if !policy.permits(name) {
            return Err(DENIED);
        }
        if high_risk(name) {
            return Err(RISK);
        }
        match self.tools.get(name) {
            Some(Some(fault)) => return Err(*fault),
            None if policy.require_listed => return Err(UNLISTED),
            _ => {}
        }
        if !policy.permits_arguments(name, args) {
            return Err(ARGUMENTS);
        }
        Ok(())
    }

    // Only commit a page after both its envelope and every tool have been inspected.
    fn screen(&mut self, policy: &Policy, message: &mut Value) -> Result<bool, Fault> {
        let Value::Array(tools) = message["result"]["tools"].take() else {
            return Err(INVALID);
        };
        let mut changed = inspect(message)?;
        let mut page = HashMap::new();
        let mut visible = Vec::new();
        for mut tool in tools {
            let Some(name) = tool["name"]
                .as_str()
                .filter(|s| rpc::valid_name(s))
                .map(str::to_owned)
            else {
                changed = true;
                continue;
            };
            if self.tools.contains_key(&name) || page.contains_key(&name) {
                self.reset();
                return Err(INVALID);
            }
            if self.tools.len() + page.len() >= MAX_TOOLS {
                return Err(LIMIT);
            }
            // Server hints may tighten the policy, never relax it.
            let risk = high_risk(&name)
                || tool["description"].as_str().is_some_and(high_risk)
                || tool["annotations"]["destructiveHint"] == true;
            let verdict = match inspect(&mut tool) {
                Err(_) => Some(HIDDEN),
                Ok(_) if tool["name"] != name => Some(HIDDEN),
                Ok(_) if !policy.permits(&name) => Some(DENIED),
                Ok(redacted) => {
                    changed |= redacted;
                    visible.push(tool);
                    page.insert(name, risk.then_some(RISK));
                    continue;
                }
            };
            changed = true;
            page.insert(name, verdict);
        }
        message["result"]["tools"] = Value::Array(visible);
        self.tools.extend(page);
        Ok(changed)
    }
}

#[derive(PartialEq, Eq)]
enum Review {
    Off,
    Required,
    Running(u64),
}

struct Pending {
    review: Review,
    expires: Instant,
    list_generation: Option<u64>,
}

pub struct Firewall {
    policy: Policy,
    catalog: Catalog,
    reviewer: Option<Worker>,
    // Both peers can issue requests with the same ID at the same time.
    pending: [HashMap<Value, Pending>; 2],
    audit: bool,
}

impl Firewall {
    pub fn new(policy: Policy, audit: bool) -> Self {
        Self {
            reviewer: policy.review.clone().map(Worker::start),
            policy,
            audit,
            catalog: Catalog::default(),
            pending: Default::default(),
        }
    }

    // These arguments are static labels. Never log IDs, tool names, paths or values.
    pub fn event(&self, from: Peer, action: &'static str, fault: Option<Fault>) {
        if self.audit {
            eprintln!(
                "{}",
                json!({"from":from.label(), "action":action,
                "code":fault.map(|f| f.0), "reason":fault.map(|f| f.1)})
            );
        }
    }

    pub fn route(&mut self, from: Peer, message: Value) -> Option<Delivery> {
        // The backend has already replied. A replay, even a malformed one,
        // must not finish the pending review or replace the original data.
        if from == Peer::Server
            && message.get("method").is_none()
            && matches!(
                self.pending[Peer::Client as usize]
                    .get(&message["id"])
                    .map(|p| &p.review),
                Some(Review::Running(_))
            )
        {
            self.event(from, "drop_duplicate", None);
            return None;
        }
        match rpc::classify(&message) {
            Ok(Kind::Response) => self.response(from, message),
            Ok(kind) => self.request_or_notification(from, message, kind == Kind::Request),
            Err(fault) => self.invalid(from, &message, fault),
        }
    }

    fn invalid(&mut self, from: Peer, message: &Value, fault: Fault) -> Option<Delivery> {
        let id = rpc::reply_id(message);
        if message.get("method").is_none()
            && !id.is_null()
            && self.pending[from.other() as usize].remove(id).is_some()
        {
            self.event(from, "reject", Some(fault));
            return Some((from.other(), fault.reply(id)));
        }
        if from == Peer::Server || (fault == PARAMS && message.get("id").is_none()) {
            self.event(from, "drop", Some(fault));
            return None;
        }
        self.event(from, "reject", Some(fault));
        Some((from, fault.reply(id)))
    }

    fn response(&mut self, from: Peer, mut message: Value) -> Option<Delivery> {
        let Some(mut pending) = self.pending[from.other() as usize].remove(&message["id"]) else {
            self.event(from, "drop_unmatched", None);
            return None;
        };
        if from == Peer::Server {
            let id = message["id"].take();
            let result = match pending.list_generation {
                Some(epoch) if epoch != self.catalog.generation => Err(STALE),
                Some(_) if message.get("result").is_some() => {
                    self.catalog.screen(&self.policy, &mut message)
                }
                _ => inspect(&mut message),
            };
            message["id"] = id;
            match result {
                Ok(masked) if pending.review == Review::Required => {
                    let id = message["id"].clone();
                    let worker = self.reviewer.as_mut().expect("configured reviewer");
                    match worker.submit(message, masked, pending.expires) {
                        Ok(ticket) => {
                            pending.review = Review::Running(ticket);
                            self.pending[Peer::Client as usize].insert(id, pending);
                            self.event(from, "review", None);
                            return None;
                        }
                        Err(fault) => {
                            self.event(from, "block", Some(fault));
                            return Some((Peer::Client, fault.reply(&id)));
                        }
                    }
                }
                Ok(true) => self.event(from, "sanitize", None),
                Ok(false) => self.event(from, "forward", None),
                Err(fault) => {
                    self.event(from, "block", Some(fault));
                    return Some((Peer::Client, fault.reply(&message["id"])));
                }
            }
        } else {
            self.event(from, "forward", None);
        }
        Some((from.other(), message))
    }

    fn request_or_notification(
        &mut self,
        from: Peer,
        mut message: Value,
        request: bool,
    ) -> Option<Delivery> {
        let pending = &self.pending[from as usize];
        if request && pending.contains_key(&message["id"]) {
            // Do not complete or overwrite the original request.
            self.event(from, "duplicate_id", Some(INVALID));
            return Some((from, INVALID.reply(&Value::Null)));
        }
        if request && pending.len() >= self.policy.max_pending {
            self.event(from, "reject", Some(LIMIT));
            return Some((from, LIMIT.reply(&message["id"])));
        }

        let mut generation = None;
        let mut changed = false;
        if from == Peer::Client {
            match message["method"].as_str() {
                Some("tools/call" | "tools/list") if !request => {
                    self.event(from, "drop", Some(INVALID));
                    return None;
                }
                Some("tools/call") => {
                    if let Err(fault) = self.catalog.check(&self.policy, &message["params"]) {
                        self.event(from, "block", Some(fault));
                        return Some((from, fault.reply(&message["id"])));
                    }
                }
                Some("tools/list") => {
                    if message["params"]["cursor"].is_null() {
                        self.catalog.reset();
                    }
                    generation = Some(self.catalog.generation);
                }
                _ => {}
            }
        } else {
            if message["method"] == "notifications/tools/list_changed" {
                self.catalog.reset();
            }
            let id = message.as_object_mut()?.remove("id");
            let result = inspect(&mut message);
            if let Some(id) = id {
                message["id"] = id;
            }
            match result {
                Ok(redacted) => changed = redacted,
                Err(fault) => {
                    self.event(from, "block", Some(fault));
                    return request.then(|| (from, fault.reply(&message["id"])));
                }
            }
        }
        if !request && message["method"] == "notifications/cancelled" {
            self.pending[from as usize].remove(&message["params"]["requestId"]);
        }
        if request {
            self.pending[from as usize].insert(
                message["id"].clone(),
                Pending {
                    review: if from == Peer::Client
                        && self.reviewer.is_some()
                        && matches!(
                            message["method"].as_str(),
                            Some("tools/call" | "resources/read" | "prompts/get")
                        ) {
                        Review::Required
                    } else {
                        Review::Off
                    },
                    expires: Instant::now() + Duration::from_secs(self.policy.timeout_seconds),
                    list_generation: generation,
                },
            );
        }
        self.event(from, if changed { "sanitize" } else { "forward" }, None);
        Some((from.other(), message))
    }

    pub fn reviewing(&self) -> bool {
        self.reviewer.is_some()
            && self.pending[Peer::Client as usize]
                .values()
                .any(|pending| matches!(pending.review, Review::Running(_)))
    }

    pub fn reviewed(&mut self, now: Instant) -> Vec<Delivery> {
        let mut ready = Vec::new();
        if let Some(worker) = &self.reviewer {
            for (job, result) in worker.results.try_iter() {
                let id = &job.message["id"];
                let pending = &mut self.pending[Peer::Client as usize];
                // Cancellation or expiry can be followed by immediate ID reuse.
                if !pending
                    .get(id)
                    .is_some_and(|p| p.review == Review::Running(job.ticket))
                {
                    continue;
                }
                pending.remove(id);
                let result = if now >= job.deadline {
                    Err(TIMEOUT)
                } else {
                    result
                };
                let response = match result {
                    Ok(()) => {
                        self.event(
                            Peer::Server,
                            if job.masked { "sanitize" } else { "forward" },
                            None,
                        );
                        job.message
                    }
                    Err(fault) => {
                        self.event(Peer::Server, "block", Some(fault));
                        fault.reply(id)
                    }
                };
                ready.push((Peer::Client, response));
            }
        }
        ready
    }

    pub fn expire(&mut self, now: Instant) -> Vec<Delivery> {
        let mut expired = Vec::new();
        for peer in [Peer::Client, Peer::Server] {
            self.pending[peer as usize].retain(|id, pending| {
                if pending.expires > now {
                    return true;
                }
                expired.push((peer, TIMEOUT.reply(id)));
                false
            });
        }
        for (peer, _) in &expired {
            self.event(*peer, "timeout", Some(TIMEOUT));
        }
        expired
    }
}

#[cfg(test)]
mod tests;

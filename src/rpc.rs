use serde_json::{Value, json};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Fault(pub i32, pub &'static str);

pub const PARSE: Fault = Fault(-32700, "Invalid JSON");
pub const INVALID: Fault = Fault(-32600, "Invalid JSON-RPC message");
pub const UNKNOWN: Fault = Fault(-32601, "Method not found");
pub const PARAMS: Fault = Fault(-32602, "Invalid parameters");
pub const LIMIT: Fault = Fault(-32003, "MCP firewall limit exceeded");
pub const TIMEOUT: Fault = Fault(-32008, "MCP request timed out");

impl Fault {
    pub fn reply(self, id: &Value) -> Value {
        let Self(code, message) = self;
        json!({"jsonrpc":"2.0", "id":id, "error":{"code":code, "message":message}})
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    Request,
    Notification,
    Response,
}

pub fn valid_id(id: &Value) -> bool {
    id.is_i64() || id.is_u64() || id.as_str().is_some_and(|s| s.len() <= 256)
}

pub fn reply_id(message: &Value) -> &Value {
    message
        .get("id")
        .filter(|id| valid_id(id))
        .unwrap_or(&Value::Null)
}

pub fn classify(message: &Value) -> Result<Kind, Fault> {
    let has_id = message.get("id").is_some();
    let result = message.get("result");
    let error = message.get("error");
    if message["jsonrpc"] != "2.0" || (has_id && !valid_id(&message["id"])) {
        return Err(INVALID);
    }
    if let Some(method) = message.get("method") {
        if result.is_some() || error.is_some() || !method.is_string() || method == "" {
            return Err(INVALID);
        }
        if message.get("params").is_some_and(|p| !p.is_object()) {
            return Err(PARAMS);
        }
        return Ok(if has_id {
            Kind::Request
        } else {
            Kind::Notification
        });
    }
    if has_id && message.get("params").is_none() {
        match (result, error) {
            (Some(r), None) if r.is_object() => return Ok(Kind::Response),
            (None, Some(e)) if e["code"].is_i64() && e["message"].is_string() => {
                return Ok(Kind::Response);
            }
            _ => {}
        }
    }
    Err(INVALID)
}

pub fn tool(params: &Value) -> Result<(&str, &Value), Fault> {
    let name = params["name"]
        .as_str()
        .filter(|s| valid_name(s))
        .ok_or(PARAMS)?;
    if params.get("arguments").is_some_and(|a| !a.is_object()) {
        return Err(PARAMS);
    }
    Ok((name, &params["arguments"]))
}

pub fn valid_name(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 256 && !name.contains(char::is_control)
}

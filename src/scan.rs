//! Inspect one document. Never include a rejected document in the response.
use crate::{
    policy,
    rpc::{Fault, LIMIT, PARSE},
};
use serde_json::{Value, json};

pub const MAX_INPUT: usize = 64 * 1024;

fn parse(input: &str, structured: bool) -> Result<Value, Fault> {
    if input.len() > MAX_INPUT {
        return Err(LIMIT);
    }
    if structured {
        serde_json::from_str(input).map_err(|_| PARSE)
    } else {
        Ok(Value::from(input))
    }
}

pub fn run(
    input: &str,
    structured: bool,
    review: impl FnOnce(&Value) -> Result<(), Fault>,
) -> Value {
    let checked = parse(input, structured).and_then(|mut data| {
        let changed = policy::inspect(&mut data)?;
        review(&data)?;
        Ok(json!({"action": if changed { "mask" } else { "pass" }, "output": data}))
    });
    checked
        .unwrap_or_else(|Fault(code, reason)| json!({"action":"block","code":code,"reason":reason}))
}

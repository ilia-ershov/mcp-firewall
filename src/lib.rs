#![forbid(unsafe_code)]
//! The native proxy, stdin scanner and browser share these checks.
pub mod policy;
pub mod rpc;
pub mod scan;

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn scan_input(input: &str, json: bool) -> String {
    scan::run(input, json, |_| Ok(())).to_string()
}

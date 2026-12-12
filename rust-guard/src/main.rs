//! CLI: reads one JSON request on stdin, writes one JSON response on stdout.
//! Usage: agent-guard <policy.toml>      (or set GUARD_POLICY)
//! Fails closed: any error produces a "deny" response and exit code 2.

use agent_guard::{handle, Policy, Request};
use serde_json::json;
use std::io::Read;

fn run() -> Result<serde_json::Value, String> {
    let path = std::env::args()
        .nth(1)
        .or_else(|| std::env::var("GUARD_POLICY").ok())
        .ok_or("no policy file given")?;
    let policy_src = std::fs::read_to_string(&path).map_err(|e| format!("cannot read policy {path}: {e}"))?;
    let policy = Policy::from_toml(&policy_src)?;

    let mut input = String::new();
    std::io::stdin()
        .take(4 * 1024 * 1024) // cap input size
        .read_to_string(&mut input)
        .map_err(|e| format!("cannot read stdin: {e}"))?;
    let req: Request = serde_json::from_str(&input).map_err(|e| format!("bad request: {e}"))?;
    Ok(handle(&policy, req))
}

fn main() {
    match run() {
        Ok(v) => println!("{v}"),
        Err(e) => {
            println!("{}", json!({"decision": "deny", "reasons": [format!("guard error (failing closed): {e}")]}));
            std::process::exit(2);
        }
    }
}

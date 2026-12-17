//! The request log: one JSON object per line. The platform or service manager directs stdout.
//! It holds sites, item names and reasons, never a secret.

use std::time::SystemTime;

use serde_json::{Map, Value};

pub fn timestamp() -> String {
    humantime::format_rfc3339_seconds(SystemTime::now()).to_string()
}

pub fn event(fields: Value) {
    let mut line = Map::new();
    line.insert("time".into(), timestamp().into());
    if let Value::Object(fields) = fields {
        line.extend(fields);
    }
    println!("{}", Value::Object(line));
}

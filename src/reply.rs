//! The answer to an agent: an HTTP status and a JSON body. The HTTP API sends it as it is, and
//! the MCP server puts both in a tool result.

use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

pub struct Reply {
    pub status: StatusCode,
    pub body: Value,
}

impl Reply {
    pub fn new(status: StatusCode, body: Value) -> Self {
        Reply { status, body }
    }

    pub fn ok(body: Value) -> Self {
        Reply::new(StatusCode::OK, body)
    }

    pub fn error(status: StatusCode, message: &str) -> Self {
        Reply::new(status, json!({ "error": message }))
    }

    pub fn bad_request(message: &str) -> Self {
        Reply::error(StatusCode::BAD_REQUEST, message)
    }

    pub fn vault_locked() -> Self {
        Reply::error(StatusCode::SERVICE_UNAVAILABLE, "The vault is locked. Ask the user to run 'agent-vault unlock'.")
    }
}

impl IntoResponse for Reply {
    fn into_response(self) -> Response {
        (self.status, [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))], Json(self.body)).into_response()
    }
}

use rmcp::{
    RoleServer, ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig},
    service::RequestContext,
    tool, tool_handler, tool_router,
};
use schemars::JsonSchema;
use serde::Serialize;

use super::*;

pub const INSTRUCTIONS: &str = "\
agent-vault gives Bitwarden logins, cards, and identities after the user approves each request on their phone.

Rules:
- Call get_login, get_card, get_identity, change_password, and save_new_login only inside an `execute` script. Fill the values into the page in the same script with tools.browse.fill. Never return, print, or log the values. Return only a status such as \"filled\".
- Give a short, true reason. The user reads it on their phone.
- A tool waits until the user answers. If the result has `ok: false`, stop and tell the user the `error`. Do not ask again for the same thing unless the user says so.
- With status 503 (vault locked), ask the user to run `agent-vault unlock`.
- With status 409 or 404, the result can list `available` item names; send `name` (cards, identities) or `user` (logins).
- A card approval is for one use. Do not ask again for the same payment.
- Card fields are often in a payment provider iframe: use a selector such as `iframe[title*=\"card\"] >> frame >> [name=\"cardnumber\"]`.
- change_password and save_new_login make the password. Never make one yourself. Fill the form, look at the page, then call confirm_write only if the site accepted the password, or cancel_write if it refused it. If you are not sure, call neither and tell the user. Never retry a failed confirm_write.
- Use the browse handoff for passkeys, captchas, and 2FA other than TOTP.";

#[derive(Deserialize, Serialize, JsonSchema)]
pub struct LoginParams {
    /// The sign-in page URL.
    url: String,
    /// Short, true reason. The user reads it on their phone.
    reason: String,
    /// Username, when several logins match the site.
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    /// Also return the current one-time code (TOTP).
    #[serde(default)]
    totp: bool,
}

#[derive(Deserialize, Serialize, JsonSchema)]
pub struct ItemParams {
    /// The page where the values go, for example the checkout page.
    url: String,
    /// Short, true reason. The user reads it on their phone.
    reason: String,
    /// Item name, not case-sensitive. Not necessary when only one item of this type exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
pub struct ChangeParams {
    /// The site of the login.
    url: String,
    /// Short, true reason. The user reads it on their phone.
    reason: String,
    /// Username, when several logins match the site.
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    /// Password length, 12 to 128. Default 24.
    #[serde(skip_serializing_if = "Option::is_none")]
    length: Option<u32>,
    /// Set false when the site does not accept symbols. Default true.
    #[serde(skip_serializing_if = "Option::is_none")]
    symbols: Option<bool>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
pub struct CreateParams {
    /// The site of the new account.
    url: String,
    /// Username or email of the new account.
    user: String,
    /// Short, true reason. The user reads it on their phone.
    reason: String,
    /// Item name in Bitwarden. Default: the site host.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    /// Password length, 12 to 128. Default 24.
    #[serde(skip_serializing_if = "Option::is_none")]
    length: Option<u32>,
    /// Set false when the site does not accept symbols. Default true.
    #[serde(skip_serializing_if = "Option::is_none")]
    symbols: Option<bool>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
pub struct WriteParams {
    /// The write_id from change_password or save_new_login.
    write_id: String,
}

#[derive(Clone)]
pub struct VaultMcp {
    app: Arc<App>,
    project: Arc<tokio::sync::OnceCell<Option<String>>>,
    tool_router: ToolRouter<Self>,
}

impl VaultMcp {
    pub fn new(app: Arc<App>) -> Self {
        Self {
            app,
            project: Arc::default(),
            tool_router: Self::tool_router(),
        }
    }

    // Roots is deprecated in the newest MCP revision, but OpenCode's default (legacy) protocol
    // still sends it, and it is the only way to learn which project an agent works in.
    #[allow(deprecated)]
    async fn project(&self, context: &RequestContext<RoleServer>) -> Option<String> {
        self.project
            .get_or_init(|| async {
                let supports_roots = context
                    .peer
                    .peer_info()
                    .is_some_and(|info| info.capabilities.roots.is_some());
                if !supports_roots {
                    return None;
                }
                let roots = tokio::time::timeout(Duration::from_secs(3), context.peer.list_roots())
                    .await
                    .ok()?
                    .ok()?;
                let uri = &roots.roots.first()?.uri;
                let path = uri.strip_prefix("file://").unwrap_or(uri);
                path.trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .filter(|name| !name.is_empty())
                    .map(|name| name.chars().take(40).collect())
            })
            .await
            .clone()
    }

    async fn caller(&self, context: &RequestContext<RoleServer>) -> Caller {
        let session = context
            .meta
            .get("ai.opencode/sessionID")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let project = self.project(context).await;
        let short = session.as_deref().map(|id| {
            let tail: String = id.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
            format!("…{tail}")
        });
        let label = match (project, short) {
            (Some(project), Some(short)) => format!("{project} {short}"),
            (Some(project), None) => project,
            (None, Some(short)) => format!("session {short}"),
            (None, None) => "unknown agent".into(),
        };
        Caller {
            scope: session.map_or_else(|| "mcp".into(), |id| format!("session:{id}")),
            label: Some(label),
        }
    }

    async fn until_answered<F, Fut>(
        &self,
        context: RequestContext<RoleServer>,
        body: Value,
        handler: F,
    ) -> CallToolResult
    where
        F: Fn(Arc<App>, Caller, Bytes) -> Fut,
        Fut: std::future::Future<Output = Reply>,
    {
        let caller = self.caller(&context).await;
        let bytes = Bytes::from(body.to_string());
        let reply = loop {
            let reply = handler(self.app.clone(), caller.clone(), bytes.clone()).await;
            if reply.status != StatusCode::ACCEPTED {
                break reply;
            }
        };
        result(reply)
    }
}

fn result(reply: Reply) -> CallToolResult {
    let ok = reply.status.is_success();
    let mut body = match reply.body {
        Value::Object(body) => body,
        other => Map::from_iter([("value".to_owned(), other)]),
    };
    body.insert("ok".into(), ok.into());
    if !ok {
        body.insert("status".into(), reply.status.as_u16().into());
    }
    // An MCP error result makes OpenCode Code Mode throw, so failures are normal results with ok: false.
    CallToolResult::structured(Value::Object(body))
}

fn with_type(params: &impl Serialize, kind: &str) -> Value {
    let mut body = serde_json::to_value(params).unwrap_or_default();
    body["type"] = kind.into();
    body
}

#[tool_router]
impl VaultMcp {
    #[tool(description = "Get the username and password (and optionally the TOTP code) of a login for a site, after the user approves on their phone. Approval lasts 15 minutes for that site and login. Secret: call only inside an execute script and never return the values.")]
    async fn get_login(&self, Parameters(params): Parameters<LoginParams>, context: RequestContext<RoleServer>) -> CallToolResult {
        self.until_answered(context, with_type(&params, "login"), secret_as).await
    }

    #[tool(description = "Get a payment card (cardholder_name, brand, number, exp_month, exp_year, code) after the user approves on their phone. Each approval is for one use. Secret: call only inside an execute script and never return the values.")]
    async fn get_card(&self, Parameters(params): Parameters<ItemParams>, context: RequestContext<RoleServer>) -> CallToolResult {
        self.until_answered(context, with_type(&params, "card"), secret_as).await
    }

    #[tool(description = "Get identity details (name, email, phone, address; never ID numbers) after the user approves on their phone. Approval lasts 15 minutes for that site. Private: call only inside an execute script and never return the values.")]
    async fn get_identity(&self, Parameters(params): Parameters<ItemParams>, context: RequestContext<RoleServer>) -> CallToolResult {
        self.until_answered(context, with_type(&params, "identity"), secret_as).await
    }

    #[tool(description = "Start a password change for an existing login, after the user approves on their phone. Returns write_id, old_password, and a new_password made by the vault. Fill the site's change-password form, then call confirm_write or cancel_write. Nothing is saved before confirm_write. Secret: call only inside an execute script.")]
    async fn change_password(&self, Parameters(params): Parameters<ChangeParams>, context: RequestContext<RoleServer>) -> CallToolResult {
        self.until_answered(context, serde_json::to_value(&params).unwrap_or_default(), writes::change_as)
            .await
    }

    #[tool(description = "Start saving a new login after a sign-up, after the user approves on their phone. Returns write_id and a password made by the vault. Fill the sign-up form, then call confirm_write or cancel_write. Nothing is saved before confirm_write. Secret: call only inside an execute script.")]
    async fn save_new_login(&self, Parameters(params): Parameters<CreateParams>, context: RequestContext<RoleServer>) -> CallToolResult {
        self.until_answered(context, serde_json::to_value(&params).unwrap_or_default(), writes::create_as)
            .await
    }

    #[tool(description = "Save a password change or new login to Bitwarden. Call only after the site accepted the password. Never retry a failure.")]
    async fn confirm_write(&self, Parameters(params): Parameters<WriteParams>, context: RequestContext<RoleServer>) -> CallToolResult {
        self.until_answered(context, serde_json::to_value(&params).unwrap_or_default(), writes::confirm_as)
            .await
    }

    #[tool(description = "Cancel a password change or new login because the site refused it. Nothing is saved. The user can still see it with `agent-vault pending`.")]
    async fn cancel_write(&self, Parameters(params): Parameters<WriteParams>, context: RequestContext<RoleServer>) -> CallToolResult {
        self.until_answered(context, serde_json::to_value(&params).unwrap_or_default(), writes::cancel_as)
            .await
    }

    #[tool(description = "Show whether the vault is unlocked. Contains no secrets.")]
    async fn status(&self) -> CallToolResult {
        result(health(State(self.app.clone())).await)
    }

    #[tool(description = "Remove all current approvals, so every next request asks the user again. Contains no secrets.")]
    async fn revoke_approvals(&self) -> CallToolResult {
        result(revoke(State(self.app.clone())).await)
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for VaultMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("agent-vault", env!("CARGO_PKG_VERSION")))
            .with_instructions(INSTRUCTIONS)
    }
}

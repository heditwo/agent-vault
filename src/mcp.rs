//! The MCP server (`/mcp`): the same requests and rules as the HTTP API, as tools. A tool waits
//! until the person answers, so the agent needs no retry loop.

use std::{sync::Arc, time::Duration};

use axum::http::StatusCode;
use rmcp::{
    RoleServer, ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig},
    service::RequestContext,
    tool, tool_handler, tool_router,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::{
    app::App,
    approvals::Caller,
    codes::{self, CodeRequest},
    http,
    reply::Reply,
    secrets::{self, SecretRequest},
    vault::Kind,
    writes::{self, WriteId, WriteRequest},
};

const INSTRUCTIONS: &str = "\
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
- To turn on two-step login at a site, read the TOTP key from the page (the text key, or the otpauth:// URL of the QR code). Call save_totp with it, enter the returned `code` on the site, then confirm_write only if the site accepted the code. Use one_time_code only for a key that is not for a login in the vault.
- For an export from Google Authenticator (otpauth-migration://), call one_time_code to get one otpauth:// URL for each account, then save_totp for each account that has a login in the vault.
- Use the browse handoff for passkeys, captchas, and 2FA other than TOTP.";

const SESSION_META: &str = "ai.opencode/sessionID";
const ROOTS_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Deserialize, JsonSchema)]
pub struct LoginParams {
    /// The sign-in page URL.
    url: String,
    /// Short, true reason. The user reads it on their phone.
    reason: String,
    /// Username, when several logins match the site.
    user: Option<String>,
    /// Also return the current one-time code (TOTP).
    #[serde(default)]
    totp: bool,
}

#[derive(Deserialize, JsonSchema)]
pub struct ItemParams {
    /// The page where the values go, for example the checkout page.
    url: String,
    /// Short, true reason. The user reads it on their phone.
    reason: String,
    /// Item name, not case-sensitive. Not necessary when only one item of this type exists.
    name: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct ChangeParams {
    /// The site of the login.
    url: String,
    /// Short, true reason. The user reads it on their phone.
    reason: String,
    /// Username, when several logins match the site.
    user: Option<String>,
    /// Password length, 12 to 128. Default 24.
    length: Option<u32>,
    /// Set false when the site does not accept symbols. Default true.
    symbols: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
pub struct CreateParams {
    /// The site of the new account.
    url: String,
    /// Username or email of the new account.
    user: String,
    /// Short, true reason. The user reads it on their phone.
    reason: String,
    /// Item name in Bitwarden. Default: the site host.
    name: Option<String>,
    /// Password length, 12 to 128. Default 24.
    length: Option<u32>,
    /// Set false when the site does not accept symbols. Default true.
    symbols: Option<bool>,
    /// A TOTP key to save with the new login. The result then has its current `code`.
    totp: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct TotpParams {
    /// The site of the login.
    url: String,
    /// The TOTP key: an otpauth://totp/ URL, a steam:// URL, or a base32 key.
    secret: String,
    /// Short, true reason. The user reads it on their phone.
    reason: String,
    /// Username, when several logins match the site.
    user: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct CodeParams {
    /// An otpauth://totp/ URL, an otpauth-migration:// URL (a Google Authenticator export), a
    /// steam:// URL, or a base32 key.
    secret: String,
}

#[derive(Deserialize, JsonSchema)]
pub struct WriteParams {
    /// The write_id from change_password, save_new_login, or save_totp.
    write_id: String,
}

impl ItemParams {
    fn request(&self, kind: Kind) -> SecretRequest {
        SecretRequest {
            kind,
            url: Some(self.url.clone()),
            name: self.name.clone(),
            user: None,
            reason: Some(self.reason.clone()),
            totp: false,
        }
    }
}

/// An MCP error result makes OpenCode Code Mode throw, so a failure is a normal result with
/// `ok: false` and the HTTP status.
fn tool_result(reply: Reply) -> CallToolResult {
    let ok = reply.status.is_success();
    let mut body = match reply.body {
        Value::Object(body) => body,
        other => Map::from_iter([("value".to_owned(), other)]),
    };
    body.insert("ok".into(), ok.into());
    if !ok {
        body.insert("status".into(), reply.status.as_u16().into());
    }
    CallToolResult::structured(Value::Object(body))
}

/// The project folder of an agent, from the first MCP root: the last part of its path.
fn project_name(root_uri: &str) -> Option<String> {
    let path = root_uri.strip_prefix("file://").unwrap_or(root_uri);
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .map(|name| name.chars().take(40).collect())
}

/// The label at the start of a prompt: the project and the end of the session ID.
fn caller_label(project: Option<String>, session: Option<&str>) -> String {
    let short = session.map(|id| {
        let tail: Vec<char> = id.chars().rev().take(4).collect();
        format!("…{}", tail.into_iter().rev().collect::<String>())
    });
    match (project, short) {
        (Some(project), Some(short)) => format!("{project} {short}"),
        (Some(project), None) => project,
        (None, Some(short)) => format!("session {short}"),
        (None, None) => "unknown agent".into(),
    }
}

#[derive(Clone)]
pub struct VaultMcp {
    app: Arc<App>,
    project: Arc<tokio::sync::OnceCell<Option<String>>>,
    tool_router: ToolRouter<Self>,
}

impl VaultMcp {
    pub fn new(app: Arc<App>) -> Self {
        Self { app, project: Arc::default(), tool_router: Self::tool_router() }
    }

    // Roots is deprecated in the newest MCP revision, but OpenCode's default (legacy) protocol
    // still sends it, and it is the only way to learn which project an agent works in.
    #[allow(deprecated)]
    async fn project(&self, context: &RequestContext<RoleServer>) -> Option<String> {
        self.project
            .get_or_init(|| async {
                let supports_roots = context.peer.peer_info().is_some_and(|info| info.capabilities.roots.is_some());
                if !supports_roots {
                    return None;
                }
                let roots = tokio::time::timeout(ROOTS_TIMEOUT, context.peer.list_roots()).await.ok()?.ok()?;
                project_name(&roots.roots.first()?.uri)
            })
            .await
            .clone()
    }

    /// Approvals are for one OpenCode session. The session ID comes from the agent, so it keeps
    /// sessions apart but is not proof of who asks.
    async fn caller(&self, context: &RequestContext<RoleServer>) -> Caller {
        let session = context.meta.get(SESSION_META).and_then(Value::as_str);
        Caller {
            scope: session.map_or_else(|| "mcp".into(), |id| format!("session:{id}")),
            label: Some(caller_label(self.project(context).await, session)),
        }
    }

    /// Runs the request again while the answer is 202, until the person answers or the prompt
    /// expires.
    async fn until_answered<Request, Run>(
        &self,
        context: &RequestContext<RoleServer>,
        request: impl Fn() -> Request,
        run: impl Fn(Arc<App>, Caller, Request) -> Run,
    ) -> CallToolResult
    where
        Run: Future<Output = Result<Reply, Reply>>,
    {
        let caller = self.caller(context).await;
        loop {
            let reply = run(self.app.clone(), caller.clone(), request()).await.unwrap_or_else(|reply| reply);
            if reply.status != StatusCode::ACCEPTED {
                return tool_result(reply);
            }
        }
    }

    async fn secret(
        &self,
        context: &RequestContext<RoleServer>,
        request: impl Fn() -> SecretRequest,
    ) -> CallToolResult {
        self.until_answered(context, request, async |app, caller, request| {
            secrets::release(&app, &caller, request).await
        })
        .await
    }
}

#[tool_router]
impl VaultMcp {
    #[tool(
        description = "Get the username and password (and optionally the TOTP code) of a login for a site, after the user approves on their phone. Approval lasts 15 minutes for that site and login. Secret: call only inside an execute script and never return the values."
    )]
    async fn get_login(
        &self,
        Parameters(params): Parameters<LoginParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        self.secret(&context, || SecretRequest {
            kind: Kind::Login,
            url: Some(params.url.clone()),
            name: None,
            user: params.user.clone(),
            reason: Some(params.reason.clone()),
            totp: params.totp,
        })
        .await
    }

    #[tool(
        description = "Get a payment card (cardholder_name, brand, number, exp_month, exp_year, code) after the user approves on their phone. Each approval is for one use. Secret: call only inside an execute script and never return the values."
    )]
    async fn get_card(
        &self,
        Parameters(params): Parameters<ItemParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        self.secret(&context, || params.request(Kind::Card)).await
    }

    #[tool(
        description = "Get identity details (name, email, phone, address; never ID numbers) after the user approves on their phone. Approval lasts 15 minutes for that site. Private: call only inside an execute script and never return the values."
    )]
    async fn get_identity(
        &self,
        Parameters(params): Parameters<ItemParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        self.secret(&context, || params.request(Kind::Identity)).await
    }

    #[tool(
        description = "Start a password change for an existing login, after the user approves on their phone. Returns write_id, old_password, and a new_password made by the vault. Fill the site's change-password form, then call confirm_write or cancel_write. Nothing is saved before confirm_write. Secret: call only inside an execute script."
    )]
    async fn change_password(
        &self,
        Parameters(params): Parameters<ChangeParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let request = || WriteRequest {
            url: Some(params.url.clone()),
            user: params.user.clone(),
            name: None,
            reason: Some(params.reason.clone()),
            length: params.length,
            symbols: params.symbols,
            totp: None,
        };
        self.until_answered(&context, request, async |app, caller, request| {
            writes::change(&app, &caller, request).await
        })
        .await
    }

    #[tool(
        description = "Start saving a new login after a sign-up, after the user approves on their phone. Returns write_id and a password made by the vault. Fill the sign-up form, then call confirm_write or cancel_write. Nothing is saved before confirm_write. Secret: call only inside an execute script."
    )]
    async fn save_new_login(
        &self,
        Parameters(params): Parameters<CreateParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let request = || WriteRequest {
            url: Some(params.url.clone()),
            user: Some(params.user.clone()),
            name: params.name.clone(),
            reason: Some(params.reason.clone()),
            length: params.length,
            symbols: params.symbols,
            totp: params.totp.clone(),
        };
        self.until_answered(&context, request, async |app, caller, request| {
            writes::create(&app, &caller, request).await
        })
        .await
    }

    #[tool(
        description = "Start saving a TOTP key to an existing login, after the user approves on their phone. The password stays the same. Returns write_id and the current `code` of the key. Give the code to the site if it asks for one, then call confirm_write or cancel_write. Nothing is saved before confirm_write. Secret: call only inside an execute script."
    )]
    async fn save_totp(
        &self,
        Parameters(params): Parameters<TotpParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let request = || WriteRequest {
            url: Some(params.url.clone()),
            user: params.user.clone(),
            name: None,
            reason: Some(params.reason.clone()),
            length: None,
            symbols: None,
            totp: Some(params.secret.clone()),
        };
        self.until_answered(&context, request, async |app, caller, request| {
            writes::set_totp(&app, &caller, request).await
        })
        .await
    }

    #[tool(
        description = "Get the current one-time code of a TOTP key that you have, with `expires_in` seconds. Needs no approval and does not use the vault. For an otpauth-migration:// URL (a Google Authenticator export), returns `accounts`: each with issuer, account, secret (an otpauth:// URL for save_totp) and code. Secret: call only inside an execute script and never return the values."
    )]
    async fn one_time_code(&self, Parameters(params): Parameters<CodeParams>) -> CallToolResult {
        tool_result(codes::generate(CodeRequest { secret: Some(params.secret) }).unwrap_or_else(|reply| reply))
    }

    #[tool(
        description = "Save a password change, new login, or TOTP key to Bitwarden. Call only after the site accepted the password or the code. Never retry a failure."
    )]
    async fn confirm_write(
        &self,
        Parameters(params): Parameters<WriteParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let caller = self.caller(&context).await;
        let write = WriteId { write_id: params.write_id };
        tool_result(writes::confirm(&self.app, &caller, write).await.unwrap_or_else(|reply| reply))
    }

    #[tool(
        description = "Cancel a password change, new login, or TOTP key because the site refused it. Nothing is saved. The user can still see it with `agent-vault pending`."
    )]
    async fn cancel_write(
        &self,
        Parameters(params): Parameters<WriteParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let caller = self.caller(&context).await;
        let write = WriteId { write_id: params.write_id };
        tool_result(writes::cancel(&self.app, &caller, write).await.unwrap_or_else(|reply| reply))
    }

    #[tool(description = "Show whether the vault is unlocked. Contains no secrets.")]
    async fn status(&self) -> CallToolResult {
        tool_result(http::status(&self.app).await)
    }

    #[tool(
        description = "Remove all current approvals, so every next request asks the user again. Contains no secrets."
    )]
    async fn revoke_approvals(&self) -> CallToolResult {
        tool_result(http::revoke_all(&self.app))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_label_names_the_project_and_the_end_of_the_session() {
        assert_eq!(project_name("file:///home/hedi/Work/diamondcatz/").as_deref(), Some("diamondcatz"));
        assert_eq!(project_name("file:///"), None);
        assert_eq!(caller_label(Some("diamondcatz".into()), Some("ses_01abc4f2a")), "diamondcatz …4f2a");
        assert_eq!(caller_label(None, Some("ab")), "session …ab");
        assert_eq!(caller_label(None, None), "unknown agent");
    }
}

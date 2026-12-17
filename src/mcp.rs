//! The MCP server (`/mcp`): the only way in for agents. A tool waits
//! until the person answers, so the agent needs no retry loop. No tool gives a password or a
//! card: the broker fills them into the agent's browser tab itself, because OpenCode records the
//! input of each tool call, its script and its return value.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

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
    browse::Tab,
    codes::{self, CodeRequest},
    fill::{FieldKind, Target},
    http,
    reply::Reply,
    secrets::{self, SecretRequest},
    vault::Kind,
    writes::{self, WriteFill, WriteId, WriteRequest},
};

const INSTRUCTIONS: &str = "\
agent-vault signs in to sites with the user's Bitwarden logins and fills payment cards and addresses, after the user approves each request on their phone. You never get a password, a card, or identity details: agent-vault fills them into your browse tab itself.
When a task needs you to sign in to a site, pay with a card, or fill in an address, use these tools.

Sign in:
1. Open the sign-in page with browse navigate. Take a snapshot (interactive) of the tab.
2. Find the refs (for example \"e7\") of the username field, the password field, and the button that sends the form.
3. Call fill_login with url (the page), a short true reason (the user reads it on their phone), tab, username_ref, password_ref, and submit_ref. The tool waits until the user answers. agent-vault fills the fields and clicks submit_ref, so the filled form does not stay on the page.
4. Take a new snapshot to see the result.
- Send only the refs of fields that you can see now. On a sign-in with steps (Apple, Google, Microsoft), call fill_login with username_ref and submit_ref (the Next button), take a new snapshot, then call fill_login again with password_ref and submit_ref. When the site asks for a one-time code, call fill_login with totp_ref and submit_ref. The approval lasts 15 minutes, so the user is not asked again.
- Call these tools directly. In an `execute` script, never put a value that you read from a page into the script.
- Never read the value of a filled field (no eval, no inputValue, no page content), and never take a screenshot of a filled form.

Pay with a card: call fill_card with url (the checkout page), reason, tab, and the refs of the card fields (number_ref, exp_ref or exp_month_ref and exp_year_ref, code_ref, cardholder_name_ref) in one call. The fields can be in a payment iframe. Send submit_ref (the pay button) only when the user agreed to pay now. An approval is for one use: do not ask again for the same payment.

Address and contact details: call fill_identity with url (the page), reason, tab, the refs of the fields, and submit_ref only when the user agreed to send the form. The fields can be in a payment iframe, as for a card. Field refs: title_ref, first_name_ref, middle_name_ref, last_name_ref, full_name_ref (one field for the whole name), email_ref, phone_ref, address1_ref, address2_ref, address3_ref, city_ref, state_ref, postal_code_ref, country_ref, username_ref. State and country can be lists. You never get the values: the result gives only the names of the filled fields and the item name.

If `ok` is false, read `error` (and `hint`):
- ref_not_found, ref_stale, page_changed, field_hidden, submit_failed, fill_failed: take a new snapshot and call again with the new refs. If it fails again, tell the user.
- page_not_rendering: the browser window is minimized or hidden, so no field looks visible. Ask the user to show the window, or use another browser.
- not_a_password_field, not_a_text_field, not_a_button: you sent the wrong ref. Find the correct input or button in the snapshot and call again.
- field_disabled: make the field editable (for example, select an option first), take a new snapshot, and call again.
- tab_not_found: send the tab from your browse navigate result. tab_read_only: open the page in a normal browse tab (not read-only).
- origin_mismatch without `frame`: the top page is not on the site of the URL that you sent (for a login: or not on a website saved in the login). If the tab is on another host, send the URL of the page that the tab shows and call again. The user sees that site in the prompt. If it fails again, stop and tell the user.
- origin_mismatch with `frame`: the field is in a frame that this fill does not allow. Another URL does not help: stop and tell the user.
- value_too_long, no_matching_option, no_value: tell the user. For a new password that is too long, send a smaller `length`.
- browse_unavailable: check browse status and tell the user. browse_unsafe: stop and tell the user.
- A failure that has `filled` names the fields that can keep a value. Do not read them. Tell the user.
- Denied or expired (status 403): stop and tell the user. Do not ask again unless the user says so. After a denial, the same request gets this answer for 2 minutes.
- Status 404 or 409: the result can list `available` names. Send `user` (logins) or `name` (cards, identities). A 409 that says the vault was locked after the change started means the change is over: do not fill or confirm it. The user can read the new password with `agent-vault pending show`.
- Status 429: too many fills run now. Call again in a moment. Status 503 with a locked vault: ask the user to run `agent-vault unlock`.

Passwords and keys:
- change_password and save_new_login make the password. Never make one yourself. Send tab, the refs, and submit_ref to fill the form at once, or call fill_write later with write_id (also for each step of a form). Look at the page, then call confirm_write only if the site accepted the password, or cancel_write if it refused it. If you are not sure, call neither and tell the user. Never retry a failed confirm_write.
- To turn on two-step login at a site, read the TOTP key from the page (the text key, or the otpauth:// URL of the QR code). Call save_totp with it, enter the returned `code` on the site, then confirm_write only if the site accepted the code. Use one_time_code only for a key that is not for a login in the vault.
- For an export from Google Authenticator (otpauth-migration://), call one_time_code to get one otpauth:// URL for each account, then save_totp for each account that has a login in the vault.
- Use the browse handoff for passkeys, captchas, and 2FA other than TOTP.";
const SESSION_META: &str = "ai.opencode/sessionID";
const ROOTS_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Deserialize, JsonSchema)]
pub struct LoginParams {
    /// The URL of the page that the tab shows: the sign-in page.
    url: String,
    /// Short, true reason. The user reads it on their phone.
    reason: String,
    /// Username, when several logins match the site.
    user: Option<String>,
    /// The browse tab: the `tab` from browse navigate or tabs.
    tab: Tab,
    /// Ref of the username or email input, from your browse snapshot.
    username_ref: Option<String>,
    /// Ref of the password input.
    password_ref: Option<String>,
    /// Ref of the one-time code input. agent-vault fills the current TOTP code of the login.
    totp_ref: Option<String>,
    /// Ref of the button to click after the fill (for example "Sign in" or "Next"). Recommended:
    /// the page then leaves the filled form at once.
    submit_ref: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct CardParams {
    /// The checkout page URL. The card goes only to a tab whose top page is on this site.
    url: String,
    /// Short, true reason. The user reads it on their phone.
    reason: String,
    /// Card item name, not case-sensitive. Not necessary when only one card exists.
    name: Option<String>,
    /// The browse tab: the `tab` from browse navigate or tabs.
    tab: Tab,
    /// Ref of the cardholder name input.
    cardholder_name_ref: Option<String>,
    /// Ref of the card number input.
    number_ref: Option<String>,
    /// Ref of the expiry month input or list.
    exp_month_ref: Option<String>,
    /// Ref of the expiry year input or list.
    exp_year_ref: Option<String>,
    /// Ref of one expiry input for MM/YY.
    exp_ref: Option<String>,
    /// Ref of the security code (CVC) input.
    code_ref: Option<String>,
    /// Ref of the pay button to click after the fill. Send it only when the user agreed to pay now.
    submit_ref: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct IdentityParams {
    /// The page with the form, for example the checkout page. The identity goes only to a tab whose
    /// top page is on this site.
    url: String,
    /// Short, true reason. The user reads it on their phone.
    reason: String,
    /// Identity item name, not case-sensitive. Not necessary when only one identity exists.
    name: Option<String>,
    /// The browse tab: the `tab` from browse navigate or tabs.
    tab: Tab,
    title_ref: Option<String>,
    first_name_ref: Option<String>,
    middle_name_ref: Option<String>,
    last_name_ref: Option<String>,
    /// Ref of one input for the whole name.
    full_name_ref: Option<String>,
    email_ref: Option<String>,
    phone_ref: Option<String>,
    address1_ref: Option<String>,
    address2_ref: Option<String>,
    address3_ref: Option<String>,
    city_ref: Option<String>,
    /// Ref of the state input or list.
    state_ref: Option<String>,
    postal_code_ref: Option<String>,
    /// Ref of the country input or list.
    country_ref: Option<String>,
    username_ref: Option<String>,
    /// Ref of the button to click after the fill. Send it only when the user agreed to send the form.
    submit_ref: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct ChangeParams {
    /// The URL of the page that the tab shows, with the change-password form.
    url: String,
    /// Short, true reason. The user reads it on their phone.
    reason: String,
    /// Username, when several logins match the site.
    user: Option<String>,
    /// Password length, 12 to 128. Default 24.
    length: Option<u32>,
    /// Set false when the site does not accept symbols. Default true.
    symbols: Option<bool>,
    /// The browse tab with the change-password form. With refs, agent-vault fills the form at once.
    tab: Option<Tab>,
    /// Ref of the username input, if the form has one.
    username_ref: Option<String>,
    /// Ref of the current password input.
    old_password_ref: Option<String>,
    /// Ref of the new password input.
    new_password_ref: Option<String>,
    /// Ref of the input that repeats the new password.
    confirm_password_ref: Option<String>,
    /// Ref of the button to click after the fill.
    submit_ref: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct CreateParams {
    /// The URL of the page that the tab shows, with the sign-up form.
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
    /// The browse tab with the sign-up form. With refs, agent-vault fills the form at once.
    tab: Option<Tab>,
    /// Ref of the username or email input.
    username_ref: Option<String>,
    /// Ref of the password input.
    password_ref: Option<String>,
    /// Ref of the input that repeats the password.
    confirm_password_ref: Option<String>,
    /// Ref of the button to click after the fill.
    submit_ref: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct FillWriteParams {
    /// The write_id from change_password or save_new_login.
    write_id: String,
    /// The browse tab with the form.
    tab: Tab,
    /// Ref of the username input.
    username_ref: Option<String>,
    /// change_password: ref of the current password input.
    old_password_ref: Option<String>,
    /// change_password: ref of the new password input.
    new_password_ref: Option<String>,
    /// save_new_login: ref of the password input.
    password_ref: Option<String>,
    /// Ref of the input that repeats the new password.
    confirm_password_ref: Option<String>,
    /// Ref of the button to click after the fill.
    submit_ref: Option<String>,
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

/// The fill target from the tab and the refs that the agent sent. `None` when it sent neither.
fn target(tab: Option<&Tab>, refs: &[(FieldKind, &Option<String>)], submit: &Option<String>) -> Option<Target> {
    let refs: BTreeMap<FieldKind, String> =
        refs.iter().filter_map(|(kind, reference)| Some((*kind, (*reference).clone()?))).collect();
    let submit = submit.clone();
    match tab {
        Some(tab) => Some(Target { tab: tab.clone(), refs, submit }),
        // An empty tab name fails the check, with a message about the tab.
        None if !refs.is_empty() || submit.is_some() => Some(Target { tab: Tab::Name(String::new()), refs, submit }),
        None => None,
    }
}

impl LoginParams {
    fn target(&self) -> Target {
        let refs = [
            (FieldKind::Username, &self.username_ref),
            (FieldKind::Password, &self.password_ref),
            (FieldKind::Totp, &self.totp_ref),
        ];
        target(Some(&self.tab), &refs, &self.submit_ref).expect("tab")
    }
}

impl CardParams {
    fn target(&self) -> Target {
        let refs = [
            (FieldKind::CardholderName, &self.cardholder_name_ref),
            (FieldKind::Number, &self.number_ref),
            (FieldKind::ExpMonth, &self.exp_month_ref),
            (FieldKind::ExpYear, &self.exp_year_ref),
            (FieldKind::Exp, &self.exp_ref),
            (FieldKind::Code, &self.code_ref),
        ];
        target(Some(&self.tab), &refs, &self.submit_ref).expect("tab")
    }
}

impl IdentityParams {
    fn target(&self) -> Target {
        let refs = [
            (FieldKind::Title, &self.title_ref),
            (FieldKind::FirstName, &self.first_name_ref),
            (FieldKind::MiddleName, &self.middle_name_ref),
            (FieldKind::LastName, &self.last_name_ref),
            (FieldKind::FullName, &self.full_name_ref),
            (FieldKind::Email, &self.email_ref),
            (FieldKind::Phone, &self.phone_ref),
            (FieldKind::Address1, &self.address1_ref),
            (FieldKind::Address2, &self.address2_ref),
            (FieldKind::Address3, &self.address3_ref),
            (FieldKind::City, &self.city_ref),
            (FieldKind::State, &self.state_ref),
            (FieldKind::PostalCode, &self.postal_code_ref),
            (FieldKind::Country, &self.country_ref),
            (FieldKind::Username, &self.username_ref),
        ];
        target(Some(&self.tab), &refs, &self.submit_ref).expect("tab")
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

    async fn fill(
        &self,
        context: &RequestContext<RoleServer>,
        request: impl Fn() -> (SecretRequest, Target),
    ) -> CallToolResult {
        self.until_answered(context, request, async |app, caller, (request, target)| {
            secrets::fill(&app, &caller, request, target).await
        })
        .await
    }
}

#[tool_router]
impl VaultMcp {
    #[tool(
        description = "Fill a saved login into your browse tab, after the user approves on their phone. Send the tab, the refs of the visible fields from your snapshot, and submit_ref (the sign-in or Next button). agent-vault fills the values itself and clicks submit_ref: you never get the password. Returns filled, submitted, username and page, or an error code with a hint. Approval lasts 15 minutes for that site and login, so call again for the next step of a sign-in."
    )]
    async fn fill_login(
        &self,
        Parameters(params): Parameters<LoginParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        self.fill(&context, || {
            let request = SecretRequest {
                kind: Kind::Login,
                url: Some(params.url.clone()),
                name: None,
                user: params.user.clone(),
                reason: Some(params.reason.clone()),
            };
            (request, params.target())
        })
        .await
    }

    #[tool(
        description = "Fill a saved payment card into your browse tab, after the user approves on their phone. Send the tab and the refs of the card fields from your snapshot (they can be in a payment iframe). The top page must be on the site of url. Send submit_ref (the pay button) only when the user agreed to pay now. agent-vault fills the values itself: you never get the card. Each approval is for one use."
    )]
    async fn fill_card(
        &self,
        Parameters(params): Parameters<CardParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        self.fill(&context, || {
            let request = SecretRequest {
                kind: Kind::Card,
                url: Some(params.url.clone()),
                name: params.name.clone(),
                user: None,
                reason: Some(params.reason.clone()),
            };
            (request, params.target())
        })
        .await
    }

    #[tool(
        description = "Fill a saved identity (name, email, phone, address, username) into your browse tab, after the user approves on their phone. Send the tab and the refs of the form fields from your snapshot. The top page must be on the site of url. agent-vault fills the values itself: you never get them. Returns the names of the filled fields and the item name. Approval lasts 15 minutes for that site and identity."
    )]
    async fn fill_identity(
        &self,
        Parameters(params): Parameters<IdentityParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        self.fill(&context, || {
            let request = SecretRequest {
                kind: Kind::Identity,
                url: Some(params.url.clone()),
                name: params.name.clone(),
                user: None,
                reason: Some(params.reason.clone()),
            };
            (request, params.target())
        })
        .await
    }

    #[tool(
        description = "Start a password change for an existing login, after the user approves on their phone. The vault makes the new password, and agent-vault fills it into your browse tab: send tab and the refs now, or call fill_write later with the write_id. You never get the passwords. Then call confirm_write or cancel_write. Nothing is saved before confirm_write."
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
            fill: target(
                params.tab.as_ref(),
                &[
                    (FieldKind::Username, &params.username_ref),
                    (FieldKind::OldPassword, &params.old_password_ref),
                    (FieldKind::NewPassword, &params.new_password_ref),
                    (FieldKind::ConfirmPassword, &params.confirm_password_ref),
                ],
                &params.submit_ref,
            ),
        };
        self.until_answered(&context, request, async |app, caller, request| {
            writes::change(&app, &caller, request).await
        })
        .await
    }

    #[tool(
        description = "Start saving a new login after a sign-up, after the user approves on their phone. The vault makes the password, and agent-vault fills it into your browse tab: send tab and the refs now, or call fill_write later with the write_id. You never get the password. Then call confirm_write or cancel_write. Nothing is saved before confirm_write."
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
            fill: target(
                params.tab.as_ref(),
                &[
                    (FieldKind::Username, &params.username_ref),
                    (FieldKind::Password, &params.password_ref),
                    (FieldKind::ConfirmPassword, &params.confirm_password_ref),
                ],
                &params.submit_ref,
            ),
        };
        self.until_answered(&context, request, async |app, caller, request| {
            writes::create(&app, &caller, request).await
        })
        .await
    }

    #[tool(
        description = "Start saving a TOTP key to an existing login, after the user approves on their phone. The password stays the same. Returns write_id and the current `code` of the key. Give the code to the site if it asks for one, then call confirm_write or cancel_write. Nothing is saved before confirm_write."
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
            fill: None,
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
        description = "Fill the passwords of an open change_password or save_new_login into your browse tab. Needs no new approval. Use it for a form with steps, or when the first fill failed."
    )]
    async fn fill_write(
        &self,
        Parameters(params): Parameters<FillWriteParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let caller = self.caller(&context).await;
        let refs = [
            (FieldKind::Username, &params.username_ref),
            (FieldKind::OldPassword, &params.old_password_ref),
            (FieldKind::NewPassword, &params.new_password_ref),
            (FieldKind::Password, &params.password_ref),
            (FieldKind::ConfirmPassword, &params.confirm_password_ref),
        ];
        let request = WriteFill {
            write_id: params.write_id,
            fill: target(Some(&params.tab), &refs, &params.submit_ref).expect("tab"),
        };
        tool_result(writes::fill_write(&self.app, &caller, request).await.unwrap_or_else(|reply| reply))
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

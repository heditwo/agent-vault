//! The broker fills vault values into the user's browser itself, through its own `browse mcp`
//! client. The agent sends only the tab and the refs of the fields from its snapshot. The values
//! never go through the agent, so they are not in its tool calls, its results, its errors, or
//! the session that OpenCode records.
//!
//! A fill has these steps, each on a new browse client:
//!
//! 1. A self-check of browse: a browser is connected, and a script with a random canary does not
//!    put the canary in the files of browse. The result is kept for some minutes, and for one
//!    browse version.
//! 2. A check script without values reads each field: its frame origin and the origins of the
//!    frames around it, the top page, its tag and type, and if it is visible and editable. The
//!    broker checks this against the rule of the fill, with the match rules of `Site`, and makes
//!    the list of origins that the fill may use.
//! 3. A fill script with the values. For each field, one `evaluate` call checks the element
//!    again (origins, type, visibility) and sets the value, as one task in the page: no page
//!    script, navigation or agent tool can run between the check and the fill. It then compares
//!    the value in the field with the value that it set, and returns only a fixed code. If a field
//!    fails, the script clears the fields that it filled. With a submit ref, it then clicks the
//!    submit button, so the page leaves the filled form at once.
//!
//! The scripts never throw: browse writes the text of an error to its log on disk, and a page can
//! put a value in that text. The broker never forwards text from browse. Before it reads a result,
//! it removes the result if it holds a secret or a long part of one, and it does the same for each
//! reply to the agent.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

use axum::http::StatusCode;
use rbw::api::UriMatchType;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    browse::{Browse, BrowseError, Output, Tab},
    files, log,
    reply::Reply,
    site::Site,
};

/// Includes the wait behind an agent's own `execute` in the same tab.
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
const FILL_TIMEOUT: Duration = Duration::from_secs(30);
/// Without a timeout, `evaluate` waits 10 seconds for a hidden field to show.
const ELEMENT_TIMEOUT_MS: u64 = 1500;
const CLICK_TIMEOUT_MS: u64 = 3000;
const SELF_CHECK_TIMEOUT: Duration = Duration::from_secs(5);
const SELF_CHECK_AGE: Duration = Duration::from_secs(10 * 60);
/// browse writes its log after the call returns.
const LOG_DELAY: Duration = Duration::from_millis(300);
/// The deepest frame that the fill script searches for a mark, and that a field can be in. Each
/// field that can be filled must also be found again by its mark and cleared.
const MAX_FRAME_DEPTH: usize = 3;
const MAX_REF: usize = 16;
/// The result of a script starts with this and a random id, so a line of another call, or text
/// from the page, cannot be read as the result.
const MARKER_PREFIX: &str = "AVFILL-";

/// A marker that is new for each call that runs a script.
fn new_marker() -> String {
    format!("{MARKER_PREFIX}{} ", files::random_id())
}
/// A part of a secret this long in a result removes the result. Shorter parts are too common.
const SCRUB_WINDOW: usize = 8;
/// Shorter secrets (a card code of 3 digits) match too much other text to be checked.
const MIN_SCRUBBED: usize = 4;

/// The prompt shows each frame of a card or identity fill, and the apps never cut a fact line.
const MAX_SHOWN_FRAMES: usize = 3;

/// A field that the broker can fill.
#[derive(Deserialize, Serialize, JsonSchema, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    Username,
    Password,
    Totp,
    OldPassword,
    NewPassword,
    ConfirmPassword,
    CardholderName,
    Number,
    ExpMonth,
    ExpYear,
    /// The expiry date in one field, MM/YY.
    Exp,
    Code,
    Title,
    FirstName,
    MiddleName,
    LastName,
    /// The first, middle and last names in one field.
    FullName,
    Email,
    Phone,
    Address1,
    Address2,
    Address3,
    City,
    State,
    PostalCode,
    Country,
}

impl FieldKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FieldKind::Username => "username",
            FieldKind::Password => "password",
            FieldKind::Totp => "totp",
            FieldKind::OldPassword => "old_password",
            FieldKind::NewPassword => "new_password",
            FieldKind::ConfirmPassword => "confirm_password",
            FieldKind::CardholderName => "cardholder_name",
            FieldKind::Number => "number",
            FieldKind::ExpMonth => "exp_month",
            FieldKind::ExpYear => "exp_year",
            FieldKind::Exp => "exp",
            FieldKind::Code => "code",
            FieldKind::Title => "title",
            FieldKind::FirstName => "first_name",
            FieldKind::MiddleName => "middle_name",
            FieldKind::LastName => "last_name",
            FieldKind::FullName => "full_name",
            FieldKind::Email => "email",
            FieldKind::Phone => "phone",
            FieldKind::Address1 => "address1",
            FieldKind::Address2 => "address2",
            FieldKind::Address3 => "address3",
            FieldKind::City => "city",
            FieldKind::State => "state",
            FieldKind::PostalCode => "postal_code",
            FieldKind::Country => "country",
        }
    }

    /// The fields of an identity. They hold no secret of the same class as a password, but they
    /// are private, so they also never go to the agent.
    fn is_identity(self) -> bool {
        matches!(
            self,
            FieldKind::Title
                | FieldKind::FirstName
                | FieldKind::MiddleName
                | FieldKind::LastName
                | FieldKind::FullName
                | FieldKind::Email
                | FieldKind::Phone
                | FieldKind::Address1
                | FieldKind::Address2
                | FieldKind::Address3
                | FieldKind::City
                | FieldKind::State
                | FieldKind::PostalCode
                | FieldKind::Country
        )
    }

    /// A password goes only into a password input, so that it never shows in a snapshot or a
    /// screenshot.
    fn needs_password_input(self) -> bool {
        matches!(
            self,
            FieldKind::Password | FieldKind::OldPassword | FieldKind::NewPassword | FieldKind::ConfirmPassword
        )
    }

    /// The input types that can get the value.
    fn input_types(self) -> &'static [&'static str] {
        match self {
            kind if kind.needs_password_input() => &["password"],
            FieldKind::Username => &["text", "email", "tel", "search"],
            kind if kind.is_identity() => &["text", "email", "tel", "search"],
            FieldKind::CardholderName => &["text"],
            FieldKind::Totp | FieldKind::Number | FieldKind::Code => &["text", "tel", "number", "password"],
            _ => &["text", "tel", "number"],
        }
    }

    fn allows_select(self) -> bool {
        matches!(
            self,
            FieldKind::ExpMonth | FieldKind::ExpYear | FieldKind::Exp | FieldKind::State | FieldKind::Country
        )
    }

    fn allows_textarea(self) -> bool {
        self.is_identity() && !matches!(self, FieldKind::State | FieldKind::Country)
    }

    fn accepts(self, info: &FieldInfo) -> bool {
        match info.tag.as_str() {
            "select" => self.allows_select(),
            "textarea" => self.allows_textarea(),
            "input" => self.input_types().contains(&info.input_type.as_str()),
            _ => false,
        }
    }

    /// Values that a site can format with spaces, dashes or a slash.
    fn is_formatted(self) -> bool {
        matches!(self, FieldKind::Number | FieldKind::ExpMonth | FieldKind::ExpYear | FieldKind::Exp | FieldKind::Phone)
    }

    fn wrong_field(self) -> Code {
        if self.needs_password_input() { Code::NotAPasswordField } else { Code::NotATextField }
    }
}

fn is_valid_ref(reference: &str) -> bool {
    !reference.is_empty() && reference.len() <= MAX_REF && reference.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Where to fill: the tab from the agent's browse session, the ref of each field in its snapshot,
/// and the ref of the button to click after the fill.
#[derive(Deserialize, Clone)]
pub struct Target {
    pub tab: Tab,
    pub refs: BTreeMap<FieldKind, String>,
    #[serde(default)]
    pub submit: Option<String>,
}

impl Target {
    /// Checks the target before anything else, so a bad call never makes a prompt.
    pub fn validate(&self, allowed: &[FieldKind]) -> Result<(), Reply> {
        const BAD_REF: &str = "Each ref must be a ref from your browse snapshot, such as \"e12\".";
        if !self.tab.is_valid() {
            return Err(Reply::bad_request(
                "'tab' must be the tab number or tab id from browse (lower-case letters, digits and dashes).",
            ));
        }
        if self.refs.is_empty() {
            return Err(Reply::bad_request("Send the ref of at least one field from your browse snapshot."));
        }
        for (kind, reference) in &self.refs {
            if !allowed.contains(kind) {
                let names: Vec<&str> = allowed.iter().map(|kind| kind.as_str()).collect();
                return Err(Reply::bad_request(&format!(
                    "This request cannot fill '{}'. It can fill: {}.",
                    kind.as_str(),
                    names.join(", ")
                )));
            }
            if !is_valid_ref(reference) {
                return Err(Reply::bad_request(BAD_REF));
            }
        }
        if self.submit.as_deref().is_some_and(|submit| !is_valid_ref(submit)) {
            return Err(Reply::bad_request(BAD_REF));
        }
        Ok(())
    }
}

/// A website saved in an item, with its match type.
#[derive(Clone)]
pub struct Website {
    pub uri: String,
    pub match_type: Option<UriMatchType>,
}

/// Which pages and frames can get the values.
pub enum Rule {
    /// A login, or a change of its password: the top page must be on the site of the request,
    /// and a website of the item must cover it. The site of the request is also a website, with
    /// the match type Host. The frame of each field, and each frame between it and the top page,
    /// must be covered by a website of the item.
    Login { site: Website, websites: Vec<Website> },
    /// A card: the top page must be the approved site. A field can also be in an `https` frame
    /// without a port. After the approval, `frames` holds the frames that the prompt showed.
    Card { site: Website, frames: Option<Vec<String>> },
    /// An identity: the same as a card. Payment providers put the billing address in the frame
    /// of the card fields.
    Identity { site: Website, frames: Option<Vec<String>> },
}

/// The site of a web origin, and nothing else: no path, and no `null` of a sandboxed frame.
fn web_site(origin: &str) -> Option<Site> {
    Site::parse(origin).filter(|site| site.origin == origin && origin.contains("://"))
}

/// True when a website covers the URL of a page, with its real match rule.
fn covers_url(websites: &[Website], url: &str) -> bool {
    Site::parse(url)
        .filter(|_| url.contains("://"))
        .is_some_and(|site| websites.iter().any(|website| site.is_covered_by(&website.uri, website.match_type)))
}

/// A subframe gives only its origin, not its URL. So for a subframe, a website with the match
/// type Exact or StartsWith covers only the origin of its URL. The top page URL must still pass
/// the real rule: see `Rule::allows_top`.
fn covers_origin(websites: &[Website], origin: &str) -> bool {
    let Some(site) = web_site(origin) else { return false };
    websites.iter().any(|website| match website.match_type {
        Some(UriMatchType::Exact | UriMatchType::StartsWith) => {
            Site::parse(&website.uri).is_some_and(|saved| saved.origin == site.origin)
        }
        match_type => site.is_covered_by(&website.uri, match_type),
    })
}

fn has_url_match(website: &Website) -> bool {
    matches!(website.match_type, Some(UriMatchType::Exact | UriMatchType::StartsWith))
}

/// An `https` origin without a port. The prompt shows only the host, so the host must name it.
fn is_secure_frame(origin: &str) -> bool {
    web_site(origin).is_some_and(|site| site.origin == format!("https://{}", site.host))
}

impl Rule {
    pub fn card(site: Website) -> Rule {
        Rule::Card { site, frames: None }
    }

    pub fn identity(site: Website) -> Rule {
        Rule::Identity { site, frames: None }
    }

    /// The card or identity rule after the approval: only the frames that the prompt showed.
    pub fn approved(self, shown: &[String]) -> Rule {
        match self {
            Rule::Card { site, .. } => Rule::Card { site, frames: Some(shown.to_vec()) },
            Rule::Identity { site, .. } => Rule::Identity { site, frames: Some(shown.to_vec()) },
            other => other,
        }
    }

    /// For the URL of the top page, or of a document in the top frame.
    pub(crate) fn allows_top(&self, url: &str) -> bool {
        match self {
            Rule::Login { site, websites } => covers_url(websites, url) && covers_url(std::slice::from_ref(site), url),
            Rule::Card { site, .. } | Rule::Identity { site, .. } => covers_url(std::slice::from_ref(site), url),
        }
    }

    /// The rule needs the whole URL of the page, not only its origin.
    fn needs_url(&self) -> bool {
        matches!(self, Rule::Login { websites, .. } if websites.iter().any(has_url_match))
    }

    /// For the frame of a field.
    fn allows_frame(&self, top: &str, origin: &str) -> bool {
        match self {
            Rule::Login { websites, .. } => covers_origin(websites, origin),
            Rule::Card { frames, .. } | Rule::Identity { frames, .. } => {
                (web_site(origin).is_some() && origin == top)
                    || (is_secure_frame(origin)
                        && frames.as_ref().is_none_or(|frames| frames.iter().any(|f| f == origin)))
            }
        }
    }

    /// For a frame between the frame of a field (`own`) and the top page.
    fn allows_ancestor(&self, top: &str, own: &str, origin: &str) -> bool {
        match self {
            Rule::Card { .. } | Rule::Identity { .. } => origin == top || origin == own,
            Rule::Login { .. } => self.allows_frame(top, origin),
        }
    }

    /// A card or identity frame may sit only in its own origin or in the top page.
    fn own_chain(&self) -> bool {
        matches!(self, Rule::Card { .. } | Rule::Identity { .. })
    }
}

/// The values of a fill. Each one is a secret until the fill ends. The second part is true for
/// an identity: its username is then private too.
pub struct Values(BTreeMap<FieldKind, String>, bool);

/// Identity values shorter than this are not scrubbed: a city or a first name matches too much
/// other text, and a result that holds one is no proof that the fill leaked it.
const MIN_SCRUBBED_IDENTITY: usize = 8;

impl Values {
    pub fn new() -> Self {
        Values(BTreeMap::new(), false)
    }

    pub fn identity() -> Self {
        Values(BTreeMap::new(), true)
    }

    pub fn with(mut self, kind: FieldKind, value: Option<&str>) -> Self {
        if let Some(value) = value {
            self.0.insert(kind, value.to_owned());
        }
        self
    }

    /// The values that the scrub looks for. The username of a login, the cardholder name and the
    /// expiry date are not secret. Short identity values are not scrubbed.
    fn secrets(&self) -> Vec<&str> {
        let identity = self.1;
        self.0
            .iter()
            .filter(|(kind, value)| {
                if kind.is_identity() || (identity && **kind == FieldKind::Username) {
                    return value.chars().count() >= MIN_SCRUBBED_IDENTITY;
                }
                !matches!(
                    kind,
                    FieldKind::Username
                        | FieldKind::CardholderName
                        | FieldKind::ExpMonth
                        | FieldKind::ExpYear
                        | FieldKind::Exp
                )
            })
            .map(|(_, value)| value.as_str())
            .collect()
    }
}

/// A failed fill: one of the fixed codes, never text from browse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    RefNotFound,
    RefStale,
    NotAPasswordField,
    NotATextField,
    NotAButton,
    FieldHidden,
    PageNotRendering,
    FieldDisabled,
    ValueTooLong,
    NoMatchingOption,
    NoValue,
    OriginMismatch,
    PageChanged,
    TabNotFound,
    TabReadOnly,
    SubmitFailed,
    BrowseUnavailable,
    BrowseUnsafe,
    FillFailed,
}

impl Code {
    const ALL: [Code; 19] = [
        Code::RefNotFound,
        Code::RefStale,
        Code::NotAPasswordField,
        Code::NotATextField,
        Code::NotAButton,
        Code::FieldHidden,
        Code::PageNotRendering,
        Code::FieldDisabled,
        Code::ValueTooLong,
        Code::NoMatchingOption,
        Code::NoValue,
        Code::OriginMismatch,
        Code::PageChanged,
        Code::TabNotFound,
        Code::TabReadOnly,
        Code::SubmitFailed,
        Code::BrowseUnavailable,
        Code::BrowseUnsafe,
        Code::FillFailed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Code::RefNotFound => "ref_not_found",
            Code::RefStale => "ref_stale",
            Code::NotAPasswordField => "not_a_password_field",
            Code::NotATextField => "not_a_text_field",
            Code::NotAButton => "not_a_button",
            Code::FieldHidden => "field_hidden",
            Code::PageNotRendering => "page_not_rendering",
            Code::FieldDisabled => "field_disabled",
            Code::ValueTooLong => "value_too_long",
            Code::NoMatchingOption => "no_matching_option",
            Code::NoValue => "no_value",
            Code::OriginMismatch => "origin_mismatch",
            Code::PageChanged => "page_changed",
            Code::TabNotFound => "tab_not_found",
            Code::TabReadOnly => "tab_read_only",
            Code::SubmitFailed => "submit_failed",
            Code::BrowseUnavailable => "browse_unavailable",
            Code::BrowseUnsafe => "browse_unsafe",
            Code::FillFailed => "fill_failed",
        }
    }

    fn parse(code: &str) -> Code {
        Code::ALL.into_iter().find(|known| known.as_str() == code).unwrap_or(Code::FillFailed)
    }

    fn hint(self) -> &'static str {
        match self {
            Code::RefNotFound => "The ref is not on the page. Take a new snapshot and send the refs from it.",
            Code::RefStale => {
                "The page changed after your snapshot, or the field changed its label. Take a new snapshot and call again."
            }
            Code::NotAPasswordField => {
                "A password goes only into a password input. Send the ref of the password input, not of its label or of a text field."
            }
            Code::NotATextField => "This field cannot hold this value. Send the ref of the input for it.",
            Code::NotAButton => {
                "submit_ref must be the ref of a button. Send the ref of the submit button, or no submit_ref."
            }
            Code::FieldHidden => {
                "The field is not visible. Show it (for example, click Next), take a new snapshot, and call again."
            }
            Code::PageNotRendering => {
                "The browser does not draw this tab: its window is minimized or hidden, or the tab is in the background. So agent-vault cannot see if the field is visible. Ask the user to show the browser window, or use another browser, and call again."
            }
            Code::FieldDisabled => {
                "The field is disabled or read-only. Make it editable, take a new snapshot, and call again."
            }
            Code::ValueTooLong => {
                "The field accepts fewer characters than the value has. For a new password, send a smaller 'length'."
            }
            Code::NoMatchingOption => "The list has no option for the value. Select it yourself or tell the user.",
            Code::NoValue => "The vault item has no value for this field. Tell the user.",
            Code::OriginMismatch => {
                "The page or a frame changed, or it is not allowed for this fill. Take a new snapshot and call again. If it fails again, stop and tell the user."
            }
            Code::PageChanged => "The page changed during the fill. Take a new snapshot and call again.",
            Code::TabNotFound => "Send the tab from your browse navigate or tabs result.",
            Code::TabReadOnly => "The tab is read-only. Open the page in a tab that is not read-only, and call again.",
            Code::SubmitFailed => {
                "The click on the submit button failed, so agent-vault cleared the fields. Take a new snapshot and call again."
            }
            Code::BrowseUnavailable => {
                "agent-vault cannot use browse now. Make sure that a browser is connected (browse status), then call again."
            }
            Code::BrowseUnsafe => {
                "agent-vault found that browse writes script text to disk, so it does not fill. Tell the user to look at the agent-vault log."
            }
            Code::FillFailed => {
                "The fill did not complete, so a field can keep a value. Take a new snapshot. Tell the user if it fails again."
            }
        }
    }

    fn status(self) -> StatusCode {
        match self {
            Code::BrowseUnavailable | Code::BrowseUnsafe => StatusCode::SERVICE_UNAVAILABLE,
            Code::TabNotFound | Code::RefNotFound => StatusCode::NOT_FOUND,
            Code::OriginMismatch | Code::TabReadOnly => StatusCode::FORBIDDEN,
            _ => StatusCode::UNPROCESSABLE_ENTITY,
        }
    }
}

/// The hint when the top page is refused.
const TOP_REFUSED: &str = "The top page of the tab is not on the site of the URL that you sent (for a login: or not on a website saved in the login). If the tab shows another host, send the URL of the page that the tab shows and call again; the user sees that site in the prompt. If it fails again, stop and tell the user.";
/// The hint when the frame of a field or button is refused.
const FRAME_REFUSED: &str = "The field is in the frame named in 'frame', and this fill does not allow that frame. For a login, a website saved in the login must cover each frame. For a card or an identity, a frame must be an https frame without a port, directly in the top page, and at most 3 such frames. Another URL does not help: stop and tell the user.";
/// The longest frame origin in a failure.
const MAX_SHOWN_ORIGIN: usize = 200;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    Start,
    Check,
    Fill,
    Verify,
    Submit,
    Result,
}

impl Step {
    pub fn as_str(self) -> &'static str {
        match self {
            Step::Start => "start",
            Step::Check => "check",
            Step::Fill => "fill",
            Step::Verify => "verify",
            Step::Submit => "submit",
            Step::Result => "result",
        }
    }

    fn parse(step: &str) -> Step {
        match step {
            "check" => Step::Check,
            "fill" => Step::Fill,
            "verify" => Step::Verify,
            "submit" => Step::Submit,
            _ => Step::Result,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Failure {
    pub code: Code,
    pub step: Step,
    pub field: Option<FieldKind>,
    pub reference: Option<String>,
    /// The fields that keep a value after the failure. The fill script clears the fields that it
    /// filled, so this is empty unless the clear also failed.
    pub filled: Vec<FieldKind>,
    /// For `origin_mismatch` at a field: the origin of the frame that the rule refused. It comes
    /// from the page, so it is cleaned. It tells the agent that another URL does not help.
    pub frame: Option<String>,
}

impl Failure {
    fn new(code: Code, step: Step) -> Self {
        Failure { code, step, field: None, reference: None, filled: Vec::new(), frame: None }
    }

    fn at(code: Code, step: Step, field: Option<FieldKind>, reference: &str) -> Self {
        Failure { code, step, field, reference: Some(reference.to_owned()), filled: Vec::new(), frame: None }
    }

    fn in_frame(self, origin: &str) -> Self {
        Failure { frame: Some(crate::prompt::clean(origin, MAX_SHOWN_ORIGIN)), ..self }
    }

    fn hint(&self) -> &'static str {
        match (self.code, self.filled.is_empty(), &self.frame, self.step) {
            (Code::BrowseUnavailable, false, _, _) => {
                "The fill stopped and a field can keep a value. Do not read it: tell the user. Then make sure that a browser is connected (browse status), and call again."
            }
            (Code::OriginMismatch, _, Some(_), _) => FRAME_REFUSED,
            (Code::OriginMismatch, _, None, Step::Check) if self.reference.is_none() => TOP_REFUSED,
            _ => self.code.hint(),
        }
    }

    pub fn body(&self) -> Value {
        let mut body = json!({ "error": self.code.as_str(), "step": self.step.as_str(), "hint": self.hint() });
        if let Some(field) = self.field {
            body["field"] = field.as_str().into();
        }
        if let Some(reference) = &self.reference {
            body["ref"] = reference.clone().into();
        }
        if !self.filled.is_empty() {
            body["filled"] = self.filled.iter().map(|kind| kind.as_str()).collect::<Vec<_>>().into();
        }
        if let Some(frame) = &self.frame {
            body["frame"] = frame.clone().into();
        }
        body
    }

    pub fn reply(&self) -> Reply {
        Reply::new(self.code.status(), self.body())
    }
}

/// A fill that completed.
#[derive(Debug, PartialEq, Eq)]
pub struct Filled {
    pub fields: Vec<FieldKind>,
    pub submitted: bool,
    /// The origin of the top page.
    pub page: String,
}

impl Filled {
    pub fn body(&self) -> Value {
        let fields: Vec<&str> = self.fields.iter().map(|kind| kind.as_str()).collect();
        json!({ "status": "filled", "filled": fields, "submitted": self.submitted, "page": self.page })
    }
}

/// What the check script reads about one element.
#[derive(Deserialize, Serialize, Clone, PartialEq, Eq, Debug)]
struct FieldInfo {
    tag: String,
    #[serde(rename = "type")]
    input_type: String,
    role: String,
    origin: String,
    /// The origins of the frames around the element, from its parent to the top page.
    ancestors: Vec<String>,
    /// The element is in a frame. Without `ancestors`, the frames around it are not known.
    framed: bool,
    /// The URL of the document, only when it is the top frame. Read before any value is set.
    #[serde(default)]
    href: String,
    disabled: bool,
    readonly: bool,
    /// In UTF-16 code units, as the page counts. -1 when the element has no limit.
    maxlength: i64,
    visible: bool,
}

impl FieldInfo {
    fn is_button(&self) -> bool {
        match self.tag.as_str() {
            "button" => true,
            "input" => matches!(self.input_type.as_str(), "submit" | "button" | "image"),
            _ => self.role == "button",
        }
    }
}

#[derive(Deserialize, Debug)]
#[serde(untagged)]
enum Probed {
    Info(FieldInfo),
    Failed { code: String },
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct CheckResult {
    /// The origin part of the top page URL, as the script cut it.
    top: String,
    /// The whole URL of the top page, read before any value is set.
    #[serde(default)]
    top_url: String,
    /// From the browse `tabs` tool, not from the script: browse 0.5 runs `browse.tabs` only
    /// inside the relay. `None` when browse did not list the tab.
    #[serde(skip)]
    read_only: Option<bool>,
    fields: Vec<Probed>,
    submit: Option<Probed>,
    /// Read only when a field looks hidden: `Some(false)` when the tab draws no frames, so a
    /// field can look hidden although the page shows it. `None` when it was not read.
    #[serde(default)]
    rendering: Option<bool>,
}

#[derive(Deserialize, Debug)]
struct FillResult {
    filled: Vec<FieldKind>,
    #[serde(default)]
    submitted: bool,
    error: Option<String>,
    index: Option<usize>,
    step: Option<String>,
}

/// A value as a JavaScript literal. JSON is valid JavaScript, except that older engines do not
/// accept these two line separators in a string.
fn js_literal(value: &Value) -> String {
    serde_json::to_string(value).expect("JSON").replace('\u{2028}', "\\u2028").replace('\u{2029}', "\\u2029")
}

/// Shared by both scripts.
const PRELUDE: &str = r#"
const classify = (e) => {
  const m = String((e && e.message) || "");
  if (/^Unknown snapshot ref/.test(m)) return "ref_not_found";
  if (/stale|has navigated or detached/.test(m)) return "ref_stale";
  if (/is hidden/.test(m)) return "field_hidden";
  if (/read-only/.test(m)) return "tab_read_only";
  return "fill_failed";
};
const topOrigin = () => {
  try {
    const m = /^[a-z][a-z0-9+.-]*:\/\/[^\/?#]*/i.exec(String(page.url()));
    return m ? m[0].toLowerCase() : "";
  } catch (e) { return ""; }
};
"#;

/// Reads an element without its value. Runs in the element's own frame.
const PROBE: &str = r#"(el) => {
  const doc = el.ownerDocument, win = doc.defaultView;
  const rect = el.getBoundingClientRect();
  const shown = typeof el.checkVisibility === "function" ? el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }) : true;
  return {
    tag: String(el.tagName).toLowerCase(),
    type: el instanceof win.HTMLInputElement ? String(el.type).toLowerCase() : "",
    role: String(el.getAttribute("role") || ""),
    origin: String(doc.location.origin),
    ancestors: Array.from(doc.location.ancestorOrigins || [], String),
    framed: win !== win.top,
    href: win === win.top ? String(doc.location.href) : "",
    disabled: !!el.disabled,
    readonly: !!el.readOnly,
    maxlength: typeof el.maxLength === "number" ? el.maxLength : -1,
    visible: !!shown && rect.width >= 4 && rect.height >= 4,
  };
}"#;

fn check_script(refs: &[&str], submit: Option<&str>, marker: &str) -> String {
    format!(
        r#"{PRELUDE}
const refs = {refs};
const submit = {submit};
const opts = {{ timeout: {ELEMENT_TIMEOUT_MS} }};
// True when the tab draws a frame within a second. A minimized or hidden window draws none.
const rendering = async () => {{
  let drawn;
  try {{ drawn = Promise.resolve(page.evaluate(() => new Promise((resolve) => {{
    let done = false;
    const finish = (v) => {{ if (!done) {{ done = true; resolve(v); }} }};
    requestAnimationFrame(() => finish(document.visibilityState !== "hidden"));
    setTimeout(() => finish(false), 1000);
  }}))).catch(() => null); }} catch (e) {{ return null; }}
  const timeout = new Promise((resolve) => setTimeout(() => resolve(null), 3000));
  return await Promise.race([drawn, timeout]);
}};
const probe = async (r) => {{
  try {{ return await ref(r).evaluate({PROBE}, null, opts); }} catch (e) {{ return {{ code: classify(e) }}; }}
}};
try {{
  let topUrl = "";
  try {{ topUrl = String(page.url()); }} catch (e) {{}}
  const out = {{ top: topOrigin(), topUrl, fields: [], submit: null }};
  for (const r of refs) out.fields.push(await probe(r));
  if (submit !== null) out.submit = await probe(submit);
  const looksHidden = (p) => p && (p.code === "field_hidden" || p.visible === false);
  if (out.fields.some(looksHidden) || looksHidden(out.submit)) out.rendering = await rendering();
  return {marker} + JSON.stringify(out);
}} catch (e) {{
  return {marker} + JSON.stringify({{ error: "fill_failed" }});
}}"#,
        refs = js_literal(&json!(refs)),
        submit = js_literal(&json!(submit)),
        marker = js_literal(&json!(marker)),
    )
}

/// The read-only flag of the tab in the result of the browse `tabs` tool, or `None` when the
/// list does not have the tab. Browse takes a name of digits as a tab id.
fn listed_read_only(list: &Value, tab: &Tab) -> Option<bool> {
    let matches = |entry: &Value| match tab {
        Tab::Id(id) => entry["tab"].as_u64() == Some(*id),
        Tab::Name(name) => {
            entry["id"].as_str() == Some(name.as_str())
                || name.parse::<u64>().is_ok_and(|id| entry["tab"].as_u64() == Some(id))
        }
    };
    let entry = list["tabs"].as_array()?.iter().find(|entry| matches(entry))?;
    Some(entry["readOnly"].as_bool().unwrap_or(false))
}

/// One field of the fill script. `value` is the secret.
#[derive(Serialize)]
struct Planned<'a> {
    field: FieldKind,
    #[serde(rename = "ref")]
    reference: &'a str,
    value: &'a str,
    password: bool,
    types: &'static [&'static str],
    select: bool,
    textarea: bool,
    /// For a list: the option values or texts that mean the value.
    options: Vec<String>,
    /// Compare only letters and digits: sites format card numbers and dates.
    loose: bool,
}

/// Checks the element and sets its value in one task of the page. Returns only a code.
const SET: &str = r#"(el, a) => {
  const doc = el.ownerDocument, win = doc.defaultView;
  const origin = String(doc.location.origin);
  const ancestors = Array.from(doc.location.ancestorOrigins || [], String);
  if (!a.allowed.includes(origin) || !ancestors.every((o) => a.allowed.includes(o)) || (win !== win.top && ancestors.length === 0)) return "origin_mismatch";
  if (a.ownChain && !ancestors.every((o) => o === a.top || o === origin)) return "origin_mismatch";
  if (a.pinned !== null && win === win.top && String(doc.location.href) !== a.pinned) return "page_changed";
  const isSelect = el instanceof win.HTMLSelectElement;
  const isArea = el instanceof win.HTMLTextAreaElement;
  const isInput = el instanceof win.HTMLInputElement;
  const fits = isSelect ? a.select : isArea ? a.textarea : isInput && a.types.includes(String(el.type).toLowerCase());
  if (!fits) return a.password ? "not_a_password_field" : "not_a_text_field";
  if (el.disabled || el.readOnly) return "field_disabled";
  const rect = el.getBoundingClientRect();
  const shown = typeof el.checkVisibility === "function" ? el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }) : true;
  if (!shown || rect.width < 4 || rect.height < 4) return "field_hidden";
  const fire = () => {
    el.dispatchEvent(new win.Event("input", { bubbles: true }));
    el.dispatchEvent(new win.Event("change", { bubbles: true }));
  };
  el.focus();
  const stillFits = isSelect ? a.select : isArea ? a.textarea : isInput && a.types.includes(String(el.type).toLowerCase());
  if (!stillFits) return a.password ? "not_a_password_field" : "not_a_text_field";
  if (el.disabled || el.readOnly) return "field_disabled";
  const focusRect = el.getBoundingClientRect();
  const focusShown = typeof el.checkVisibility === "function" ? el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }) : true;
  if (!focusShown || focusRect.width < 4 || focusRect.height < 4) return "field_hidden";
  if (isSelect) {
    const low = (s) => String(s).trim().toLowerCase();
    const wanted = a.options.map(low);
    const option = Array.from(el.options).find((o) => (low(o.value) !== "" && wanted.includes(low(o.value))) || (low(o.text) !== "" && wanted.includes(low(o.text))));
    if (!option) return "no_matching_option";
    el.value = option.value;
    fire();
    if (el.value !== option.value) return "fill_failed";
  } else {
    if (el.maxLength > 0 && a.value.length > el.maxLength) return "value_too_long";
    const set = Object.getOwnPropertyDescriptor((isArea ? win.HTMLTextAreaElement : win.HTMLInputElement).prototype, "value").set;
    set.call(el, a.value);
    fire();
    const norm = (s) => (a.loose ? String(s).replace(/[^0-9A-Za-z]/g, "") : String(s));
    if (norm(el.value) !== norm(a.value)) {
      set.call(el, "");
      fire();
      return "fill_failed";
    }
  }
  el.setAttribute("data-agent-vault", a.mark);
  return "filled";
}"#;

/// Clears a field that the script filled, and removes its mark. A list keeps its option: it
/// holds no secret.
const UNDO: &str = r#"(el, clear) => {
  const win = el.ownerDocument.defaultView;
  el.removeAttribute("data-agent-vault");
  const kind = el instanceof win.HTMLTextAreaElement ? win.HTMLTextAreaElement : el instanceof win.HTMLInputElement ? win.HTMLInputElement : null;
  if (clear && kind) {
    Object.getOwnPropertyDescriptor(kind.prototype, "value").set.call(el, "");
    el.dispatchEvent(new win.Event("input", { bubbles: true }));
    el.dispatchEvent(new win.Event("change", { bubbles: true }));
  }
  return true;
}"#;

/// Checks the submit button just before the click.
const BUTTON: &str = r#"(el, a) => {
  const doc = el.ownerDocument, win = doc.defaultView;
  const origin = String(doc.location.origin);
  const ancestors = Array.from(doc.location.ancestorOrigins || [], String);
  if (!a.allowed.includes(origin) || !ancestors.every((o) => a.allowed.includes(o)) || (win !== win.top && ancestors.length === 0)) return "origin_mismatch";
  if (a.ownChain && !ancestors.every((o) => o === a.top || o === origin)) return "origin_mismatch";
  const tag = String(el.tagName).toLowerCase();
  const type = el instanceof win.HTMLInputElement ? String(el.type).toLowerCase() : "";
  const button = tag === "button" || (tag === "input" && ["submit", "button", "image"].includes(type)) || el.getAttribute("role") === "button";
  if (!button) return "not_a_button";
  if (el.disabled) return "field_disabled";
  const rect = el.getBoundingClientRect();
  const shown = typeof el.checkVisibility === "function" ? el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }) : true;
  if (!shown || rect.width < 4 || rect.height < 4) return "field_hidden";
  return "ok";
}"#;

/// The fill script. browse ties a ref to the field's accessible name, and some sites change the
/// name of a field when it gets a value. So a filled field gets the random `mark`, and the script
/// finds it again by the mark, in the page or in its frames, to clear it or to remove the mark.
/// `pinned` is the URL that a top-frame field must have, when the rule needs the whole URL.
/// Where the fill script may put values.
struct Origins<'a> {
    top: &'a str,
    allowed: &'a [String],
    /// A card frame may sit only in its own origin or in the top page.
    own_chain: bool,
}

fn fill_script(
    Origins { top, allowed, own_chain }: &Origins,
    pinned: Option<&str>,
    mark: &str,
    planned: &[Planned],
    submit: Option<&str>,
    marker: &str,
) -> String {
    format!(
        r#"{PRELUDE}
const plan = {plan};
const top = {top};
const allowed = {allowed};
const ownChain = {own_chain};
const pinned = {pinned};
const mark = {mark};
const submit = {submit};
const opts = {{ timeout: {ELEMENT_TIMEOUT_MS} }};
const out = {{ filled: [], submitted: false }};
const samePage = () => {{
  if (pinned === null) return true;
  try {{ return String(page.url()) === pinned; }} catch (e) {{ return false; }}
}};
const marked = async () => {{
  const found = [];
  const selector = '[data-agent-vault="' + mark + '"]';
  const search = async (scope, depth) => {{
    try {{
      const here = scope.locator(selector);
      const count = await here.count();
      for (let i = 0; i < count; i++) found.push(here.nth(i));
      if (depth >= {MAX_FRAME_DEPTH}) return;
      for (const frame of await scope.locator("iframe, frame").all()) await search(frame.contentFrame(), depth + 1);
    }} catch (e) {{}}
  }};
  await search(page, 0);
  return found;
}};
const undo = async (clear) => {{
  let left = 0, found = 0;
  for (const loc of await marked()) {{
    found++;
    try {{ await loc.evaluate({UNDO}, clear, opts); }} catch (e) {{ left++; }}
  }}
  return {{ left, found }};
}};
const stop = async (error, step, index) => {{
  out.error = error;
  out.step = step;
  out.index = index;
  const cleared = await undo(true);
  if (cleared.left === 0 && cleared.found >= out.filled.length) out.filled = [];
}};
try {{
  for (let i = 0; i < plan.length && !out.error; i++) {{
    const f = plan[i];
    if (topOrigin() !== top || !samePage()) {{ await stop("page_changed", "check", i); break; }}
    let target;
    try {{
      target = await ref(f.ref);
    }} catch (e) {{
      await stop(classify(e), "fill", i);
      break;
    }}
    let code;
    let threw = false;
    try {{
      code = await target.evaluate({SET}, {{ value: f.value, allowed, top, ownChain, pinned, mark, password: f.password, types: f.types, select: f.select, textarea: f.textarea, options: f.options, loose: f.loose }}, opts);
    }} catch (e) {{
      threw = true;
      code = classify(e);
    }}
    if (code !== "filled") {{
      if (threw) out.filled.push(f.field);
      await stop(code, code === "fill_failed" ? "verify" : "fill", i);
      break;
    }}
    out.filled.push(f.field);
  }}
  if (!out.error && topOrigin() !== top) await stop("page_changed", "verify", null);
  if (!out.error && submit !== null) {{
    let code;
    try {{ code = await ref(submit).evaluate({BUTTON}, {{ allowed, top, ownChain }}, opts); }} catch (e) {{ code = classify(e); }}
    if (code !== "ok") {{
      await stop(code, "submit", null);
    }} else {{
      try {{
        await ref(submit).click({{ timeout: {CLICK_TIMEOUT_MS} }});
        out.submitted = true;
      }} catch (e) {{
        await stop("submit_failed", "submit", null);
      }}
      if (out.submitted) {{
        try {{ await undo(false); }} catch (e) {{}}
      }}
    }}
  }}
  if (!out.error && !out.submitted) await undo(false);
}} catch (e) {{
  try {{ await stop("fill_failed", "fill", null); }} catch (e2) {{}}
}}
return {marker} + JSON.stringify(out);"#,
        plan = js_literal(&serde_json::to_value(planned).expect("JSON")),
        top = js_literal(&json!(top)),
        allowed = js_literal(&json!(allowed)),
        pinned = js_literal(&json!(pinned)),
        mark = js_literal(&json!(mark)),
        submit = js_literal(&json!(submit)),
        marker = js_literal(&json!(marker)),
    )
}

/// True when `text` holds `secret`, or a part of it of `SCRUB_WINDOW` characters.
fn holds_secret(text: &str, secret: &str) -> bool {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() < MIN_SCRUBBED {
        return false;
    }
    if chars.len() <= SCRUB_WINDOW {
        return text.contains(secret);
    }
    chars.windows(SCRUB_WINDOW).any(|window| text.contains(&window.iter().collect::<String>()))
}

fn text_holds_secret(text: &str, secrets: &[&str]) -> bool {
    secrets.iter().any(|secret| holds_secret(text, secret))
}

fn value_holds_secret(value: &Value, secrets: &[&str]) -> bool {
    match value {
        Value::String(text) => text_holds_secret(text, secrets),
        Value::Array(items) => items.iter().any(|item| value_holds_secret(item, secrets)),
        Value::Object(fields) => {
            fields.iter().any(|(key, item)| text_holds_secret(key, secrets) || value_holds_secret(item, secrets))
        }
        _ => false,
    }
}

/// Reads the result of a script. A result that holds a secret is not read at all, and the text
/// of an error from browse is only sorted into a code.
fn script_result<T: serde::de::DeserializeOwned>(
    output: &Output,
    step: Step,
    secrets: &[&str],
    marker: &str,
) -> Result<T, Failure> {
    let raw_holds = text_holds_secret(&output.raw, secrets)
        || serde_json::from_str::<Value>(&output.raw).is_ok_and(|raw| value_holds_secret(&raw, secrets));
    if raw_holds || text_holds_secret(&output.text, secrets) {
        return Err(Failure::new(Code::FillFailed, step));
    }
    if output.is_error {
        return Err(Failure::new(browse_error_code(&output.text), step));
    }
    output
        .text
        .lines()
        .find_map(|line| line.trim_start().strip_prefix(marker))
        .and_then(|json| serde_json::from_str(json).ok())
        .ok_or_else(|| Failure::new(Code::FillFailed, step))
}

fn browse_error_code(text: &str) -> Code {
    let text = text.to_ascii_lowercase();
    if text.contains("isn't a browse tab") || text.contains("no tab has the id") {
        Code::TabNotFound
    } else if text.contains("no browser") || text.contains("not connected") {
        Code::BrowseUnavailable
    } else {
        Code::FillFailed
    }
}

/// Whether the check compares a value with the maxlength of its field. The check before the
/// prompt does not: the page can read that limit, and then learn the length of a secret with no
/// prompt.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Length {
    Check,
    Skip,
}

/// `field_hidden` becomes `hidden`, which is `page_not_rendering` when the tab draws no frames.
fn not_hidden_if_stalled(code: Code, hidden: Code) -> Code {
    if code == Code::FieldHidden { hidden } else { code }
}

/// Checks the top page and each element against the rule. Returns the origins that the fill
/// may use: the top page, the frames of the fields and the frames around them.
fn check_fields(
    target: &Target,
    rule: &Rule,
    checked: &CheckResult,
    values: Option<&Values>,
    length: Length,
) -> Result<Vec<String>, Failure> {
    let fail = |code| Failure::new(code, Step::Check);
    match checked.read_only {
        Some(false) => {}
        Some(true) => return Err(fail(Code::TabReadOnly)),
        None => return Err(fail(Code::TabNotFound)),
    }
    if checked.fields.len() != target.refs.len() || checked.submit.is_some() != target.submit.is_some() {
        return Err(fail(Code::FillFailed));
    }
    let hidden = if checked.rendering == Some(false) { Code::PageNotRendering } else { Code::FieldHidden };
    let top = checked.top.as_str();
    let top_url = if checked.top_url.is_empty() { top } else { checked.top_url.as_str() };
    let same_origin = Site::parse(top_url).is_some_and(|site| site.origin == top);
    if !same_origin || !rule.allows_top(top_url) {
        return Err(fail(Code::OriginMismatch));
    }
    let mut allowed = BTreeSet::from([top.to_owned()]);
    // Returns the origin that the rule refused, if any.
    let mut frames_of = |info: &FieldInfo| -> Option<String> {
        let framed_without_chain = info.framed && info.ancestors.is_empty();
        if framed_without_chain || info.ancestors.len() > MAX_FRAME_DEPTH || !rule.allows_frame(top, &info.origin) {
            return Some(info.origin.clone());
        }
        if let Some(refused) = info.ancestors.iter().find(|origin| !rule.allows_ancestor(top, &info.origin, origin)) {
            return Some(refused.clone());
        }
        allowed.extend(std::iter::once(&info.origin).chain(&info.ancestors).cloned());
        None
    };
    for ((kind, reference), probed) in target.refs.iter().zip(&checked.fields) {
        let fail = |code| Failure::at(code, Step::Check, Some(*kind), reference);
        let info = match probed {
            Probed::Info(info) => info,
            Probed::Failed { code } => return Err(fail(not_hidden_if_stalled(Code::parse(code), hidden))),
        };
        if let Some(refused) = frames_of(info) {
            return Err(fail(Code::OriginMismatch).in_frame(&refused));
        }
        if !kind.accepts(info) {
            return Err(fail(kind.wrong_field()));
        }
        if !info.visible {
            return Err(fail(hidden));
        }
        if info.disabled || info.readonly {
            return Err(fail(Code::FieldDisabled));
        }
        if let Some(values) = values {
            let Some(value) = values.0.get(kind).filter(|value| !value.is_empty()) else {
                return Err(fail(Code::NoValue));
            };
            let units = fitted(*kind, value, info).encode_utf16().count();
            if length == Length::Check && info.tag != "select" && info.maxlength > 0 && units > info.maxlength as usize
            {
                return Err(fail(Code::ValueTooLong));
            }
        }
    }
    if let (Some(reference), Some(probed)) = (&target.submit, &checked.submit) {
        let fail = |code| Failure::at(code, Step::Check, None, reference);
        let info = match probed {
            Probed::Info(info) => info,
            Probed::Failed { code } => return Err(fail(not_hidden_if_stalled(Code::parse(code), hidden))),
        };
        if let Some(refused) = frames_of(info) {
            return Err(fail(Code::OriginMismatch).in_frame(&refused));
        }
        if !info.is_button() {
            return Err(fail(Code::NotAButton));
        }
        if !info.visible {
            return Err(fail(hidden));
        }
        if info.disabled {
            return Err(fail(Code::FieldDisabled));
        }
    }
    if rule.own_chain() && allowed.len() > MAX_SHOWN_FRAMES + 1 {
        return Err(fail(Code::OriginMismatch));
    }
    Ok(allowed.into_iter().collect())
}

/// The URL that each field in the top frame must have during the fill, when the rule needs the
/// whole URL (Exact or StartsWith). The URL of each such field must pass the real rule. Fields in
/// subframes have only their origin checked, and the top page URL already passed the real rule.
fn pinned_url(target: &Target, rule: &Rule, checked: &CheckResult) -> Result<Option<String>, Failure> {
    if !rule.needs_url() {
        return Ok(None);
    }
    let mut pinned: Option<&str> = None;
    let fields = target.refs.iter().map(|(kind, reference)| (Some(*kind), reference.as_str()));
    let submit = target.submit.iter().map(|reference| (None, reference.as_str()));
    let probes = checked.fields.iter().chain(&checked.submit);
    for ((kind, reference), probed) in fields.chain(submit).zip(probes) {
        let Probed::Info(info) = probed else { continue };
        if info.framed {
            continue;
        }
        if !rule.allows_top(&info.href) {
            return Err(Failure::at(Code::OriginMismatch, Step::Check, kind, reference));
        }
        if pinned.is_some_and(|url| url != info.href) {
            return Err(Failure::at(Code::PageChanged, Step::Check, kind, reference));
        }
        pinned = Some(&info.href);
    }
    Ok(pinned.map(str::to_owned).or_else(|| Some(checked.top_url.clone()).filter(|url| !url.is_empty())))
}

/// A card's expiry as the field wants it: a field of 2 characters gets the year as YY, and a
/// field of 4 gets MMYY.
fn fitted(kind: FieldKind, value: &str, info: &FieldInfo) -> String {
    let digits = |text: &str| text.chars().filter(char::is_ascii_digit).collect::<String>();
    match kind {
        FieldKind::ExpYear if info.maxlength == 2 => {
            let year = digits(value);
            year[year.len().saturating_sub(2)..].to_owned()
        }
        FieldKind::Exp if info.maxlength == 4 => digits(value),
        _ => value.to_owned(),
    }
}

/// What a list option of a card expiry can say: `5`, `05`, `2028` or `28`.
fn options(kind: FieldKind, value: &str) -> Vec<String> {
    let digits: String = value.chars().filter(char::is_ascii_digit).collect();
    let mut options = vec![value.trim().to_owned(), digits.clone()];
    match kind {
        FieldKind::ExpMonth => {
            if let Ok(month) = digits.parse::<u32>() {
                options.extend([month.to_string(), format!("{month:02}")]);
            }
        }
        FieldKind::ExpYear if digits.len() == 4 => options.push(digits[2..].to_owned()),
        _ => {}
    }
    options.retain(|option| !option.is_empty());
    options.sort();
    options.dedup();
    options
}

fn infos(checked: &CheckResult) -> Vec<&FieldInfo> {
    checked
        .fields
        .iter()
        .filter_map(|probed| match probed {
            Probed::Info(info) => Some(info),
            Probed::Failed { .. } => None,
        })
        .collect()
}

fn plan<'a>(target: &'a Target, infos: &[&FieldInfo], values: &'a [String]) -> Vec<Planned<'a>> {
    target
        .refs
        .iter()
        .zip(infos)
        .zip(values)
        .map(|(((kind, reference), info), value)| Planned {
            field: *kind,
            reference,
            value,
            password: kind.needs_password_input(),
            types: kind.input_types(),
            select: kind.allows_select(),
            textarea: kind.allows_textarea(),
            options: if info.tag == "select" { options(*kind, value) } else { Vec::new() },
            loose: kind.is_formatted(),
        })
        .collect()
}

fn fill_outcome(result: FillResult, target: &Target) -> Result<(Vec<FieldKind>, bool), Failure> {
    let Some(error) = result.error else {
        return Ok((result.filled, result.submitted));
    };
    let step = Step::parse(result.step.as_deref().unwrap_or(""));
    let code = Code::parse(&error);
    let field = result.index.and_then(|index| target.refs.iter().nth(index));
    let mut failure = match (field, &target.submit) {
        (Some((kind, reference)), _) => Failure::at(code, step, Some(*kind), reference),
        (None, Some(submit)) if step == Step::Submit => Failure::at(code, step, None, submit),
        _ => Failure::new(code, step),
    };
    failure.filled = result.filled;
    Err(failure)
}

/// The result of the fill script. When the script was sent but its outcome is not known, each
/// planned field can keep a value: the script may have filled it, and no clear ran.
fn fill_script_result(output: &Output, secrets: &[&str], target: &Target, marker: &str) -> Result<FillResult, Failure> {
    script_result(output, Step::Fill, secrets, marker).map_err(|failure| match failure.code {
        Code::FillFailed => uncertain(target, failure),
        _ => failure,
    })
}

/// A fill script that was sent, but whose result is not known.
fn uncertain(target: &Target, failure: Failure) -> Failure {
    Failure { filled: target.refs.keys().copied().collect(), ..failure }
}

/// Runs only the check, before the person approves, so that a wrong ref or a wrong page does not
/// use an approval. With `values`, it also checks that each field gets a value and that the value
/// fits. The values stay in the broker. Returns the frame origins that are not the top page.
pub async fn precheck(
    program: Option<&Path>,
    target: &Target,
    rule: &Rule,
    values: Option<&Values>,
) -> Result<Vec<String>, Failure> {
    let mut browse = start(program).await?;
    let checked = check(&mut browse, target).await?;
    let allowed = check_fields(target, rule, &checked, values, Length::Skip)?;
    pinned_url(target, rule, &checked)?;
    Ok(allowed.into_iter().filter(|origin| *origin != checked.top).collect())
}

/// Checks the fields again and fills them.
pub async fn run(program: Option<&Path>, target: &Target, rule: &Rule, values: &Values) -> Result<Filled, Failure> {
    let mut browse = start(program).await?;
    let checked = check(&mut browse, target).await?;
    let allowed = check_fields(target, rule, &checked, Some(values), Length::Check)?;
    let pinned = pinned_url(target, rule, &checked)?;
    let infos = infos(&checked);
    let fitted: Vec<String> =
        target.refs.keys().zip(&infos).map(|(kind, info)| fitted(*kind, &values.0[kind], info)).collect();
    let marker = new_marker();
    let script = fill_script(
        &Origins { top: &checked.top, allowed: &allowed, own_chain: rule.own_chain() },
        pinned.as_deref(),
        &files::random_id(),
        &plan(target, &infos, &fitted),
        target.submit.as_deref(),
        &marker,
    );
    let output = match browse.execute(&target.tab, &script, FILL_TIMEOUT).await {
        Ok(output) => output,
        Err(BrowseError::Timeout) => return Err(uncertain(target, Failure::new(Code::FillFailed, Step::Fill))),
        Err(_) => return Err(uncertain(target, Failure::new(Code::BrowseUnavailable, Step::Fill))),
    };
    let (fields, submitted) = fill_outcome(fill_script_result(&output, &values.secrets(), target, &marker)?, target)?;
    Ok(Filled { fields, submitted, page: checked.top.clone() })
}

async fn start(program: Option<&Path>) -> Result<Browse, Failure> {
    let unavailable = || Failure::new(Code::BrowseUnavailable, Step::Start);
    let program = program.ok_or_else(unavailable)?;
    let mut browse = Browse::start(program).await.map_err(|_| unavailable())?;
    self_check(&mut browse).await?;
    Ok(browse)
}

async fn check(browse: &mut Browse, target: &Target) -> Result<CheckResult, Failure> {
    let refs: Vec<&str> = target.refs.values().map(String::as_str).collect();
    let marker = new_marker();
    let script = check_script(&refs, target.submit.as_deref(), &marker);
    let browse_failure = |error| match error {
        BrowseError::Timeout => Failure::new(Code::FillFailed, Step::Check),
        _ => Failure::new(Code::BrowseUnavailable, Step::Check),
    };
    let output = browse.execute(&target.tab, &script, CHECK_TIMEOUT).await.map_err(browse_failure)?;
    let mut checked: CheckResult = script_result(&output, Step::Check, &[], &marker)?;
    let tabs = browse.tool("tabs", json!({ "action": "list" }), CHECK_TIMEOUT).await.map_err(browse_failure)?;
    if tabs.is_error {
        return Err(Failure::new(browse_error_code(&tabs.text), Step::Check));
    }
    let list: Value = serde_json::from_str(&tabs.text).map_err(|_| Failure::new(Code::FillFailed, Step::Check))?;
    checked.read_only = listed_read_only(&list, &target.tab);
    Ok(checked)
}

/// The last self-check: the browse version, when, and if browse was safe.
static SELF_CHECK: Mutex<Option<(String, Instant, bool)>> = Mutex::new(None);

/// Makes sure that browse has a browser and does not write script text to disk. Old browse
/// versions wrote the code of each `execute` to a journal, and browse updates itself, so a new
/// version could do it again. The check runs once for each version, and again after some minutes.
async fn self_check(browse: &mut Browse) -> Result<(), Failure> {
    let unsafe_browse = || Failure::new(Code::BrowseUnsafe, Step::Start);
    let unavailable = || Failure::new(Code::BrowseUnavailable, Step::Start);
    let last = SELF_CHECK.lock().unwrap().clone();
    if let Some((version, at, safe)) = &last
        && *version == browse.version
        && at.elapsed() < SELF_CHECK_AGE
    {
        return if *safe { Ok(()) } else { Err(unsafe_browse()) };
    }
    if last.as_ref().is_none_or(|(version, ..)| *version != browse.version) {
        log::event(json!({ "event": "browse_version", "version": browse.version }));
    }
    let status = browse.tool("status", json!({}), SELF_CHECK_TIMEOUT).await.map_err(|_| unavailable())?;
    let connected = serde_json::from_str::<Value>(&status.text).is_ok_and(|status| status["connected"] == true);
    if status.is_error || !connected {
        return Err(unavailable());
    }
    let canary = format!("AVCANARY-{}", files::random_id());
    let code = format!("try {{ throw new Error({}); }} catch (e) {{}}\nreturn \"ok\";", js_literal(&json!(canary)));
    let output = browse.execute_without_tab(&code, SELF_CHECK_TIMEOUT).await.map_err(|_| unavailable())?;
    if output.is_error || output.text.trim() != "ok" {
        return Err(unavailable());
    }
    tokio::time::sleep(LOG_DELAY).await;
    let found = tokio::task::spawn_blocking(move || dirs_hold(crate::platform::browse_dirs(), canary.as_bytes()))
        .await
        .unwrap_or(true);
    if found {
        log::event(json!({
            "event": "browse_unsafe",
            "version": browse.version,
            "hint": "browse wrote the text of a script to its files. agent-vault does not fill with this browse version.",
        }));
    }
    *SELF_CHECK.lock().unwrap() = Some((browse.version.clone(), Instant::now(), !found));
    if found { Err(unsafe_browse()) } else { Ok(()) }
}

/// True when a browse directory holds the canary. Without a browse directory the check cannot
/// run, so it counts as unsafe.
fn dirs_hold(dirs: Vec<PathBuf>, needle: &[u8]) -> bool {
    dirs.is_empty() || dirs.iter().any(|dir| dir_holds(dir, needle, 0))
}

/// The end of a file that a log can grow past.
const MAX_SCAN_FILE: u64 = 32 * 1024 * 1024;
const MAX_SCAN_DEPTH: usize = 6;

/// True when a file in `dir` holds `needle`. A log grows at its end, so a large file is read from
/// its end. Deep trees are not read. A file or directory that cannot be read counts as found.
fn dir_holds(dir: &Path, needle: &[u8], depth: usize) -> bool {
    let mut entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => return error.kind() != std::io::ErrorKind::NotFound,
    };
    entries.any(|entry| {
        let Ok(entry) = entry else { return true };
        let path = entry.path();
        let meta = match std::fs::metadata(&path) {
            Ok(meta) => meta,
            Err(error) => return error.kind() != std::io::ErrorKind::NotFound,
        };
        if meta.is_dir() {
            depth < MAX_SCAN_DEPTH && dir_holds(&path, needle, depth + 1)
        } else if meta.is_file() {
            file_holds(&path, needle)
        } else {
            false
        }
    })
}

/// True when the end of a file holds `needle`. A file that cannot be read counts as found.
fn file_holds(path: &Path, needle: &[u8]) -> bool {
    file_holds_up_to(path, needle, MAX_SCAN_FILE)
}

/// True when the last `limit` bytes of a file hold `needle`. A log can grow without an end
/// while it is read, so the read has a limit.
fn file_holds_up_to(path: &Path, needle: &[u8], limit: u64) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) => return error.kind() != std::io::ErrorKind::NotFound,
    };
    let length = match file.metadata() {
        Ok(meta) => meta.len(),
        Err(error) => return error.kind() != std::io::ErrorKind::NotFound,
    };
    let from_end = -(length.min(limit) as i64);
    if file.seek(SeekFrom::End(from_end)).is_err() {
        return true;
    }
    let mut bytes = Vec::new();
    if file.take(limit).read_to_end(&mut bytes).is_err() {
        return true;
    }
    bytes.windows(needle.len()).any(|part| part == needle)
}

/// The last check before a result goes to the agent: a result that holds a secret becomes a
/// fixed failure.
pub fn scrub(reply: Reply, values: &Values, step: Step) -> Reply {
    if !value_holds_secret(&reply.body, &values.secrets()) {
        return reply;
    }
    Reply::new(StatusCode::UNPROCESSABLE_ENTITY, json!({ "error": Code::FillFailed.as_str(), "step": step.as_str() }))
}

/// The reply for a fill: `extra` adds fields from the broker, such as the item name. Always
/// scrubbed, except the item name: an identity item can have the name of the person, and the name
/// is not a value of the fill.
pub fn reply(outcome: &Result<Filled, Failure>, values: &Values, extra: Value) -> Reply {
    let (mut reply, step) = match outcome {
        Ok(filled) => (Reply::ok(filled.body()), Step::Result),
        Err(failure) => (failure.reply(), failure.step),
    };
    let mut item_name = None;
    if let (Value::Object(body), Value::Object(extra)) = (&mut reply.body, extra) {
        for (key, value) in extra {
            if key == "name" && !body.contains_key("name") {
                item_name = Some(value);
            } else {
                body.entry(key).or_insert(value);
            }
        }
    }
    let mut reply = scrub(reply, values, step);
    if let (Some(name), true, Value::Object(body)) =
        (item_name, reply.status.is_success() || reply.body.get("hint").is_some(), &mut reply.body)
    {
        body.insert("name".into(), name);
    }
    reply
}
#[cfg(test)]
mod tests {
    use super::*;

    const NASTY: &str = "a\"b\\c</script>§BT§§D§{x}\n\u{2028}\u{2029}\r\t; \"; alert(1); \"";

    /// A fixed marker for the scripts in these tests.
    const TEST_MARKER: &str = "AVFILL-test ";

    fn website(uri: &str, match_type: Option<UriMatchType>) -> Website {
        Website { uri: uri.to_owned(), match_type }
    }

    /// The site of a request for a saved website: its scheme and host, with the match type Host.
    fn site_of(uri: &str) -> Website {
        let uri = Site::parse(uri).map(|site| site.target()).unwrap_or_else(|| uri.to_owned());
        Website { uri, match_type: Some(UriMatchType::Host) }
    }

    fn login_rule_for(uri: &str, match_type: Option<UriMatchType>) -> Rule {
        Rule::Login { site: site_of(uri), websites: vec![website(uri, match_type)] }
    }

    fn login_rule() -> Rule {
        login_rule_for("github.com", None)
    }

    fn card_rule() -> Rule {
        Rule::card(website("https://shop.example", Some(UriMatchType::Host)))
    }

    fn info(tag: &str, input_type: &str) -> FieldInfo {
        FieldInfo {
            tag: tag.to_owned(),
            input_type: input_type.to_owned(),
            role: String::new(),
            origin: "https://github.com".to_owned(),
            ancestors: Vec::new(),
            framed: false,
            href: String::new(),
            disabled: false,
            readonly: false,
            maxlength: -1,
            visible: true,
        }
    }

    fn text_input() -> FieldInfo {
        info("input", "text")
    }

    fn in_frame(origin: &str, ancestors: &[&str]) -> FieldInfo {
        FieldInfo {
            origin: origin.to_owned(),
            ancestors: ancestors.iter().map(|origin| (*origin).to_owned()).collect(),
            framed: true,
            ..text_input()
        }
    }

    fn probed(info: FieldInfo) -> Probed {
        Probed::Info(info)
    }

    fn failed(code: &str) -> Probed {
        Probed::Failed { code: code.to_owned() }
    }

    fn target(refs: &[(FieldKind, &str)]) -> Target {
        Target {
            tab: Tab::Id(1),
            refs: refs.iter().map(|(kind, reference)| (*kind, (*reference).to_owned())).collect(),
            submit: None,
        }
    }

    fn checked(fields: Vec<Probed>) -> CheckResult {
        CheckResult {
            top: "https://github.com".to_owned(),
            top_url: String::new(),
            read_only: Some(false),
            fields,
            submit: None,
            rendering: None,
        }
    }

    fn check_one(kind: FieldKind, field: Probed, values: Option<&Values>) -> Result<Vec<String>, Failure> {
        check_fields(&target(&[(kind, "e1")]), &login_rule(), &checked(vec![field]), values, Length::Check)
    }

    fn check_code(kind: FieldKind, field: FieldInfo, values: Option<&Values>) -> Code {
        check_one(kind, probed(field), values).expect_err("the check should fail").code
    }

    fn check_submit(button: Probed) -> Result<Vec<String>, Failure> {
        let target = Target { submit: Some("b1".to_owned()), ..target(&[(FieldKind::Username, "e1")]) };
        let result = CheckResult { submit: Some(button), ..checked(vec![probed(text_input())]) };
        check_fields(&target, &login_rule(), &result, None, Length::Check)
    }

    fn output(is_error: bool, text: &str) -> Output {
        Output { is_error, text: text.to_owned(), raw: text.to_owned() }
    }

    fn failure_code(text: &str) -> Failure {
        script_result::<Value>(&output(true, text), Step::Check, &[], TEST_MARKER)
            .expect_err("browse reported an error")
    }

    fn planned<'a>(field: FieldKind, reference: &'a str, value: &'a str) -> Planned<'a> {
        Planned {
            field,
            reference,
            value,
            password: field.needs_password_input(),
            types: field.input_types(),
            select: field.allows_select(),
            textarea: field.allows_textarea(),
            options: Vec::new(),
            loose: field.is_formatted(),
        }
    }

    fn node_is_installed() -> bool {
        std::process::Command::new("node").arg("--version").output().is_ok_and(|output| output.status.success())
    }

    fn temp_path(name: &str, extension: &str) -> PathBuf {
        let dir = PathBuf::from("target/unit");
        let _ = std::fs::create_dir_all(&dir);
        dir.join(format!("agent-vault-{name}-{}.{extension}", std::process::id()))
    }

    fn assert_valid_javascript(name: &str, script: &str) {
        if !node_is_installed() {
            return;
        }
        let path = temp_path(name, "js");
        std::fs::write(&path, format!("(async function(){{ {script} }})")).unwrap();
        let result = std::process::Command::new("node").arg("--check").arg(&path).output();
        std::fs::remove_file(&path).unwrap();
        let result = result.unwrap();
        assert!(result.status.success(), "{name}: {}", String::from_utf8_lossy(&result.stderr));
    }

    /// Runs the script as browse does, with stubs for `page`, `ref` and `browse` that
    /// `setup` defines. Returns what the script returned, or None without node.
    fn run_in_node(name: &str, script: &str, setup: &str) -> Option<String> {
        if !node_is_installed() {
            return None;
        }
        let program = format!(
            "const run = async function (page, ref, browse) {{ {script} }};\n{setup}\n\
             run(page, ref, browse).then((r) => console.log(r), (e) => console.log('THROWN ' + e));"
        );
        let path = temp_path(name, "js");
        std::fs::write(&path, program).unwrap();
        let result = std::process::Command::new("node").arg(&path).output();
        std::fs::remove_file(&path).unwrap();
        let result = result.unwrap();
        assert!(result.status.success(), "{name}: {}", String::from_utf8_lossy(&result.stderr));
        Some(String::from_utf8(result.stdout).unwrap().trim().to_owned())
    }

    mod scrubbing {
        use super::*;

        const LONG: &str = "correct-horse-battery";

        fn scrubbed_body(step: Step) -> Value {
            json!({ "error": "fill_failed", "step": step.as_str() })
        }

        fn is_scrubbed(kind: FieldKind) -> bool {
            let values = Values::new().with(kind, Some("tango-Zulu-77"));
            let reply = scrub(Reply::ok(json!({ "note": "tango-Zulu-77" })), &values, Step::Result);
            reply.body == scrubbed_body(Step::Result)
        }

        #[test]
        fn finds_the_full_secret() {
            assert!(holds_secret(&format!("x {LONG} y"), LONG));
        }

        #[test]
        fn finds_an_eight_character_part_of_a_long_secret() {
            assert!(holds_secret("...horse-ba...", LONG));
        }

        #[test]
        fn ignores_a_seven_character_part_of_a_long_secret() {
            assert!(!holds_secret("...horse-b...", LONG));
        }

        #[test]
        fn does_not_check_secrets_shorter_than_four_characters() {
            assert!(!holds_secret("123 and 123", "123"));
            assert!(!holds_secret("anything", ""));
        }

        #[test]
        fn checks_secrets_of_four_to_eight_characters_whole() {
            assert!(holds_secret("pin abcd.", "abcd"));
            assert!(!holds_secret("pin abc.", "abcd"));
            assert!(holds_secret("pin abcdefgh.", "abcdefgh"));
            assert!(!holds_secret("pin abcdefg.", "abcdefgh"));
        }

        #[test]
        fn counts_characters_not_bytes() {
            assert!(holds_secret("x pässwörd x", "pässwörd"));
            assert!(!holds_secret("x pässwör x", "pässwörd"));
        }

        #[test]
        fn finds_a_secret_in_a_nested_array() {
            let value = json!({ "a": [1, null, ["ok", { "b": [format!("see {LONG}")] }]] });
            assert!(value_holds_secret(&value, &[LONG]));
        }

        #[test]
        fn finds_a_secret_in_an_object_key() {
            assert!(value_holds_secret(&json!({ LONG: true }), &[LONG]));
        }

        #[test]
        fn ignores_numbers_booleans_and_clean_text() {
            let value = json!({ "a": 1234567890, "b": true, "c": null, "d": ["clean"] });
            assert!(!value_holds_secret(&value, &[LONG, "12345678"]));
        }

        #[test]
        fn scrubs_the_kinds_that_are_secret() {
            for kind in [
                FieldKind::Password,
                FieldKind::Totp,
                FieldKind::Number,
                FieldKind::Code,
                FieldKind::OldPassword,
                FieldKind::NewPassword,
                FieldKind::ConfirmPassword,
            ] {
                assert!(is_scrubbed(kind), "{} should be scrubbed", kind.as_str());
            }
        }

        #[test]
        fn keeps_the_kinds_that_are_not_secret() {
            for kind in [
                FieldKind::Username,
                FieldKind::CardholderName,
                FieldKind::ExpMonth,
                FieldKind::ExpYear,
                FieldKind::Exp,
            ] {
                assert!(!is_scrubbed(kind), "{} should not be scrubbed", kind.as_str());
            }
        }

        #[test]
        fn a_clean_reply_passes_unchanged() {
            let values = Values::new().with(FieldKind::Password, Some(LONG));
            let reply = scrub(Reply::ok(json!({ "status": "filled" })), &values, Step::Result);
            assert_eq!((reply.status, reply.body), (StatusCode::OK, json!({ "status": "filled" })));
        }

        #[test]
        fn a_scrubbed_reply_is_only_the_fixed_failure() {
            let values = Values::new().with(FieldKind::Password, Some(LONG));
            let failure = Failure {
                code: Code::ValueTooLong,
                step: Step::Fill,
                field: Some(FieldKind::Password),
                reference: Some("e7".to_owned()),
                filled: vec![FieldKind::Username],
                frame: None,
            };
            let outcome = Err(failure);
            let reply = reply(&outcome, &values, json!({ "username": format!("bob {LONG}") }));
            assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(reply.body, scrubbed_body(Step::Fill));
        }

        #[test]
        fn a_scrubbed_reply_names_the_step_of_the_failure() {
            let values = Values::new().with(FieldKind::Password, Some(LONG));
            let outcome = Err(Failure::at(Code::SubmitFailed, Step::Submit, None, LONG));
            assert_eq!(reply(&outcome, &values, json!({})).body, scrubbed_body(Step::Submit));
        }

        #[test]
        fn a_secret_in_the_ref_scrubs_the_failure() {
            let values = Values::new().with(FieldKind::Password, Some(LONG));
            let outcome = Err(Failure::at(Code::FieldHidden, Step::Check, Some(FieldKind::Username), LONG));
            let reply = reply(&outcome, &values, json!({}));
            assert_eq!(reply.body, scrubbed_body(Step::Check));
        }

        #[test]
        fn a_success_keeps_its_status_and_adds_the_extra_fields() {
            let outcome = Ok(Filled {
                fields: vec![FieldKind::Username],
                submitted: false,
                page: "https://github.com".to_owned(),
            });
            let extra = json!({ "status": "hacked", "page": "https://evil.example", "username": "bob" });
            let reply = reply(&outcome, &Values::new(), extra);
            assert_eq!(reply.status, StatusCode::OK);
            assert_eq!(
                reply.body,
                json!({
                    "status": "filled",
                    "filled": ["username"],
                    "submitted": false,
                    "page": "https://github.com",
                    "username": "bob",
                })
            );
        }

        #[test]
        fn a_failure_keeps_its_own_fields_over_the_extra_fields() {
            let outcome = Err(Failure::new(Code::FieldHidden, Step::Check));
            let reply = reply(&outcome, &Values::new(), json!({ "error": "x", "username": "bob" }));
            assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(reply.body["error"], "field_hidden");
            assert_eq!(reply.body["username"], "bob");
        }

        #[test]
        fn a_secret_in_the_extra_fields_scrubs_a_success() {
            let values = Values::new().with(FieldKind::Password, Some(LONG));
            let outcome = Ok(Filled {
                fields: vec![FieldKind::Password],
                submitted: true,
                page: "https://github.com".to_owned(),
            });
            let reply = reply(&outcome, &values, json!({ "hint": LONG }));
            assert_eq!(reply.body, scrubbed_body(Step::Result));
        }

        #[test]
        fn the_filled_body_says_if_the_form_was_submitted() {
            let filled =
                Filled { fields: vec![FieldKind::Password], submitted: true, page: "https://a.example".to_owned() };
            assert_eq!(
                filled.body(),
                json!({ "status": "filled", "filled": ["password"], "submitted": true, "page": "https://a.example" })
            );
        }
    }

    mod scripts {
        use super::*;

        fn encoded(value: &str) -> String {
            serde_json::to_string(value).unwrap().replace('\u{2028}', "\\u2028").replace('\u{2029}', "\\u2029")
        }

        fn assert_encoded_safely(script: &str, value: &str) {
            assert!(script.contains(&encoded(value)), "the script should hold the JSON string literal");
            assert!(!script.contains(['\u{2028}', '\u{2029}']), "the script holds a raw line separator");
        }

        fn assert_never_throws(script: &str, marker: &str) {
            assert!(script.lines().any(|line| line == "try {"), "no top-level try");
            let (_, after_catch) = script.rsplit_once("} catch (e) {").expect("a top-level catch");
            assert!(
                after_catch.contains(&format!("return {} + JSON.stringify(", encoded(marker))),
                "the catch path has no result"
            );
        }

        fn fill_plan_script(top: &str, allowed: &[&str], plan: &[Planned], submit: Option<&str>) -> String {
            let allowed: Vec<String> = allowed.iter().map(|origin| (*origin).to_owned()).collect();
            fill_script(&Origins { top, allowed: &allowed, own_chain: false }, None, "mark1", plan, submit, TEST_MARKER)
        }

        #[test]
        fn js_literal_escapes_the_line_separators() {
            let literal = js_literal(&json!("a\u{2028}b\u{2029}c"));
            assert_eq!(literal, r#""a\u2028b\u2029c""#);
        }

        #[test]
        fn js_literal_round_trips_nasty_strings() {
            let literal = js_literal(&json!(NASTY));
            assert_eq!(serde_json::from_str::<String>(&literal).unwrap(), NASTY);
        }

        #[test]
        fn the_fill_script_holds_the_value_only_as_a_json_string() {
            let script =
                fill_plan_script("https://github.com", &[], &[planned(FieldKind::Password, "e1", NASTY)], None);
            assert_encoded_safely(&script, NASTY);
            assert_eq!(script.matches(&encoded(NASTY)).count(), 1);
            assert!(!script.contains(r#""; alert(1); ""#));
        }

        #[test]
        fn a_value_that_closes_the_string_stays_inside_it() {
            let value = r#""; alert(1); ""#;
            let script =
                fill_plan_script("https://github.com", &[], &[planned(FieldKind::Password, "e1", value)], None);
            assert_encoded_safely(&script, value);
            assert!(!script.contains(value));
        }

        #[test]
        fn the_fill_script_escapes_the_top_origin_the_allowed_origins_the_mark_and_the_submit_ref() {
            let plan = [planned(FieldKind::Password, "e1", "pw")];
            let allowed = [NASTY.to_owned()];
            let script = fill_script(
                &Origins { top: NASTY, allowed: &allowed, own_chain: false },
                Some(NASTY),
                NASTY,
                &plan,
                Some(NASTY),
                TEST_MARKER,
            );
            assert_encoded_safely(&script, NASTY);
            assert_eq!(script.matches(&encoded(NASTY)).count(), 5);
        }

        #[test]
        fn the_fill_script_holds_the_options_of_a_list() {
            let mut plan = planned(FieldKind::ExpMonth, "e1", "5");
            plan.options = options(FieldKind::ExpMonth, "5");
            let script = fill_plan_script("https://github.com", &[], &[plan], None);
            assert!(script.contains(r#""options":["05","5"]"#));
        }

        #[test]
        fn the_fill_script_has_no_submit_without_a_ref() {
            let plan = [planned(FieldKind::Password, "e1", "pw")];
            assert!(fill_plan_script("https://github.com", &[], &plan, None).contains("const submit = null;"));
            assert!(fill_plan_script("https://github.com", &[], &plan, Some("b1")).contains(r#"const submit = "b1";"#));
        }

        #[test]
        fn the_check_script_holds_only_the_refs() {
            let script = check_script(&["e1", "f2"], Some("b3"), TEST_MARKER);
            assert!(script.contains(r#"const refs = ["e1","f2"];"#));
            assert!(script.contains(r#"const submit = "b3";"#));
            assert!(!script.contains(".fill(") && !script.contains(".value") && !script.contains(SET));
        }

        #[test]
        fn the_check_script_has_no_submit_without_a_ref() {
            assert!(check_script(&["e1"], None, TEST_MARKER).contains("const submit = null;"));
        }

        #[test]
        fn the_check_script_escapes_the_refs_and_the_submit_ref() {
            let script = check_script(&[NASTY], Some(NASTY), TEST_MARKER);
            assert_encoded_safely(&script, NASTY);
            assert_eq!(script.matches(&encoded(NASTY)).count(), 2);
        }

        #[test]
        fn both_scripts_catch_every_error_and_return_the_marker() {
            let plan = [planned(FieldKind::Password, "e1", "pw")];
            let end = format!("return {} + JSON.stringify(", encoded(TEST_MARKER));
            let check = check_script(&["e1"], None, TEST_MARKER);
            let fill = fill_plan_script("https://github.com", &[], &plan, None);
            assert_never_throws(&check, TEST_MARKER);
            assert_never_throws(&fill, TEST_MARKER);
            assert!(check.trim_end().ends_with("}") && fill.trim_end().ends_with("JSON.stringify(out);"));
            assert!(fill.contains(&end));
        }

        #[test]
        fn the_check_script_is_valid_javascript() {
            assert_valid_javascript("check", &check_script(&["e1", NASTY], Some(NASTY), TEST_MARKER));
        }

        #[test]
        fn the_fill_script_is_valid_javascript() {
            let mut list = planned(FieldKind::ExpMonth, "e2", "5");
            list.options = options(FieldKind::ExpMonth, "5");
            let plan = [planned(FieldKind::Password, "e1", NASTY), list];
            assert_valid_javascript(
                "fill",
                &fill_plan_script(NASTY, &[NASTY, "https://a.example"], &plan, Some(NASTY)),
            );
        }

        const NO_PAGE: &str = r#"
            const page = { url() { throw new Error("no page"); }, locator() { throw new Error("no page"); } };
            const ref = () => { throw new Error("text with a secret"); };
            const browse = { tabs() { throw new Error("no tabs"); } };
        "#;

        fn parse_check(text: Option<String>) -> Option<CheckResult> {
            Some(script_result(&output(false, &text?), Step::Check, &[], TEST_MARKER).expect("a check result"))
        }

        #[test]
        fn the_check_script_returns_a_result_when_every_call_throws() {
            let script = check_script(&["e1"], Some("b1"), TEST_MARKER);
            let Some(result) = parse_check(run_in_node("check-throws", &script, NO_PAGE)) else { return };
            assert_eq!(result.top, "");
            assert_eq!(result.read_only, None);
            assert!(matches!(&result.fields[..], [Probed::Failed { code }] if code == "fill_failed"));
            assert!(matches!(&result.submit, Some(Probed::Failed { code }) if code == "fill_failed"));
        }

        #[test]
        fn the_check_script_sorts_browse_errors_into_codes() {
            let setup = r#"
                const messages = { e1: "Unknown snapshot ref e1", e2: "ref e2 is stale", e3: "Element has navigated or detached",
                  e4: "Element is hidden", e5: "Tab is read-only", e6: "boom hunter2-hunter2" };
                const page = { url: () => "https://github.com/login" };
                const ref = (r) => ({ evaluate: async () => { throw new Error(messages[r]); } });
                const browse = { tabs: async () => ({ tabs: [] }) };
            "#;
            let script = check_script(&["e1", "e2", "e3", "e4", "e5", "e6"], None, TEST_MARKER);
            let Some(result) = parse_check(run_in_node("check-codes", &script, setup)) else { return };
            let codes: Vec<&str> = result
                .fields
                .iter()
                .map(|probed| match probed {
                    Probed::Failed { code } => code.as_str(),
                    Probed::Info(_) => "info",
                })
                .collect();
            let expected = ["ref_not_found", "ref_stale", "ref_stale", "field_hidden", "tab_read_only", "fill_failed"];
            assert_eq!(codes, expected);
            assert_eq!(result.top, "https://github.com");
        }

        #[test]
        fn the_check_script_does_not_call_browse_tools() {
            // browse 0.5 refuses them in `execute`: "This tool runs only inside the browse relay".
            assert!(!check_script(&["e1"], Some("b1"), TEST_MARKER).contains("browse."));
        }

        const FILL_PAGE: &str = r#"
            const page = {
              url: () => "https://github.com/login",
              locator: (selector) => String(selector).startsWith("[data-agent-vault")
                ? { count: async () => 2, nth: () => ({ evaluate: async () => true }), all: async () => [] }
                : { count: async () => 0, all: async () => [] },
            };
            const ref = (r) => {
              if ((results.missing || []).includes(r)) throw new Error("Unknown snapshot ref " + r);
              return {
                evaluate: async (fn) => results[r] ?? (String(fn).includes("not_a_button") ? "ok" : "filled"),
                click: async () => { if (results.click) throw new Error("click failed"); },
              };
            };
            const browse = {};
        "#;

        fn run_fill(name: &str, results: &str, page: &str, submit: Option<&str>) -> Option<FillResult> {
            let plan = [planned(FieldKind::Username, "e1", "bob"), planned(FieldKind::Password, "e2", "pw-123456")];
            let script = fill_plan_script("https://github.com", &["https://github.com"], &plan, submit);
            let setup = format!("const results = {results};\n{FILL_PAGE}\n{page}");
            let text = run_in_node(name, &script, &setup)?;
            Some(script_result(&output(false, &text), Step::Fill, &[], TEST_MARKER).expect("a fill result"))
        }

        #[test]
        fn the_fill_script_fills_each_field_in_order() {
            let Some(result) = run_fill("fill-ok", "{}", "", None) else { return };
            assert_eq!(
                (result.filled, result.submitted, result.error),
                (vec![FieldKind::Username, FieldKind::Password], false, None)
            );
        }

        #[test]
        fn the_fill_script_clicks_the_submit_button_after_the_fields() {
            let Some(result) = run_fill("fill-submit", "{}", "", Some("b1")) else { return };
            assert_eq!(result.filled.len(), 2);
            assert!(result.submitted && result.error.is_none());
        }

        #[test]
        fn the_fill_script_stops_at_the_first_code_that_the_page_returns() {
            let Some(result) = run_fill("fill-stop", r#"{ e2: "field_hidden" }"#, "", Some("b1")) else { return };
            assert_eq!(
                (result.error.as_deref(), result.step.as_deref(), result.index),
                (Some("field_hidden"), Some("fill"), Some(1))
            );
            assert!(!result.submitted);
            assert!(result.filled.is_empty(), "the filled fields should be cleared");
        }

        #[test]
        fn the_fill_script_stops_when_the_top_page_changes() {
            let page = r#"page.url = () => "https://evil.example/login";"#;
            let Some(result) = run_fill("fill-moved", "{}", page, None) else { return };
            assert_eq!(
                (result.error.as_deref(), result.step.as_deref(), result.index),
                (Some("page_changed"), Some("check"), Some(0))
            );
        }

        #[test]
        fn the_fill_script_does_not_click_a_button_that_the_page_refuses() {
            let Some(result) = run_fill("fill-button", r#"{ b1: "not_a_button" }"#, "", Some("b1")) else { return };
            assert_eq!(
                (result.error.as_deref(), result.step.as_deref(), result.index),
                (Some("not_a_button"), Some("submit"), None)
            );
            assert!(!result.submitted && result.filled.is_empty());
        }

        #[test]
        fn the_fill_script_reports_a_click_that_fails() {
            let Some(result) = run_fill("fill-click", "{ click: true }", "", Some("b1")) else { return };
            assert_eq!((result.error.as_deref(), result.step.as_deref()), (Some("submit_failed"), Some("submit")));
            assert!(!result.submitted);
        }

        #[test]
        fn the_fill_script_returns_a_result_when_every_call_throws() {
            let plan = [planned(FieldKind::Password, "e1", "pw-123456")];
            let script = fill_plan_script("https://github.com", &["https://github.com"], &plan, Some("b1"));
            // The ref is found, so the value may be in the field before the task throws.
            let setup = r#"
                const page = { url: () => "https://github.com/login", locator() { throw new Error("no page"); } };
                const ref = () => ({ evaluate: async () => { throw new Error("text with a secret"); } });
                const browse = { tabs() { throw new Error("no tabs"); } };
            "#;
            let Some(text) = run_in_node("fill-throws", &script, setup) else { return };
            let result: FillResult =
                script_result(&output(false, &text), Step::Fill, &[], TEST_MARKER).expect("a fill result");
            assert_eq!(
                (result.error.as_deref(), result.step.as_deref(), result.index),
                (Some("fill_failed"), Some("verify"), Some(0))
            );
            assert!(!text.contains("secret"));
        }
    }

    mod results {
        use super::*;

        #[test]
        fn maps_a_tab_that_is_not_a_browse_tab() {
            let failure = failure_code("Tab 98 isn't a browse tab: it was not opened by browse.");
            assert_eq!(failure, Failure::new(Code::TabNotFound, Step::Check));
        }

        #[test]
        fn maps_an_unknown_tab_id() {
            let failure = failure_code("No tab has the id `x`. Use tabs to list them.");
            assert_eq!(failure.code, Code::TabNotFound);
        }

        fn tab_list() -> Value {
            json!({ "tabs": [
                { "tab": 1484293862, "url": "https://example.com/", "lent": false, "browser": "chrome-x570" },
                { "tab": 1562163052, "id": "okta-login", "readOnly": true, "browser": "chromium-omarchy" },
                { "tab": 753111222, "lent": true, "readOnly": false, "browser": "chrome-desktop-k54bib4" },
            ] })
        }

        #[test]
        fn reads_the_read_only_flag_from_the_tab_list() {
            assert_eq!(listed_read_only(&tab_list(), &Tab::Id(1484293862)), Some(false));
            assert_eq!(listed_read_only(&tab_list(), &Tab::Id(1562163052)), Some(true));
            assert_eq!(listed_read_only(&tab_list(), &Tab::Id(753111222)), Some(false));
        }

        #[test]
        fn finds_a_tab_by_its_name_or_by_a_string_of_digits() {
            assert_eq!(listed_read_only(&tab_list(), &Tab::Name("okta-login".into())), Some(true));
            assert_eq!(listed_read_only(&tab_list(), &Tab::Name("1484293862".into())), Some(false));
        }

        #[test]
        fn a_tab_that_is_not_in_the_list_has_no_flag() {
            assert_eq!(listed_read_only(&tab_list(), &Tab::Id(3)), None);
            assert_eq!(listed_read_only(&tab_list(), &Tab::Name("other".into())), None);
            assert_eq!(listed_read_only(&json!({ "error": "x" }), &Tab::Id(1484293862)), None);
        }

        #[test]
        fn maps_no_browser_connected() {
            assert_eq!(failure_code("No browser is connected.").code, Code::BrowseUnavailable);
            assert_eq!(failure_code("The extension is not connected").code, Code::BrowseUnavailable);
        }

        #[test]
        fn maps_other_errors_to_a_fixed_failure_without_the_text() {
            let failure = failure_code("locator.fill: Timeout while typing hunter2-hunter2");
            assert_eq!(failure, Failure::new(Code::FillFailed, Step::Check));
            assert!(!failure.body().to_string().contains("hunter2"));
        }

        #[test]
        fn an_error_output_fails_even_when_it_holds_a_result_line() {
            let failure = failure_code(&format!("{TEST_MARKER}{{\"filled\":[]}}"));
            assert_eq!(failure.code, Code::FillFailed);
        }

        #[test]
        fn a_result_without_the_marker_line_fails() {
            let result = script_result::<FillResult>(
                &output(false, "{\"filled\":[]}\nconsole: hi"),
                Step::Fill,
                &[],
                TEST_MARKER,
            );
            assert_eq!(result.expect_err("no marker"), Failure::new(Code::FillFailed, Step::Fill));
        }

        #[test]
        fn a_result_with_bad_json_fails() {
            let result = script_result::<FillResult>(
                &output(false, &format!("{TEST_MARKER}{{nope")),
                Step::Fill,
                &[],
                TEST_MARKER,
            );
            assert_eq!(result.expect_err("bad JSON").code, Code::FillFailed);
        }

        #[test]
        fn reads_the_result_after_other_lines() {
            let text =
                format!("tab: 12\nconsole.log: hello\n  {TEST_MARKER}{{\"filled\":[\"username\"],\"error\":null}}\n");
            let result =
                script_result::<FillResult>(&output(false, &text), Step::Fill, &[], TEST_MARKER).expect("a result");
            assert_eq!(result.filled, vec![FieldKind::Username]);
            assert_eq!((result.error, result.submitted), (None, false));
        }

        #[test]
        fn a_text_that_holds_a_secret_is_not_read() {
            let text = format!("{TEST_MARKER}{{\"filled\":[],\"note\":\"my-secret-pw\"}}");
            let result = script_result::<FillResult>(&output(false, &text), Step::Fill, &["my-secret-pw"], TEST_MARKER);
            assert_eq!(result.expect_err("scrubbed"), Failure::new(Code::FillFailed, Step::Fill));
        }

        #[test]
        fn a_raw_result_that_holds_a_secret_is_not_read() {
            let output = Output {
                is_error: false,
                text: format!("{TEST_MARKER}{{\"filled\":[]}}"),
                raw: "log: my-secret-pw".to_owned(),
            };
            let result = script_result::<FillResult>(&output, Step::Verify, &["my-secret-pw"], TEST_MARKER);
            assert_eq!(result.expect_err("scrubbed"), Failure::new(Code::FillFailed, Step::Verify));
        }

        #[test]
        fn the_scrub_runs_before_the_error_classification() {
            let tab_error = "No tab has the id x my-secret-pw";
            let result = script_result::<Value>(&output(true, tab_error), Step::Check, &["my-secret-pw"], TEST_MARKER);
            assert_eq!(result.expect_err("scrubbed").code, Code::FillFailed);
            let raw_only =
                Output { is_error: true, text: "No browser is connected".to_owned(), raw: "my-secret-pw".to_owned() };
            let result = script_result::<Value>(&raw_only, Step::Check, &["my-secret-pw"], TEST_MARKER);
            assert_eq!(result.expect_err("scrubbed").code, Code::FillFailed);
        }

        #[test]
        fn a_clean_error_is_still_classified_when_there_are_secrets() {
            let result = script_result::<Value>(
                &output(true, "No browser is connected"),
                Step::Check,
                &["my-secret-pw"],
                TEST_MARKER,
            );
            assert_eq!(result.expect_err("failed").code, Code::BrowseUnavailable);
        }

        #[test]
        fn fill_outcome_without_an_error_keeps_the_filled_fields() {
            let result =
                FillResult { filled: vec![FieldKind::Username], submitted: true, error: None, index: None, step: None };
            let outcome = fill_outcome(result, &target(&[(FieldKind::Username, "e1")]));
            assert_eq!(outcome.expect("filled"), (vec![FieldKind::Username], true));
        }

        #[test]
        fn fill_outcome_names_the_field_by_index_in_kind_order() {
            let refs = [(FieldKind::Password, "e2"), (FieldKind::Username, "e1")];
            let result = FillResult {
                filled: vec![FieldKind::Username],
                submitted: false,
                error: Some("field_hidden".to_owned()),
                index: Some(1),
                step: Some("fill".to_owned()),
            };
            let failure = fill_outcome(result, &target(&refs)).expect_err("failed");
            assert_eq!(
                failure,
                Failure {
                    code: Code::FieldHidden,
                    step: Step::Fill,
                    field: Some(FieldKind::Password),
                    reference: Some("e2".to_owned()),
                    filled: vec![FieldKind::Username],
                    frame: None,
                }
            );
        }

        #[test]
        fn fill_outcome_names_the_submit_ref_for_a_submit_failure() {
            let target = Target { submit: Some("b9".to_owned()), ..target(&[(FieldKind::Username, "e1")]) };
            let result = FillResult {
                filled: vec![FieldKind::Username],
                submitted: false,
                error: Some("not_a_button".to_owned()),
                index: None,
                step: Some("submit".to_owned()),
            };
            let failure = fill_outcome(result, &target).expect_err("failed");
            assert_eq!(
                failure,
                Failure {
                    code: Code::NotAButton,
                    step: Step::Submit,
                    field: None,
                    reference: Some("b9".to_owned()),
                    filled: vec![FieldKind::Username],
                    frame: None,
                }
            );
        }

        #[test]
        fn fill_outcome_names_no_ref_for_a_failure_outside_the_fields_and_the_submit() {
            let target = Target { submit: Some("b9".to_owned()), ..target(&[(FieldKind::Username, "e1")]) };
            let result = FillResult {
                filled: vec![],
                submitted: false,
                error: Some("page_changed".to_owned()),
                index: None,
                step: Some("verify".to_owned()),
            };
            let failure = fill_outcome(result, &target).expect_err("failed");
            assert_eq!(failure, Failure::new(Code::PageChanged, Step::Verify));
        }

        #[test]
        fn fill_outcome_turns_an_unknown_code_into_fill_failed() {
            let result = FillResult {
                filled: vec![],
                submitted: false,
                error: Some("secret text from the page".to_owned()),
                index: Some(0),
                step: Some("verify".to_owned()),
            };
            let failure = fill_outcome(result, &target(&[(FieldKind::Username, "e1")])).expect_err("failed");
            assert_eq!((failure.code, failure.step), (Code::FillFailed, Step::Verify));
        }

        #[test]
        fn fill_outcome_without_a_valid_index_names_no_field() {
            let result = FillResult {
                filled: vec![],
                submitted: false,
                error: Some("page_changed".to_owned()),
                index: Some(5),
                step: None,
            };
            let failure = fill_outcome(result, &target(&[(FieldKind::Username, "e1")])).expect_err("failed");
            assert_eq!((failure.field, failure.reference, failure.step), (None, None, Step::Result));
        }

        #[test]
        fn every_code_parses_back_from_its_name() {
            for code in Code::ALL {
                assert_eq!(Code::parse(code.as_str()), code);
            }
            assert_eq!(Code::parse("nonsense"), Code::FillFailed);
        }

        #[test]
        fn every_code_name_is_unique_and_has_a_hint() {
            let mut names: Vec<&str> = Code::ALL.iter().map(|code| code.as_str()).collect();
            names.sort();
            names.dedup();
            assert_eq!(names.len(), Code::ALL.len());
            assert!(Code::ALL.iter().all(|code| !code.hint().is_empty()));
        }

        #[test]
        fn every_step_parses_back_from_its_name() {
            for step in [Step::Check, Step::Fill, Step::Verify, Step::Submit, Step::Result] {
                assert_eq!(Step::parse(step.as_str()), step);
            }
            assert_eq!(Step::parse("whatever"), Step::Result);
        }

        #[test]
        fn failure_body_has_every_field() {
            let failure = Failure {
                code: Code::ValueTooLong,
                step: Step::Check,
                field: Some(FieldKind::NewPassword),
                reference: Some("e4".to_owned()),
                filled: vec![FieldKind::Username, FieldKind::Password],
                frame: None,
            };
            assert_eq!(
                failure.body(),
                json!({
                    "error": "value_too_long",
                    "step": "check",
                    "hint": Code::ValueTooLong.hint(),
                    "field": "new_password",
                    "ref": "e4",
                    "filled": ["username", "password"],
                })
            );
        }

        #[test]
        fn failure_body_leaves_out_the_empty_fields() {
            let body = Failure::new(Code::PageChanged, Step::Verify).body();
            assert_eq!(body, json!({ "error": "page_changed", "step": "verify", "hint": Code::PageChanged.hint() }));
        }

        #[test]
        fn failure_body_has_a_ref_without_a_field_for_the_submit_button() {
            let body = Failure::at(Code::NotAButton, Step::Check, None, "b1").body();
            assert_eq!(body["ref"], "b1");
            assert!(body.get("field").is_none());
        }

        #[test]
        fn failure_reply_uses_the_status_of_the_code() {
            let status = |code| Failure::new(code, Step::Check).reply().status;
            assert_eq!(status(Code::BrowseUnavailable), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(status(Code::BrowseUnsafe), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(status(Code::TabNotFound), StatusCode::NOT_FOUND);
            assert_eq!(status(Code::RefNotFound), StatusCode::NOT_FOUND);
            assert_eq!(status(Code::OriginMismatch), StatusCode::FORBIDDEN);
            assert_eq!(status(Code::TabReadOnly), StatusCode::FORBIDDEN);
            assert_eq!(status(Code::FieldHidden), StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(status(Code::SubmitFailed), StatusCode::UNPROCESSABLE_ENTITY);
        }
    }

    mod origins {
        use super::*;

        fn allows(rule: &Rule, frame: &str) -> bool {
            rule.allows_frame("https://github.com", frame)
        }

        fn shop_allows(frame: &str) -> bool {
            card_rule().allows_frame("https://shop.example", frame)
        }

        #[test]
        fn a_domain_match_covers_the_host_and_its_subdomains() {
            let rule = login_rule_for("github.com", Some(UriMatchType::Domain));
            assert!(allows(&rule, "https://github.com"));
            assert!(allows(&rule, "https://gist.github.com"));
        }

        #[test]
        fn a_domain_match_does_not_cover_look_alike_hosts() {
            let rule = login_rule_for("github.com", Some(UriMatchType::Domain));
            assert!(!allows(&rule, "https://evilgithub.com"));
            assert!(!allows(&rule, "https://github.com.evil.com"));
        }

        #[test]
        fn a_saved_https_website_does_not_cover_http() {
            assert!(!allows(&login_rule_for("https://github.com", None), "http://github.com"));
            assert!(!allows(&login_rule(), "http://github.com"));
        }

        #[test]
        fn an_opaque_origin_is_never_allowed() {
            assert!(!allows(&login_rule(), "null"));
            assert!(!login_rule().allows_top("null"));
        }

        #[test]
        fn a_frame_must_be_an_origin_not_a_url() {
            assert!(!allows(&login_rule(), "https://github.com/login"));
        }
        #[test]
        fn the_top_page_is_checked_as_a_whole_url() {
            assert!(login_rule().allows_top("https://github.com/login?return_to=%2F"));
            let exact = login_rule_for("https://github.com/login", Some(UriMatchType::Exact));
            assert!(exact.allows_top("https://github.com/login"));
            assert!(!exact.allows_top("https://github.com/settings"));
            assert!(!exact.allows_top("https://github.com"));
            let prefix = login_rule_for("https://github.com/session", Some(UriMatchType::StartsWith));
            assert!(prefix.allows_top("https://github.com/session/new"));
            assert!(!prefix.allows_top("https://github.com/login"));
        }

        #[test]
        fn a_subframe_falls_back_to_the_origin_of_an_exact_or_starts_with_website() {
            for match_type in [UriMatchType::Exact, UriMatchType::StartsWith] {
                let rule = login_rule_for("https://github.com/login", Some(match_type));
                assert!(allows(&rule, "https://github.com"));
                assert!(!allows(&rule, "http://github.com"));
                assert!(!allows(&rule, "https://github.com:8443"));
                assert!(!allows(&rule, "https://gist.github.com"));
            }
        }

        #[test]
        fn only_exact_and_starts_with_websites_need_the_whole_url() {
            assert!(!login_rule().needs_url());
            assert!(!card_rule().needs_url());
            assert!(login_rule_for("https://github.com/login", Some(UriMatchType::Exact)).needs_url());
            assert!(login_rule_for("https://github.com/login", Some(UriMatchType::StartsWith)).needs_url());
        }

        #[test]
        fn a_host_match_with_a_port_needs_that_port() {
            let rule = login_rule_for("https://example.com:8443", Some(UriMatchType::Host));
            assert!(allows(&rule, "https://example.com:8443"));
            assert!(!allows(&rule, "https://example.com"));
            assert!(!allows(&rule, "https://example.com:9000"));
            assert!(!allows(&rule, "https://sub.example.com:8443"));
        }

        #[test]
        fn a_host_match_without_a_port_covers_any_port_of_the_host() {
            let rule = login_rule_for("https://example.com", Some(UriMatchType::Host));
            assert!(allows(&rule, "https://example.com"));
            assert!(!allows(&rule, "https://sub.example.com"));
        }

        #[test]
        fn a_saved_http_website_covers_an_http_frame() {
            let rule = login_rule_for("http://localhost:3000", Some(UriMatchType::Host));
            assert!(allows(&rule, "http://localhost:3000"));
            assert!(!allows(&rule, "http://localhost:4000"));
        }

        #[test]
        fn an_exact_match_needs_the_same_origin() {
            let rule = login_rule_for("https://github.com", Some(UriMatchType::Exact));
            assert!(allows(&rule, "https://github.com"));
            assert!(!allows(&rule, "https://gist.github.com"));
            assert!(!allows(&rule, "https://github.com:8443"));
            let with_path = login_rule_for("https://github.com/login", Some(UriMatchType::Exact));
            assert!(allows(&with_path, "https://github.com"));
            assert!(!allows(&with_path, "http://github.com"));
        }

        #[test]
        fn a_starts_with_match_needs_the_saved_origin_as_a_prefix() {
            let rule = login_rule_for("https://github.com", Some(UriMatchType::StartsWith));
            assert!(allows(&rule, "https://github.com"));
            assert!(!allows(&rule, "https://github.com.evil.com"));
            assert!(!allows(&rule, "https://gist.github.com"));
        }

        #[test]
        fn never_and_regular_expression_matches_cover_nothing() {
            for match_type in [UriMatchType::Never, UriMatchType::RegularExpression] {
                let rule = login_rule_for("https://github.com", Some(match_type));
                assert!(!allows(&rule, "https://github.com"));
                assert!(!rule.allows_top("https://github.com"));
            }
        }

        #[test]
        fn a_saved_app_uri_covers_nothing() {
            let rule = login_rule_for("androidapp://com.github.android", None);
            assert!(!allows(&rule, "https://github.com"));
        }

        #[test]
        fn a_login_rule_covers_a_frame_with_any_of_its_websites() {
            let rule = Rule::Login {
                site: site_of("github.com"),
                websites: vec![website("example.com", None), website("github.com", None)],
            };
            assert!(allows(&rule, "https://github.com"));
            let none = Rule::Login { site: site_of("github.com"), websites: vec![] };
            assert!(!allows(&none, "https://github.com"));
        }

        #[test]
        fn a_login_rule_checks_the_top_page_by_the_site_and_the_websites() {
            assert!(login_rule().allows_top("https://github.com"));
            assert!(!login_rule().allows_top("https://gist.github.com"));
            assert!(!login_rule().allows_top("https://github.com.evil.com"));
        }

        #[test]
        fn a_login_rule_ignores_the_top_page_for_a_frame() {
            assert!(login_rule().allows_frame("https://elsewhere.example", "https://github.com"));
        }

        #[test]
        fn a_card_rule_needs_the_top_page_to_match_the_host() {
            let rule = card_rule();
            assert!(rule.allows_top("https://shop.example"));
            assert!(!rule.allows_top("https://other.example"));
            assert!(!rule.allows_top("https://shop.example.evil.com"));
            assert!(!rule.allows_top("https://sub.shop.example"));
            assert!(!rule.allows_top("http://shop.example"));
            assert!(!rule.allows_top("null"));
        }

        #[test]
        fn a_card_rule_allows_the_top_origin_as_a_frame() {
            assert!(shop_allows("https://shop.example"));
        }

        #[test]
        fn a_card_rule_allows_any_https_frame_before_the_approval() {
            assert!(shop_allows("https://js.stripe.com"));
            assert!(shop_allows("https://flex.cybersource.com"));
            assert!(shop_allows("https://pay.unknown-provider.example"));
        }

        #[test]
        fn a_card_rule_refuses_http_port_and_opaque_frames() {
            assert!(!shop_allows("http://js.stripe.com"));
            assert!(!shop_allows("https://js.stripe.com:444"));
            assert!(!shop_allows("https://js.stripe.com:443/"));
            assert!(!shop_allows("null"));
            assert!(!shop_allows("https://js.stripe.com/path"));
        }

        #[test]
        fn an_approved_card_rule_allows_only_the_shown_frames() {
            let rule = card_rule().approved(&["https://flex.cybersource.com".to_owned()]);
            assert!(rule.allows_frame("https://shop.example", "https://shop.example"));
            assert!(rule.allows_frame("https://shop.example", "https://flex.cybersource.com"));
            assert!(!rule.allows_frame("https://shop.example", "https://js.stripe.com"));
            let none = card_rule().approved(&[]);
            assert!(!none.allows_frame("https://shop.example", "https://js.stripe.com"));
        }

        #[test]
        fn approving_keeps_a_login_or_identity_rule_as_it_is() {
            let rule = login_rule().approved(&["https://evil.example".to_owned()]);
            assert!(!allows(&rule, "https://evil.example"));
            assert!(allows(&rule, "https://github.com"));
        }
        #[test]
        fn a_card_rule_refuses_an_http_frame_or_one_with_a_port() {
            assert!(!shop_allows("http://js.stripe.com"));
            assert!(!shop_allows("https://js.stripe.com:444"));
        }

        #[test]
        fn a_card_rule_refuses_an_opaque_frame() {
            assert!(!shop_allows("null"));
            assert!(!card_rule().allows_frame("null", "null"));
        }

        #[test]
        fn a_card_rule_for_an_http_site_allows_only_secure_payment_frames() {
            let rule = Rule::card(website("http://shop.example", Some(UriMatchType::Host)));
            assert!(rule.allows_top("http://shop.example"));
            assert!(rule.allows_frame("http://shop.example", "http://shop.example"));
            assert!(rule.allows_frame("http://shop.example", "https://js.stripe.com"));
            assert!(!rule.allows_frame("http://shop.example", "http://js.stripe.com"));
        }

        #[test]
        fn a_card_rule_for_an_https_site_refuses_an_http_top() {
            assert!(!card_rule().allows_top("http://shop.example"));
        }
    }

    mod fields {
        use super::*;

        fn password_value() -> Values {
            Values::new().with(FieldKind::Password, Some("pw-123456"))
        }

        fn password_input() -> FieldInfo {
            info("input", "password")
        }

        #[test]
        fn a_hidden_field_in_a_tab_that_draws_no_frames_is_page_not_rendering() {
            let hidden = FieldInfo { visible: false, ..text_input() };
            let stalled = CheckResult { rendering: Some(false), ..checked(vec![probed(hidden.clone())]) };
            let target = target(&[(FieldKind::Username, "e1")]);
            let failure = check_fields(&target, &login_rule(), &stalled, None, Length::Check).expect_err("failed");
            assert_eq!(failure.code, Code::PageNotRendering);
            let drawn = CheckResult { rendering: Some(true), ..checked(vec![probed(hidden.clone())]) };
            let failure = check_fields(&target, &login_rule(), &drawn, None, Length::Check).expect_err("failed");
            assert_eq!(failure.code, Code::FieldHidden);
            let unknown = checked(vec![probed(hidden)]);
            let failure = check_fields(&target, &login_rule(), &unknown, None, Length::Check).expect_err("failed");
            assert_eq!(failure.code, Code::FieldHidden);
        }

        #[test]
        fn a_hidden_error_from_browse_in_a_tab_that_draws_no_frames_is_page_not_rendering() {
            let stalled = CheckResult { rendering: Some(false), ..checked(vec![failed("field_hidden")]) };
            let failure =
                check_fields(&target(&[(FieldKind::Username, "e1")]), &login_rule(), &stalled, None, Length::Check)
                    .expect_err("failed");
            assert_eq!(failure.code, Code::PageNotRendering);
            let stale = CheckResult { rendering: Some(false), ..checked(vec![failed("ref_stale")]) };
            let failure =
                check_fields(&target(&[(FieldKind::Username, "e1")]), &login_rule(), &stale, None, Length::Check)
                    .expect_err("failed");
            assert_eq!(failure.code, Code::RefStale);
        }

        #[test]
        fn a_tab_that_is_read_only_is_refused() {
            let result = CheckResult { read_only: Some(true), ..checked(vec![probed(text_input())]) };
            let failure =
                check_fields(&target(&[(FieldKind::Username, "e1")]), &login_rule(), &result, None, Length::Check);
            assert_eq!(failure.expect_err("failed"), Failure::new(Code::TabReadOnly, Step::Check));
        }

        #[test]
        fn a_tab_that_browse_does_not_list_is_not_found() {
            let result = CheckResult { read_only: None, ..checked(vec![probed(text_input())]) };
            let failure =
                check_fields(&target(&[(FieldKind::Username, "e1")]), &login_rule(), &result, None, Length::Check);
            assert_eq!(failure.expect_err("failed"), Failure::new(Code::TabNotFound, Step::Check));
        }

        #[test]
        fn a_top_page_that_is_not_allowed_is_refused_without_naming_a_field() {
            let result = CheckResult { top: "https://evil.example".to_owned(), ..checked(vec![probed(text_input())]) };
            let failure =
                check_fields(&target(&[(FieldKind::Username, "e1")]), &login_rule(), &result, None, Length::Check);
            assert_eq!(failure.expect_err("failed"), Failure::new(Code::OriginMismatch, Step::Check));
        }

        #[test]
        fn a_stale_ref_is_reported_with_its_field() {
            let failure = check_one(FieldKind::Username, failed("ref_stale"), None).expect_err("failed");
            assert_eq!(failure, Failure::at(Code::RefStale, Step::Check, Some(FieldKind::Username), "e1"));
        }

        #[test]
        fn a_missing_ref_is_not_found() {
            let failure = check_one(FieldKind::Username, failed("ref_not_found"), None).expect_err("failed");
            assert_eq!(failure.code, Code::RefNotFound);
        }

        #[test]
        fn an_unknown_probe_code_becomes_fill_failed() {
            let failure = check_one(FieldKind::Username, failed("page text with a secret"), None).expect_err("failed");
            assert_eq!(failure.code, Code::FillFailed);
        }

        #[test]
        fn a_password_needs_a_password_input() {
            assert_eq!(check_code(FieldKind::Password, text_input(), None), Code::NotAPasswordField);
            assert_eq!(check_code(FieldKind::NewPassword, info("textarea", ""), None), Code::NotAPasswordField);
            assert!(check_one(FieldKind::Password, probed(password_input()), None).is_ok());
        }

        #[test]
        fn a_username_needs_a_text_like_input() {
            for input_type in ["text", "email", "tel"] {
                assert!(check_one(FieldKind::Username, probed(info("input", input_type)), None).is_ok());
            }
            assert_eq!(check_code(FieldKind::Username, info("textarea", ""), None), Code::NotATextField);
            assert_eq!(check_code(FieldKind::Username, info("select", ""), None), Code::NotATextField);
            assert_eq!(check_code(FieldKind::Username, password_input(), None), Code::NotATextField);
        }

        #[test]
        fn a_card_expiry_accepts_a_list() {
            assert!(check_one(FieldKind::ExpMonth, probed(info("select", "")), None).is_ok());
            assert!(check_one(FieldKind::ExpYear, probed(info("select", "")), None).is_ok());
            assert_eq!(check_code(FieldKind::Number, info("select", ""), None), Code::NotATextField);
        }

        #[test]
        fn a_hidden_field_is_refused() {
            let field = FieldInfo { visible: false, ..text_input() };
            assert_eq!(check_code(FieldKind::Username, field, None), Code::FieldHidden);
        }

        #[test]
        fn a_disabled_or_read_only_field_is_refused() {
            let disabled = FieldInfo { disabled: true, ..text_input() };
            let readonly = FieldInfo { readonly: true, ..text_input() };
            assert_eq!(check_code(FieldKind::Username, disabled, None), Code::FieldDisabled);
            assert_eq!(check_code(FieldKind::Username, readonly, None), Code::FieldDisabled);
        }

        #[test]
        fn the_origin_is_reported_before_the_type() {
            let field = FieldInfo { origin: "https://evil.example".to_owned(), visible: false, ..text_input() };
            assert_eq!(check_code(FieldKind::Password, field, None), Code::OriginMismatch);
        }

        #[test]
        fn a_failure_names_the_field_and_its_ref() {
            let refs = [(FieldKind::Username, "e1"), (FieldKind::Password, "e2")];
            let fields = vec![probed(text_input()), probed(text_input())];
            let failure = check_fields(&target(&refs), &login_rule(), &checked(fields), None, Length::Check)
                .expect_err("the password is in a text input");
            assert_eq!(failure, Failure::at(Code::NotAPasswordField, Step::Check, Some(FieldKind::Password), "e2"));
        }

        #[test]
        fn a_result_with_another_field_count_fails() {
            let refs = [(FieldKind::Username, "e1"), (FieldKind::Password, "e2")];
            let failure =
                check_fields(&target(&refs), &login_rule(), &checked(vec![]), None, Length::Check).expect_err("failed");
            assert_eq!(failure, Failure::new(Code::FillFailed, Step::Check));
        }

        #[test]
        fn a_login_field_in_a_frame_needs_every_ancestor_to_be_covered() {
            let covered = in_frame("https://github.com", &["https://github.com"]);
            assert!(check_one(FieldKind::Username, probed(covered), None).is_ok());
            let framed_by_evil = in_frame("https://github.com", &["https://evil.example", "https://github.com"]);
            let failure = check_one(FieldKind::Username, probed(framed_by_evil), None).expect_err("failed");
            let refused = Failure::at(Code::OriginMismatch, Step::Check, Some(FieldKind::Username), "e1");
            assert_eq!(failure, refused.in_frame("https://evil.example"));
        }

        #[test]
        fn a_framed_field_without_ancestors_is_refused() {
            let field = in_frame("https://github.com", &[]);
            assert_eq!(check_code(FieldKind::Username, field, None), Code::OriginMismatch);
        }

        #[test]
        fn a_field_in_a_frame_of_another_site_is_refused() {
            let field = in_frame("https://evil.example", &["https://github.com"]);
            assert_eq!(check_code(FieldKind::Username, field, None), Code::OriginMismatch);
        }

        #[test]
        fn the_allowed_origins_hold_the_top_page_and_each_frame_once_in_order() {
            let field =
                FieldInfo { origin: "https://gist.github.com".to_owned(), ..in_frame("", &["https://github.com"]) };
            let allowed = check_one(FieldKind::Username, probed(field), None).expect("allowed");
            assert_eq!(allowed, ["https://gist.github.com", "https://github.com"]);
        }

        fn card_result(shop: &str, fields: Vec<Probed>) -> CheckResult {
            CheckResult { top: shop.to_owned(), ..checked(fields) }
        }

        #[test]
        fn a_card_in_a_stripe_frame_allows_the_frame_and_the_shop() {
            let refs = [(FieldKind::CardholderName, "e1"), (FieldKind::Number, "e2"), (FieldKind::Code, "e3")];
            let shop = "https://shop.example";
            let stripe = "https://js.stripe.com";
            let fields = vec![
                probed(FieldInfo { origin: shop.to_owned(), ..text_input() }),
                probed(in_frame(stripe, &[shop])),
                probed(in_frame(stripe, &[shop])),
            ];
            let allowed = check_fields(&target(&refs), &card_rule(), &card_result(shop, fields), None, Length::Check)
                .expect("allowed");
            assert_eq!(allowed, [stripe, shop]);
        }

        #[test]
        fn a_card_number_in_a_cybersource_frame_and_the_rest_on_the_shop_page_is_allowed() {
            let refs = [(FieldKind::Number, "e1"), (FieldKind::Exp, "e2"), (FieldKind::Code, "e3")];
            let shop = "https://shop.lululemon.com";
            let flex = "https://flex.cybersource.com";
            let fields = vec![
                probed(in_frame(flex, &[shop])),
                probed(FieldInfo { origin: shop.to_owned(), ..text_input() }),
                probed(FieldInfo { origin: shop.to_owned(), ..text_input() }),
            ];
            let rule = Rule::card(website(shop, Some(UriMatchType::Host)));
            let allowed = check_fields(&target(&refs), &rule, &card_result(shop, fields), None, Length::Check);
            assert_eq!(allowed.expect("allowed"), [flex, shop]);
        }

        #[test]
        fn a_card_field_in_an_unknown_https_frame_is_allowed_and_shown_in_the_prompt() {
            let shop = "https://shop.example";
            let frame = "https://pay.unknown-provider.example";
            let result = card_result(shop, vec![probed(in_frame(frame, &[shop]))]);
            let allowed =
                check_fields(&target(&[(FieldKind::Number, "e1")]), &card_rule(), &result, None, Length::Check);
            let frames: Vec<String> = allowed.expect("allowed").into_iter().filter(|origin| origin != shop).collect();
            assert_eq!(frames, [frame]);
            assert_eq!(
                crate::prompt::frames(crate::vault::Kind::Card, &frames).as_deref(),
                Some("Card fields in: pay.unknown-provider.example")
            );
        }

        #[test]
        fn a_card_frame_nested_in_its_own_origin_is_allowed() {
            let shop = "https://shop.example";
            let stripe = "https://js.stripe.com";
            let result = card_result(shop, vec![probed(in_frame(stripe, &[stripe, shop]))]);
            assert!(
                check_fields(&target(&[(FieldKind::Number, "e1")]), &card_rule(), &result, None, Length::Check).is_ok()
            );
        }

        #[test]
        fn a_card_field_in_an_http_port_or_opaque_frame_is_refused() {
            let shop = "https://shop.example";
            for frame in ["http://js.stripe.com", "https://js.stripe.com:8443", "null"] {
                let result = card_result(shop, vec![probed(in_frame(frame, &[shop]))]);
                let failure =
                    check_fields(&target(&[(FieldKind::Number, "e1")]), &card_rule(), &result, None, Length::Check)
                        .unwrap_err();
                assert_eq!(failure.code, Code::OriginMismatch, "{frame}");
            }
        }

        #[test]
        fn a_card_fill_in_a_frame_that_the_approval_did_not_show_is_refused() {
            let shop = "https://shop.example";
            let rule = card_rule().approved(&["https://flex.cybersource.com".to_owned()]);
            let result = card_result(shop, vec![probed(in_frame("https://js.stripe.com", &[shop]))]);
            let failure =
                check_fields(&target(&[(FieldKind::Number, "e1")]), &rule, &result, None, Length::Check).unwrap_err();
            assert_eq!(failure.code, Code::OriginMismatch);
            let shown = card_result(shop, vec![probed(in_frame("https://flex.cybersource.com", &[shop]))]);
            assert!(check_fields(&target(&[(FieldKind::Number, "e1")]), &rule, &shown, None, Length::Check).is_ok());
        }

        #[test]
        fn a_card_fill_with_more_frames_than_a_prompt_shows_is_refused() {
            let shop = "https://shop.example";
            let frames = ["https://a.example", "https://b.example", "https://c.example", "https://d.example"];
            let refs = [
                (FieldKind::Number, "e1"),
                (FieldKind::Exp, "e2"),
                (FieldKind::Code, "e3"),
                (FieldKind::CardholderName, "e4"),
            ];
            let fields = frames.iter().map(|frame| probed(in_frame(frame, &[shop]))).collect();
            let failure = check_fields(&target(&refs), &card_rule(), &card_result(shop, fields), None, Length::Check)
                .unwrap_err();
            assert_eq!(failure.code, Code::OriginMismatch);
        }

        #[test]
        fn the_fill_script_keeps_a_card_frame_in_its_own_chain() {
            let plan = [planned(FieldKind::Number, "e1", "4242424242424242")];
            let script = fill_script(
                &Origins { top: "https://shop.example", allowed: &[], own_chain: true },
                None,
                "m",
                &plan,
                None,
                TEST_MARKER,
            );
            assert!(script.contains("const ownChain = true;"));
            assert_eq!(script.matches("a.ownChain && !ancestors.every((o) => o === a.top || o === origin)").count(), 2);
        }

        #[test]
        fn a_card_frame_nested_in_a_third_site_is_refused() {
            let shop = "https://shop.example";
            let nested = in_frame("https://js.stripe.com", &["https://ads.example", shop]);
            let result = CheckResult { top: shop.to_owned(), ..checked(vec![probed(nested)]) };
            let failure =
                check_fields(&target(&[(FieldKind::Number, "e1")]), &card_rule(), &result, None, Length::Check);
            assert_eq!(failure.expect_err("failed").code, Code::OriginMismatch);
        }

        #[test]
        fn a_card_on_another_top_page_is_refused() {
            let result = CheckResult { top: "https://other.example".to_owned(), ..checked(vec![probed(text_input())]) };
            let failure =
                check_fields(&target(&[(FieldKind::Number, "e1")]), &card_rule(), &result, None, Length::Check);
            assert_eq!(failure.expect_err("failed"), Failure::new(Code::OriginMismatch, Step::Check));
        }

        #[test]
        fn a_submit_ref_needs_a_probe_and_a_probe_needs_a_submit_ref() {
            let with_ref = Target { submit: Some("b1".to_owned()), ..target(&[(FieldKind::Username, "e1")]) };
            let without_probe = checked(vec![probed(text_input())]);
            let failure =
                check_fields(&with_ref, &login_rule(), &without_probe, None, Length::Check).expect_err("failed");
            assert_eq!(failure, Failure::new(Code::FillFailed, Step::Check));
            let with_probe =
                CheckResult { submit: Some(probed(info("button", ""))), ..checked(vec![probed(text_input())]) };
            let failure =
                check_fields(&target(&[(FieldKind::Username, "e1")]), &login_rule(), &with_probe, None, Length::Check);
            assert_eq!(failure.expect_err("failed"), Failure::new(Code::FillFailed, Step::Check));
        }

        #[test]
        fn a_submit_button_is_accepted_in_every_form() {
            let div = FieldInfo { role: "button".to_owned(), ..info("div", "") };
            for button in
                [info("button", ""), info("input", "submit"), info("input", "image"), info("input", "button"), div]
            {
                assert!(check_submit(probed(button)).is_ok());
            }
        }

        #[test]
        fn a_submit_that_is_not_a_button_names_the_ref_and_no_field() {
            for other in [info("div", ""), info("a", ""), text_input()] {
                let failure = check_submit(probed(other)).expect_err("failed");
                assert_eq!(failure, Failure::at(Code::NotAButton, Step::Check, None, "b1"));
            }
        }

        #[test]
        fn a_hidden_or_disabled_submit_button_is_refused() {
            let hidden = FieldInfo { visible: false, ..info("button", "") };
            let disabled = FieldInfo { disabled: true, ..info("button", "") };
            assert_eq!(
                check_submit(probed(hidden)).expect_err("failed"),
                Failure::at(Code::FieldHidden, Step::Check, None, "b1")
            );
            assert_eq!(check_submit(probed(disabled)).expect_err("failed").code, Code::FieldDisabled);
        }

        #[test]
        fn a_submit_button_in_a_frame_of_another_site_is_refused() {
            let button =
                FieldInfo { tag: "button".to_owned(), ..in_frame("https://evil.example", &["https://github.com"]) };
            assert_eq!(check_submit(probed(button)).expect_err("failed").code, Code::OriginMismatch);
        }

        #[test]
        fn a_submit_probe_that_failed_is_reported_with_its_ref() {
            let failure = check_submit(failed("ref_stale")).expect_err("failed");
            assert_eq!(failure, Failure::at(Code::RefStale, Step::Check, None, "b1"));
        }

        #[test]
        fn the_origins_of_a_submit_button_are_allowed_too() {
            let target = Target { submit: Some("b1".to_owned()), ..target(&[(FieldKind::Username, "e1")]) };
            let button =
                FieldInfo { tag: "button".to_owned(), ..in_frame("https://gist.github.com", &["https://github.com"]) };
            let result = CheckResult { submit: Some(probed(button)), ..checked(vec![probed(text_input())]) };
            let allowed = check_fields(&target, &login_rule(), &result, None, Length::Check).expect("allowed");
            assert_eq!(allowed, ["https://gist.github.com", "https://github.com"]);
        }

        #[test]
        fn a_missing_or_empty_value_is_refused() {
            let other = Values::new().with(FieldKind::Username, Some("bob"));
            assert_eq!(check_code(FieldKind::Password, password_input(), Some(&other)), Code::NoValue);
            let empty = Values::new().with(FieldKind::Password, Some(""));
            assert_eq!(check_code(FieldKind::Password, password_input(), Some(&empty)), Code::NoValue);
        }

        #[test]
        fn the_value_is_not_needed_without_values() {
            assert!(check_one(FieldKind::Password, probed(password_input()), None).is_ok());
        }

        #[test]
        fn a_value_longer_than_maxlength_is_refused() {
            let field = FieldInfo { maxlength: 8, ..password_input() };
            assert_eq!(check_code(FieldKind::Password, field, Some(&password_value())), Code::ValueTooLong);
        }

        #[test]
        fn a_value_that_fits_maxlength_is_accepted() {
            let field = FieldInfo { maxlength: 9, ..password_input() };
            assert!(check_one(FieldKind::Password, probed(field), Some(&password_value())).is_ok());
        }

        #[test]
        fn maxlength_counts_utf16_units_as_the_page_does() {
            let values = Values::new().with(FieldKind::Username, Some("😀😀"));
            let too_short = FieldInfo { maxlength: 3, ..text_input() };
            assert_eq!(check_code(FieldKind::Username, too_short, Some(&values)), Code::ValueTooLong);
            let enough = FieldInfo { maxlength: 4, ..text_input() };
            assert!(check_one(FieldKind::Username, probed(enough), Some(&values)).is_ok());
        }

        #[test]
        fn a_list_has_no_length_limit() {
            let field = FieldInfo { maxlength: 1, ..info("select", "") };
            let values = Values::new().with(FieldKind::ExpYear, Some("2031"));
            assert!(check_one(FieldKind::ExpYear, probed(field), Some(&values)).is_ok());
        }

        #[test]
        fn a_year_field_of_two_characters_gets_two_digits() {
            let field = FieldInfo { maxlength: 2, ..text_input() };
            let values = Values::new().with(FieldKind::ExpYear, Some("2031"));
            assert!(check_one(FieldKind::ExpYear, probed(field.clone()), Some(&values)).is_ok());
            assert_eq!(fitted(FieldKind::ExpYear, "2031", &field), "31");
            assert_eq!(fitted(FieldKind::ExpYear, "5", &field), "5");
        }

        #[test]
        fn a_year_field_of_four_characters_keeps_the_year() {
            let field = FieldInfo { maxlength: 4, ..text_input() };
            assert_eq!(fitted(FieldKind::ExpYear, "2031", &field), "2031");
        }

        #[test]
        fn an_expiry_field_of_four_characters_gets_only_digits() {
            let field = FieldInfo { maxlength: 4, ..text_input() };
            assert_eq!(fitted(FieldKind::Exp, "12/34", &field), "1234");
            let wide = FieldInfo { maxlength: 5, ..text_input() };
            assert_eq!(fitted(FieldKind::Exp, "12/34", &wide), "12/34");
        }

        #[test]
        fn other_kinds_are_not_changed_by_fitting() {
            let field = FieldInfo { maxlength: 2, ..text_input() };
            assert_eq!(fitted(FieldKind::Number, "4242 4242", &field), "4242 4242");
        }

        #[test]
        fn a_month_list_offers_the_month_with_and_without_a_zero() {
            for value in ["5", "05"] {
                let offered = options(FieldKind::ExpMonth, value);
                assert!(
                    offered.contains(&"05".to_owned()) && offered.contains(&"5".to_owned()),
                    "{value}: {offered:?}"
                );
            }
        }

        #[test]
        fn a_year_list_offers_the_year_with_two_and_four_digits() {
            let offered = options(FieldKind::ExpYear, "2031");
            assert!(offered.contains(&"31".to_owned()) && offered.contains(&"2031".to_owned()));
        }

        #[test]
        fn a_list_of_another_kind_offers_the_value_itself() {
            assert_eq!(options(FieldKind::Number, "4242"), vec!["4242".to_owned()]);
        }

        #[test]
        fn the_plan_marks_lists_and_formatted_card_values() {
            let target = target(&[(FieldKind::Password, "e1"), (FieldKind::Number, "e2"), (FieldKind::ExpMonth, "e3")]);
            let infos = [password_input(), text_input(), info("select", "")];
            let infos: Vec<&FieldInfo> = infos.iter().collect();
            let values = ["pw".to_owned(), "4242 4242".to_owned(), "5".to_owned()];
            let plan = plan(&target, &infos, &values);
            assert_eq!(plan.iter().map(|field| field.password).collect::<Vec<_>>(), [true, false, false]);
            assert_eq!(plan.iter().map(|field| field.loose).collect::<Vec<_>>(), [false, true, true]);
            assert_eq!(plan.iter().map(|field| field.options.is_empty()).collect::<Vec<_>>(), [true, true, false]);
        }
    }

    mod targets {
        use super::*;

        const ALLOWED: [FieldKind; 2] = [FieldKind::Username, FieldKind::Password];

        fn assert_bad_request(target: &Target) {
            let reply = target.validate(&ALLOWED).expect_err("the target should be refused");
            assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        }

        fn with_ref(reference: &str) -> Target {
            target(&[(FieldKind::Username, reference)])
        }

        fn with_submit(submit: &str) -> Target {
            Target { submit: Some(submit.to_owned()), ..with_ref("e1") }
        }

        #[test]
        fn a_good_target_is_accepted() {
            let refs = [(FieldKind::Username, "e1"), (FieldKind::Password, "f2e3")];
            let named =
                Target { tab: Tab::Name("work-mail".to_owned()), submit: Some("b12".to_owned()), ..target(&refs) };
            assert!(named.validate(&ALLOWED).is_ok());
            assert!(target(&[(FieldKind::Password, "e12")]).validate(&ALLOWED).is_ok());
        }

        #[test]
        fn an_invalid_tab_name_is_refused() {
            for name in ["", "Work", "a b", "tab;1", "tab_1"] {
                let bad = Target { tab: Tab::Name(name.to_owned()), ..with_ref("e1") };
                assert_bad_request(&bad);
            }
        }

        #[test]
        fn no_refs_is_refused() {
            assert_bad_request(&target(&[]));
        }

        #[test]
        fn a_kind_that_is_not_allowed_is_refused() {
            assert_bad_request(&target(&[(FieldKind::Username, "e1"), (FieldKind::Totp, "e2")]));
        }

        #[test]
        fn the_refusal_of_a_kind_lists_the_allowed_kinds() {
            let reply = target(&[(FieldKind::Number, "e1")]).validate(&ALLOWED).err().unwrap();
            let message = reply.body["error"].as_str().unwrap();
            assert!(message.contains("'number'") && message.contains("username, password"));
        }

        #[test]
        fn a_ref_that_is_not_only_letters_and_digits_is_refused() {
            for reference in [r#"e1"); x(""#, "e 1", "e1\n", "e1'", "e1;", "e/1", "é1", "e-1", "e:1", "e.1", "e_1"] {
                assert_bad_request(&with_ref(reference));
            }
        }

        #[test]
        fn an_empty_ref_is_refused() {
            assert_bad_request(&with_ref(""));
        }

        #[test]
        fn a_ref_over_the_limit_is_refused() {
            assert!(with_ref(&"e".repeat(MAX_REF)).validate(&ALLOWED).is_ok());
            assert_bad_request(&with_ref(&"e".repeat(MAX_REF + 1)));
            assert_eq!(MAX_REF, 16);
        }

        #[test]
        fn a_bad_submit_ref_is_refused() {
            for submit in [r#"b1"); x(""#, "", "b-1", "b 1", &"b".repeat(MAX_REF + 1)] {
                assert_bad_request(&with_submit(submit));
            }
            assert!(with_submit(&"b".repeat(MAX_REF)).validate(&ALLOWED).is_ok());
        }
    }

    mod values {
        use super::*;

        #[test]
        fn secrets_leave_out_names_and_the_expiry() {
            let values = Values::new()
                .with(FieldKind::Username, Some("bob-the-user"))
                .with(FieldKind::CardholderName, Some("Bob Builder"))
                .with(FieldKind::ExpMonth, Some("05"))
                .with(FieldKind::ExpYear, Some("2031"))
                .with(FieldKind::Exp, Some("05/31"))
                .with(FieldKind::Password, Some("pw"))
                .with(FieldKind::Number, Some("4242"))
                .with(FieldKind::Code, Some("123"));
            assert_eq!(values.secrets(), vec!["pw", "4242", "123"]);
        }

        #[test]
        fn secrets_include_every_password_kind_and_the_totp() {
            let values = Values::new()
                .with(FieldKind::Totp, Some("t"))
                .with(FieldKind::OldPassword, Some("o"))
                .with(FieldKind::NewPassword, Some("n"))
                .with(FieldKind::ConfirmPassword, Some("c"));
            assert_eq!(values.secrets(), vec!["t", "o", "n", "c"]);
        }

        #[test]
        fn a_value_of_none_is_not_stored() {
            let values = Values::new().with(FieldKind::Password, None);
            assert!(values.secrets().is_empty() && values.0.is_empty());
        }

        #[test]
        fn a_later_value_replaces_an_earlier_one() {
            let values =
                Values::new().with(FieldKind::Password, Some("first")).with(FieldKind::Password, Some("second"));
            assert_eq!(values.secrets(), vec!["second"]);
        }
    }

    mod identity {
        use super::*;

        const IDENTITY_KINDS: [FieldKind; 14] = [
            FieldKind::Title,
            FieldKind::FirstName,
            FieldKind::MiddleName,
            FieldKind::LastName,
            FieldKind::FullName,
            FieldKind::Email,
            FieldKind::Phone,
            FieldKind::Address1,
            FieldKind::Address2,
            FieldKind::Address3,
            FieldKind::City,
            FieldKind::State,
            FieldKind::PostalCode,
            FieldKind::Country,
        ];

        const IDENTITY_ALLOWED: [FieldKind; 15] = [
            FieldKind::Title,
            FieldKind::FirstName,
            FieldKind::MiddleName,
            FieldKind::LastName,
            FieldKind::FullName,
            FieldKind::Email,
            FieldKind::Phone,
            FieldKind::Address1,
            FieldKind::Address2,
            FieldKind::Address3,
            FieldKind::City,
            FieldKind::State,
            FieldKind::PostalCode,
            FieldKind::Country,
            FieldKind::Username,
        ];

        const NAME: &str = "Johnathan Smith";

        fn identity_rule() -> Rule {
            Rule::identity(website("https://github.com", Some(UriMatchType::Host))).approved(&[])
        }

        fn is_list(kind: FieldKind) -> bool {
            matches!(kind, FieldKind::State | FieldKind::Country)
        }

        fn filled(fields: &[FieldKind]) -> Result<Filled, Failure> {
            Ok(Filled { fields: fields.to_vec(), submitted: false, page: "https://github.com".to_owned() })
        }

        fn scrubbed_body(step: Step) -> Value {
            json!({ "error": "fill_failed", "step": step.as_str() })
        }

        mod kinds {
            use super::*;

            #[test]
            fn have_the_names_of_the_vault_fields() {
                let names: Vec<&str> = IDENTITY_KINDS.iter().map(|kind| kind.as_str()).collect();
                let expected = [
                    "title",
                    "first_name",
                    "middle_name",
                    "last_name",
                    "full_name",
                    "email",
                    "phone",
                    "address1",
                    "address2",
                    "address3",
                    "city",
                    "state",
                    "postal_code",
                    "country",
                ];
                assert_eq!(names, expected);
            }

            #[test]
            fn names_match_the_serde_names() {
                for kind in IDENTITY_KINDS {
                    assert_eq!(serde_json::to_value(kind).unwrap(), json!(kind.as_str()));
                }
            }

            #[test]
            fn are_identity_kinds_but_the_login_and_card_kinds_are_not() {
                assert!(IDENTITY_KINDS.iter().all(|kind| kind.is_identity()));
                for kind in
                    [FieldKind::Username, FieldKind::Password, FieldKind::Totp, FieldKind::Number, FieldKind::Exp]
                {
                    assert!(!kind.is_identity(), "{}", kind.as_str());
                }
            }

            #[test]
            fn accept_a_text_like_input() {
                for kind in IDENTITY_KINDS {
                    for input_type in ["text", "email", "tel", "search"] {
                        assert!(kind.accepts(&info("input", input_type)), "{} in {input_type}", kind.as_str());
                    }
                }
            }

            #[test]
            fn refuse_a_password_input_as_not_a_text_field() {
                for kind in IDENTITY_KINDS {
                    assert!(!kind.accepts(&info("input", "password")), "{}", kind.as_str());
                    assert_eq!(kind.wrong_field(), Code::NotATextField);
                    assert_eq!(check_code(kind, info("input", "password"), None), Code::NotATextField);
                }
            }

            #[test]
            fn refuse_a_checkbox_or_a_button_input() {
                for kind in IDENTITY_KINDS {
                    for input_type in ["checkbox", "radio", "submit", "number", "hidden"] {
                        assert!(!kind.accepts(&info("input", input_type)), "{} in {input_type}", kind.as_str());
                    }
                }
            }

            #[test]
            fn accept_a_textarea_except_for_the_state_and_the_country() {
                for kind in IDENTITY_KINDS {
                    assert_eq!(kind.accepts(&info("textarea", "")), !is_list(kind), "{}", kind.as_str());
                    assert_eq!(kind.allows_textarea(), !is_list(kind));
                }
            }

            #[test]
            fn accept_a_select_only_for_the_state_and_the_country() {
                for kind in IDENTITY_KINDS {
                    assert_eq!(kind.accepts(&info("select", "")), is_list(kind), "{}", kind.as_str());
                }
                for kind in [FieldKind::ExpMonth, FieldKind::ExpYear, FieldKind::Exp] {
                    assert!(kind.accepts(&info("select", "")));
                }
            }

            #[test]
            fn do_not_let_a_textarea_get_a_card_or_login_value() {
                for kind in
                    [FieldKind::Username, FieldKind::Password, FieldKind::Number, FieldKind::Code, FieldKind::Exp]
                {
                    assert!(!kind.allows_textarea() && !kind.accepts(&info("textarea", "")), "{}", kind.as_str());
                }
            }

            #[test]
            fn a_login_username_takes_a_search_input_too() {
                assert!(FieldKind::Username.accepts(&info("input", "search")));
            }

            #[test]
            fn a_phone_is_compared_without_formatting() {
                assert!(FieldKind::Phone.is_formatted() && !FieldKind::Email.is_formatted());
            }
        }

        mod rule {
            use super::*;

            fn allows_frame(frame: &str) -> bool {
                identity_rule().allows_frame("https://github.com", frame)
            }

            #[test]
            fn allows_the_top_page_of_its_host() {
                assert!(identity_rule().allows_top("https://github.com"));
                assert!(identity_rule().allows_top("https://github.com/settings/profile"));
            }

            #[test]
            fn refuses_another_top_page() {
                for url in ["https://gist.github.com", "https://github.com.evil.com", "http://github.com", "null", ""] {
                    assert!(!identity_rule().allows_top(url), "{url}");
                }
            }

            #[test]
            fn allows_the_top_origin_as_a_frame() {
                assert!(allows_frame("https://github.com"));
            }

            #[test]
            fn allows_any_https_frame_before_the_approval() {
                let rule = Rule::identity(website("https://github.com", Some(UriMatchType::Host)));
                assert!(rule.allows_frame("https://github.com", "https://js.stripe.com"));
                assert!(rule.allows_frame("https://github.com", "https://gist.github.com"));
                assert!(!rule.allows_frame("https://github.com", "http://js.stripe.com"));
                assert!(!rule.allows_frame("https://github.com", "https://js.stripe.com:444"));
            }

            #[test]
            fn after_the_approval_allows_only_the_shown_frames() {
                let rule = Rule::identity(website("https://github.com", Some(UriMatchType::Host)))
                    .approved(&["https://js.stripe.com".to_owned()]);
                assert!(rule.allows_frame("https://github.com", "https://js.stripe.com"));
                assert!(!rule.allows_frame("https://github.com", "https://www.paypal.com"));
            }

            #[test]
            fn refuses_a_frame_that_the_prompt_did_not_show() {
                assert!(!allows_frame("https://js.stripe.com"));
                assert!(!allows_frame("https://gist.github.com"));
                assert!(!allows_frame("https://github.com:8443"));
            }

            #[test]
            fn check_accepts_billing_fields_in_a_stripe_checkout_frame() {
                let top = "https://checkout.stripe.com";
                let frame = "https://js.stripe.com";
                let rule = Rule::identity(website(top, Some(UriMatchType::Host)));
                let refs = [(FieldKind::Address1, "e1"), (FieldKind::City, "e2"), (FieldKind::Country, "e3")];
                let fields = vec![
                    probed(in_frame(frame, &[top])),
                    probed(in_frame(frame, &[top])),
                    probed(FieldInfo { tag: "select".to_owned(), ..in_frame(frame, &[top]) }),
                ];
                let result =
                    CheckResult { top: top.to_owned(), top_url: format!("{top}/g/pay/cs_live_x"), ..checked(fields) };
                let allowed = check_fields(&target(&refs), &rule, &result, None, Length::Check).expect("allowed");
                assert_eq!(allowed, [top, frame]);
            }

            #[test]
            fn refuses_an_opaque_or_http_frame() {
                assert!(!allows_frame("null"));
                assert!(!allows_frame("http://github.com"));
                assert!(!identity_rule().allows_frame("null", "null"));
            }

            #[test]
            fn does_not_need_the_url_of_the_page() {
                assert!(!identity_rule().needs_url());
            }

            #[test]
            fn check_accepts_a_field_in_the_top_page() {
                let result = check_fields(
                    &target(&[(FieldKind::FirstName, "e1")]),
                    &identity_rule(),
                    &checked(vec![probed(text_input())]),
                    None,
                    Length::Check,
                );
                assert_eq!(result.expect("allowed"), ["https://github.com"]);
            }

            #[test]
            fn check_accepts_a_field_in_a_same_origin_iframe() {
                let field = in_frame("https://github.com", &["https://github.com"]);
                let result = check_fields(
                    &target(&[(FieldKind::City, "e1")]),
                    &identity_rule(),
                    &checked(vec![probed(field)]),
                    None,
                    Length::Check,
                );
                assert_eq!(result.expect("allowed"), ["https://github.com"]);
            }

            #[test]
            fn check_refuses_a_frame_that_the_prompt_did_not_show_and_names_it() {
                for origin in ["https://js.stripe.com", "https://gist.github.com", "https://evil.example"] {
                    let field = in_frame(origin, &["https://github.com"]);
                    let result = check_fields(
                        &target(&[(FieldKind::City, "e1")]),
                        &identity_rule(),
                        &checked(vec![probed(field)]),
                        None,
                        Length::Check,
                    );
                    let failure = result.expect_err(origin);
                    assert_eq!(
                        failure,
                        Failure::at(Code::OriginMismatch, Step::Check, Some(FieldKind::City), "e1").in_frame(origin)
                    );
                    assert_eq!(failure.body()["frame"], origin);
                    assert_eq!(failure.body()["hint"], FRAME_REFUSED);
                }
            }

            #[test]
            fn check_refuses_a_same_origin_iframe_inside_a_frame_of_another_origin() {
                let field = in_frame("https://github.com", &["https://js.stripe.com", "https://github.com"]);
                let result = check_fields(
                    &target(&[(FieldKind::City, "e1")]),
                    &identity_rule(),
                    &checked(vec![probed(field)]),
                    None,
                    Length::Check,
                );
                let failure = result.expect_err("failed");
                assert_eq!(failure.code, Code::OriginMismatch);
                assert_eq!(failure.frame.as_deref(), Some("https://js.stripe.com"));
            }

            #[test]
            fn check_refuses_an_address_frame_nested_in_another_provider() {
                let rule = Rule::identity(website("https://github.com", Some(UriMatchType::Host)));
                let field = in_frame("https://js.stripe.com", &["https://evil.example", "https://github.com"]);
                let result = check_fields(
                    &target(&[(FieldKind::City, "e1")]),
                    &rule,
                    &checked(vec![probed(field)]),
                    None,
                    Length::Check,
                );
                assert_eq!(result.expect_err("failed").frame.as_deref(), Some("https://evil.example"));
            }

            #[test]
            fn check_refuses_another_top_page_without_naming_a_field() {
                let result =
                    CheckResult { top: "https://other.example".to_owned(), ..checked(vec![probed(text_input())]) };
                let failure =
                    check_fields(&target(&[(FieldKind::City, "e1")]), &identity_rule(), &result, None, Length::Check)
                        .expect_err("failed");
                assert_eq!(failure, Failure::new(Code::OriginMismatch, Step::Check));
                assert_eq!(failure.body()["hint"], TOP_REFUSED);
                assert!(failure.body().get("frame").is_none());
            }

            #[test]
            fn check_accepts_a_state_list_and_a_textarea_address() {
                let refs = [(FieldKind::Address1, "e1"), (FieldKind::State, "e2")];
                let fields = vec![probed(info("textarea", "")), probed(info("select", ""))];
                let result = check_fields(&target(&refs), &identity_rule(), &checked(fields), None, Length::Check);
                assert!(result.is_ok());
            }

            #[test]
            fn check_refuses_a_state_in_a_textarea() {
                let fields = vec![probed(info("textarea", ""))];
                let result = check_fields(
                    &target(&[(FieldKind::State, "e1")]),
                    &identity_rule(),
                    &checked(fields),
                    None,
                    Length::Check,
                );
                assert_eq!(result.expect_err("failed").code, Code::NotATextField);
            }
        }

        mod scrubbing {
            use super::*;

            fn secrets_of(values: &Values) -> Vec<&str> {
                values.secrets()
            }

            #[test]
            fn an_identity_value_of_eight_characters_or_more_is_scrubbed() {
                for kind in IDENTITY_KINDS {
                    let values = Values::identity().with(kind, Some("12345678"));
                    assert_eq!(secrets_of(&values), ["12345678"], "{}", kind.as_str());
                }
            }

            #[test]
            fn a_shorter_identity_value_is_not_scrubbed() {
                for kind in IDENTITY_KINDS {
                    let values = Values::identity().with(kind, Some("1234567"));
                    assert!(secrets_of(&values).is_empty(), "{}", kind.as_str());
                }
            }

            #[test]
            fn the_length_counts_characters_not_bytes() {
                let eight_characters = Values::identity().with(FieldKind::City, Some("Zürich-é"));
                assert_eq!(secrets_of(&eight_characters), ["Zürich-é"]);
                let seven_characters = Values::identity().with(FieldKind::City, Some("Zürich-"));
                assert!("Zürich-".len() >= MIN_SCRUBBED_IDENTITY);
                assert!(secrets_of(&seven_characters).is_empty());
            }

            #[test]
            fn an_identity_username_of_eight_characters_or_more_is_scrubbed() {
                let values = Values::identity().with(FieldKind::Username, Some("bob-the-builder"));
                assert_eq!(secrets_of(&values), ["bob-the-builder"]);
                let short = Values::identity().with(FieldKind::Username, Some("bob"));
                assert!(secrets_of(&short).is_empty());
            }

            #[test]
            fn a_login_username_is_not_scrubbed() {
                let values = Values::new().with(FieldKind::Username, Some("bob-the-builder"));
                assert!(secrets_of(&values).is_empty());
            }

            #[test]
            fn an_identity_still_scrubs_a_card_style_secret_of_any_length_above_the_minimum() {
                let values = Values::identity().with(FieldKind::Password, Some("abcd"));
                assert_eq!(secrets_of(&values), ["abcd"]);
            }

            #[test]
            fn a_long_identity_value_in_a_reply_scrubs_it() {
                let values = Values::identity().with(FieldKind::City, Some("Springfield"));
                let outcome = filled(&[FieldKind::City]);
                let scrubbed = reply(&outcome, &values, json!({ "note": "near Springfield" }));
                assert_eq!(scrubbed.body, scrubbed_body(Step::Result));
            }

            #[test]
            fn a_short_identity_value_in_a_reply_is_kept() {
                let values = Values::identity().with(FieldKind::City, Some("Paris"));
                let outcome = filled(&[FieldKind::City]);
                let kept = reply(&outcome, &values, json!({ "note": "near Paris" }));
                assert_eq!(kept.status, StatusCode::OK);
                assert_eq!(kept.body["note"], "near Paris");
            }

            #[test]
            fn the_item_name_is_kept_when_it_equals_a_scrubbed_value() {
                let values = Values::identity().with(FieldKind::FullName, Some(NAME));
                let kept = reply(&filled(&[FieldKind::FullName]), &values, json!({ "name": NAME }));
                assert_eq!(kept.status, StatusCode::OK);
                assert_eq!(kept.body["name"], NAME);
                assert_eq!(kept.body["status"], "filled");
            }

            #[test]
            fn the_item_name_is_kept_in_a_failure_reply() {
                let values = Values::identity().with(FieldKind::FullName, Some(NAME));
                let outcome = Err(Failure::at(Code::FieldHidden, Step::Fill, Some(FieldKind::FullName), "e1"));
                let kept = reply(&outcome, &values, json!({ "name": NAME }));
                assert_eq!(kept.status, StatusCode::UNPROCESSABLE_ENTITY);
                assert_eq!(
                    (kept.body["error"].as_str(), kept.body["name"].as_str()),
                    (Some("field_hidden"), Some(NAME))
                );
            }

            #[test]
            fn a_scrubbed_reply_has_no_item_name() {
                let values = Values::identity().with(FieldKind::FullName, Some(NAME));
                let extra = json!({ "name": NAME, "note": format!("hello {NAME}") });
                let scrubbed = reply(&filled(&[FieldKind::FullName]), &values, extra);
                assert_eq!(scrubbed.status, StatusCode::UNPROCESSABLE_ENTITY);
                assert_eq!(scrubbed.body, scrubbed_body(Step::Result));
            }

            #[test]
            fn a_scrubbed_failure_has_no_item_name() {
                let values = Values::identity().with(FieldKind::City, Some("Springfield"));
                let outcome = Err(Failure::at(Code::FieldHidden, Step::Fill, Some(FieldKind::City), "Springfield"));
                let scrubbed = reply(&outcome, &values, json!({ "name": "My home" }));
                assert_eq!(scrubbed.body, scrubbed_body(Step::Fill));
            }

            #[test]
            fn the_item_name_does_not_replace_a_name_in_the_body() {
                let values = Values::identity();
                let kept = reply(&filled(&[]), &values, json!({ "name": "My home", "username": "bob" }));
                assert_eq!(kept.body["name"], "My home");
                assert_eq!(kept.body["username"], "bob");
            }
        }

        mod options_of_lists {
            use super::*;

            #[test]
            fn a_state_or_a_country_offers_its_text() {
                assert_eq!(options(FieldKind::State, "Texas"), ["Texas"]);
                assert_eq!(options(FieldKind::Country, "US"), ["US"]);
            }

            #[test]
            fn a_value_without_digits_has_no_empty_option() {
                assert!(options(FieldKind::State, "Texas").iter().all(|option| !option.is_empty()));
            }

            #[test]
            fn a_value_with_digits_offers_the_text_and_the_digits() {
                assert_eq!(options(FieldKind::Country, "Zone 51"), ["51", "Zone 51"]);
            }

            #[test]
            fn an_empty_or_blank_value_has_no_option() {
                assert!(options(FieldKind::State, "").is_empty());
                assert!(options(FieldKind::Country, "   ").is_empty());
                assert!(options(FieldKind::ExpMonth, "").is_empty());
                assert!(options(FieldKind::ExpYear, "").is_empty());
                assert!(options(FieldKind::Exp, "").is_empty());
            }

            #[test]
            fn an_expiry_has_no_empty_option() {
                for (kind, value) in [
                    (FieldKind::ExpMonth, "05"),
                    (FieldKind::ExpMonth, "5"),
                    (FieldKind::ExpYear, "2031"),
                    (FieldKind::ExpYear, "31"),
                    (FieldKind::Exp, "05/31"),
                ] {
                    let offered = options(kind, value);
                    assert!(
                        !offered.is_empty() && offered.iter().all(|option| !option.is_empty()),
                        "{value}: {offered:?}"
                    );
                }
            }

            #[test]
            fn an_expiry_month_still_offers_both_forms() {
                assert_eq!(options(FieldKind::ExpMonth, "05"), ["05", "5"]);
            }
        }

        mod script {
            use super::*;

            fn plan_script(plan: &[Planned]) -> String {
                fill_script(
                    &Origins {
                        top: "https://github.com",
                        allowed: &["https://github.com".to_owned()],
                        own_chain: false,
                    },
                    None,
                    "mark1",
                    plan,
                    None,
                    TEST_MARKER,
                )
            }

            #[test]
            fn sets_a_textarea_with_the_setter_of_its_own_class() {
                let script = plan_script(&[planned(FieldKind::Address1, "e1", "1 Main Street")]);
                assert!(script.contains("HTMLTextAreaElement"));
                assert!(script.contains("isArea ? win.HTMLTextAreaElement : win.HTMLInputElement"));
            }

            #[test]
            fn matches_a_list_option_without_case() {
                let script = plan_script(&[planned(FieldKind::State, "e1", "texas")]);
                assert!(script.contains("toLowerCase()"));
            }

            #[test]
            fn passes_the_textarea_flag_to_the_page() {
                let script = plan_script(&[planned(FieldKind::Address1, "e1", "1 Main Street")]);
                assert!(script.contains("textarea: f.textarea"));
                assert!(script.contains(r#""textarea":true"#));
                let list = plan_script(&[planned(FieldKind::State, "e1", "Texas")]);
                assert!(list.contains(r#""textarea":false"#) && list.contains(r#""select":true"#));
            }

            #[test]
            fn the_script_with_identity_values_is_valid_javascript() {
                let mut state = planned(FieldKind::State, "e2", "texas");
                state.options = options(FieldKind::State, "texas");
                let plan = [planned(FieldKind::Address1, "e1", NASTY), state];
                assert_valid_javascript("identity", &plan_script(&plan));
            }

            #[test]
            fn the_plan_marks_the_textarea_and_list_kinds() {
                let target =
                    target(&[(FieldKind::FirstName, "e1"), (FieldKind::Address1, "e2"), (FieldKind::State, "e3")]);
                let infos = [text_input(), info("textarea", ""), info("select", "")];
                let infos: Vec<&FieldInfo> = infos.iter().collect();
                let values = ["Johnny".to_owned(), "1 Main".to_owned(), "texas".to_owned()];
                let plan = plan(&target, &infos, &values);
                assert_eq!(plan.iter().map(|field| field.textarea).collect::<Vec<_>>(), [true, true, false]);
                assert_eq!(plan.iter().map(|field| field.select).collect::<Vec<_>>(), [false, false, true]);
                assert_eq!(plan[2].options, ["texas"]);
                assert!(plan[0].options.is_empty() && plan[1].options.is_empty());
            }

            const DOM: &str = r#"
                const win = {};
                win.top = win;
                win.Event = class { constructor(type) { this.type = type; } };
                class Field {
                  constructor(props) {
                    const doc = { defaultView: win, location: { origin: "https://github.com", href: "https://github.com/login" } };
                    Object.assign(this, { disabled: false, readOnly: false, maxLength: -1, type: "text", attrs: {}, ownerDocument: doc }, props);
                  }
                  getBoundingClientRect() { return { width: 100, height: 20 }; }
                  checkVisibility() { return true; }
                  focus() {}
                  dispatchEvent() { return true; }
                  setAttribute(key, value) { this.attrs[key] = value; }
                  removeAttribute(key) { delete this.attrs[key]; }
                  getAttribute(key) { return this.attrs[key] ?? null; }
                }
                win.HTMLInputElement = class extends Field {
                  get value() { return this.text ?? ""; }
                  set value(v) { this.text = String(v); }
                };
                win.HTMLTextAreaElement = class extends win.HTMLInputElement {};
                Object.defineProperty(win.HTMLTextAreaElement.prototype, "value", {
                  get() { return this.text ?? ""; },
                  set(v) { this.text = String(v); },
                });
                win.HTMLSelectElement = class extends Field {
                  get value() { return this.chosen ?? ""; }
                  set value(v) { this.chosen = this.options.some((o) => o.value === v) ? v : ""; }
                };
                const page = {
                  url: () => "https://github.com/login",
                  locator: (selector) => {
                    if (!selector.startsWith("[data-agent-vault")) return { all: async () => [] };
                    const mark = /="(.*)"\]/.exec(selector)[1];
                    const found = Object.values(els).filter((el) => el.attrs["data-agent-vault"] === mark);
                    return { count: async () => found.length, nth: (i) => ({ evaluate: async (fn, arg) => fn(found[i], arg) }), all: async () => [] };
                  },
                };
                const ref = (r) => ({ evaluate: async (fn, arg) => fn(els[r], arg), click: async () => {} });
                const browse = {};
                process.on("exit", () => {
                  const state = Object.fromEntries(Object.entries(els).map(([k, el]) => [k, el.value]));
                  console.log("STATE " + JSON.stringify(state));
                });
            "#;

            const PLACEHOLDER_LIST: &str = r#"new win.HTMLSelectElement({ options: [{ value: "", text: "Select" }, { value: "TX", text: "Texas" }] })"#;

            fn run_dom(name: &str, elements: &str, plan: &[Planned]) -> Option<(FillResult, Value)> {
                let script = plan_script(plan);
                let setup = format!("{DOM}\nconst els = {{ {elements} }};");
                let text = run_in_node(name, &script, &setup)?;
                let result = script_result(&output(false, &text), Step::Fill, &[], TEST_MARKER).expect("a fill result");
                let state = text.lines().find_map(|line| line.strip_prefix("STATE ")).expect("the state");
                Some((result, serde_json::from_str(state).unwrap()))
            }

            fn list_plan(kind: FieldKind, value: &str, options: &[&str]) -> Planned<'static> {
                let mut plan = planned(kind, "e1", "");
                plan.value = Box::leak(value.to_owned().into_boxed_str());
                plan.options = options.iter().map(|option| (*option).to_owned()).collect();
                plan
            }

            #[test]
            fn picks_a_list_option_by_its_text_without_case() {
                let plan = list_plan(FieldKind::State, "texas", &["texas"]);
                let Some((result, state)) = run_dom("identity-text", &format!("e1: {PLACEHOLDER_LIST}"), &[plan])
                else {
                    return;
                };
                assert_eq!((result.filled, result.error), (vec![FieldKind::State], None));
                assert_eq!(state["e1"], "TX");
            }

            #[test]
            fn picks_a_list_option_by_its_value_without_case() {
                let plan = list_plan(FieldKind::State, "tx", &["tx"]);
                let Some((result, state)) = run_dom("identity-value", &format!("e1: {PLACEHOLDER_LIST}"), &[plan])
                else {
                    return;
                };
                assert_eq!(result.error, None);
                assert_eq!(state["e1"], "TX");
            }

            #[test]
            fn never_picks_the_placeholder_for_an_empty_value() {
                for options in [&[""][..], &[]] {
                    let plan = list_plan(FieldKind::State, "", options);
                    let Some((result, state)) = run_dom("identity-empty", &format!("e1: {PLACEHOLDER_LIST}"), &[plan])
                    else {
                        return;
                    };
                    assert_eq!((result.error.as_deref(), result.index), (Some("no_matching_option"), Some(0)));
                    assert_eq!(state["e1"], "");
                }
            }

            #[test]
            fn does_not_pick_a_list_option_that_does_not_match() {
                let plan = list_plan(FieldKind::State, "Atlantis", &["Atlantis"]);
                let Some((result, state)) = run_dom("identity-none", &format!("e1: {PLACEHOLDER_LIST}"), &[plan])
                else {
                    return;
                };
                assert_eq!(result.error.as_deref(), Some("no_matching_option"));
                assert_eq!(state["e1"], "");
            }

            #[test]
            fn fills_and_verifies_a_textarea() {
                let value = "1 Main Street\nApartment 4";
                let plan = planned(FieldKind::Address1, "e1", value);
                let elements = "e1: new win.HTMLTextAreaElement({ type: 'textarea' })";
                let Some((result, state)) = run_dom("identity-area", elements, &[plan]) else { return };
                assert_eq!((result.filled, result.error), (vec![FieldKind::Address1], None));
                assert_eq!(state["e1"], value);
            }

            #[test]
            fn clears_a_textarea_when_a_later_field_fails() {
                let first = planned(FieldKind::Address1, "e1", "1 Main Street");
                let mut second = planned(FieldKind::State, "e2", "Atlantis");
                second.options = vec!["Atlantis".to_owned()];
                let elements = format!("e1: new win.HTMLTextAreaElement({{}}), e2: {PLACEHOLDER_LIST}");
                let Some((result, state)) = run_dom("identity-area-clear", &elements, &[first, second]) else { return };
                assert_eq!(
                    (result.error.as_deref(), result.step.as_deref(), result.index),
                    (Some("no_matching_option"), Some("fill"), Some(1))
                );
                assert!(result.filled.is_empty(), "the filled field should be cleared");
                assert_eq!(state["e1"], "");
            }

            #[test]
            fn clears_a_textarea_that_does_not_keep_its_value() {
                let plan = planned(FieldKind::Address1, "e1", "1 Main Street");
                let elements = r#"e1: (() => {
                    const el = new win.HTMLTextAreaElement({});
                    Object.defineProperty(el, "value", { get() { return (this.text ?? "").slice(0, 3); }, set(v) { this.text = v; } });
                    return el;
                })()"#;
                let Some((result, state)) = run_dom("identity-area-short", elements, &[plan]) else { return };
                assert_eq!((result.error.as_deref(), result.step.as_deref()), (Some("fill_failed"), Some("verify")));
                assert_eq!(state["e1"], "");
            }

            #[test]
            fn fills_a_text_input_and_a_textarea_in_one_run() {
                let plan =
                    [planned(FieldKind::City, "e1", "Springfield"), planned(FieldKind::Address1, "e2", "1 Main")];
                let elements = "e1: new win.HTMLInputElement({}), e2: new win.HTMLTextAreaElement({})";
                let Some((result, state)) = run_dom("identity-both", elements, &plan) else { return };
                assert_eq!(result.filled, [FieldKind::City, FieldKind::Address1]);
                assert_eq!((state["e1"].as_str(), state["e2"].as_str()), (Some("Springfield"), Some("1 Main")));
            }

            #[test]
            fn refuses_a_textarea_for_a_state_and_a_list_for_a_city() {
                let state = list_plan(FieldKind::State, "Texas", &["Texas"]);
                let elements = "e1: new win.HTMLTextAreaElement({})";
                let Some((result, _)) = run_dom("identity-wrong-area", elements, &[state]) else { return };
                assert_eq!(result.error.as_deref(), Some("not_a_text_field"));
                let city = planned(FieldKind::City, "e1", "Springfield");
                let Some((result, _)) = run_dom("identity-wrong-list", &format!("e1: {PLACEHOLDER_LIST}"), &[city])
                else {
                    return;
                };
                assert_eq!(result.error.as_deref(), Some("not_a_text_field"));
            }

            #[test]
            fn refuses_a_password_for_a_textarea() {
                let plan = planned(FieldKind::Password, "e1", "pw-123456");
                let Some((result, state)) =
                    run_dom("identity-password-area", "e1: new win.HTMLTextAreaElement({})", &[plan])
                else {
                    return;
                };
                assert_eq!(result.error.as_deref(), Some("not_a_password_field"));
                assert_eq!(state["e1"], "");
            }
        }

        mod targets {
            use super::*;

            fn assert_bad_request(target: &Target) {
                let reply = target.validate(&IDENTITY_ALLOWED).expect_err("the target should be refused");
                assert_eq!(reply.status, StatusCode::BAD_REQUEST);
            }

            #[test]
            fn an_identity_target_is_accepted() {
                let refs = [
                    (FieldKind::FirstName, "e1"),
                    (FieldKind::Address1, "e2"),
                    (FieldKind::State, "e3"),
                    (FieldKind::Username, "e4"),
                ];
                assert!(target(&refs).validate(&IDENTITY_ALLOWED).is_ok());
            }

            #[test]
            fn a_password_is_refused() {
                assert_bad_request(&target(&[(FieldKind::FirstName, "e1"), (FieldKind::Password, "e2")]));
            }

            #[test]
            fn other_login_and_card_kinds_are_refused() {
                for kind in [
                    FieldKind::Totp,
                    FieldKind::NewPassword,
                    FieldKind::Number,
                    FieldKind::Code,
                    FieldKind::CardholderName,
                ] {
                    assert_bad_request(&target(&[(kind, "e1")]));
                }
            }

            #[test]
            fn the_refusal_names_the_identity_kinds() {
                let reply = target(&[(FieldKind::Password, "e1")]).validate(&IDENTITY_ALLOWED).expect_err("refused");
                let message = reply.body["error"].as_str().unwrap();
                assert!(
                    message.contains("'password'") && message.contains("first_name") && message.contains("postal_code")
                );
            }

            #[test]
            fn every_identity_kind_is_in_the_allowed_list() {
                assert!(IDENTITY_KINDS.iter().all(|kind| IDENTITY_ALLOWED.contains(kind)));
            }
        }
    }

    mod directories {
        use super::*;
        use std::{fs, fs::File};

        struct Tree(PathBuf);

        impl Tree {
            fn new(name: &str) -> Tree {
                let root = std::env::current_dir().unwrap().join("target/unit").join(format!("fill_tree_{name}"));
                let _ = fs::remove_dir_all(&root);
                fs::create_dir_all(&root).unwrap();
                Tree(root)
            }

            fn file(&self, path: &str, content: &[u8]) -> PathBuf {
                let path = self.0.join(path);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, content).unwrap();
                path
            }
        }

        impl Drop for Tree {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        fn finds_a_needle_in_a_nested_file() {
            let tree = Tree::new("nested");
            tree.file("logs/2026/day/browse.log", b"line one\nthrown AVCANARY-abc123 here\n");
            assert!(dir_holds(&tree.0, b"AVCANARY-abc123", 0));
        }

        #[test]
        fn does_not_find_a_needle_that_is_not_there() {
            let tree = Tree::new("absent");
            tree.file("logs/browse.log", b"AVCANARY-abc12");
            tree.file("other.log", b"nothing");
            assert!(!dir_holds(&tree.0, b"AVCANARY-abc123", 0));
        }

        #[test]
        fn a_missing_directory_holds_nothing() {
            let tree = Tree::new("missing");
            assert!(!dir_holds(&tree.0.join("nope"), b"needle", 0));
        }

        #[test]
        fn skips_directories_deeper_than_the_limit() {
            let tree = Tree::new("deep");
            tree.file("a/b/c/d/e/f/g/h/deep.log", b"needle");
            assert!(!dir_holds(&tree.0, b"needle", 0));
            tree.file("a/b/c/shallow.log", b"needle");
            assert!(dir_holds(&tree.0, b"needle", 0));
        }

        #[test]
        fn reads_the_end_of_a_file_that_is_larger_than_the_limit() {
            use std::io::{Seek, SeekFrom, Write};
            let tree = Tree::new("large");
            let path = tree.file("big.log", b"");
            let mut file = File::options().write(true).open(&path).unwrap();
            file.set_len(33 * 1024 * 1024).unwrap();
            file.seek(SeekFrom::End(-6)).unwrap();
            file.write_all(b"needle").unwrap();
            assert!(dir_holds(&tree.0, b"needle", 0));
            let early = Tree::new("large-early");
            let path = early.file("big.log", b"needle");
            File::options().write(true).open(&path).unwrap().set_len(33 * 1024 * 1024).unwrap();
            assert!(!dir_holds(&early.0, b"needle", 0));
        }
    }
    mod whole_url {
        use super::*;

        fn exact() -> Rule {
            login_rule_for("https://github.com/login", Some(UriMatchType::Exact))
        }

        fn top_field(href: &str) -> Probed {
            probed(FieldInfo { href: href.to_owned(), ..text_input() })
        }

        fn result(top_url: &str, fields: Vec<Probed>) -> CheckResult {
            CheckResult { top_url: top_url.to_owned(), ..checked(fields) }
        }

        #[test]
        fn a_top_page_on_another_path_is_refused_before_any_field() {
            let target = target(&[(FieldKind::Username, "e1")]);
            let checked = result("https://github.com/settings", vec![top_field("https://github.com/settings")]);
            let failure = check_fields(&target, &exact(), &checked, None, Length::Check).unwrap_err();
            assert_eq!((failure.code, failure.field), (Code::OriginMismatch, None));
        }

        #[test]
        fn a_top_url_of_another_origin_than_the_top_is_refused() {
            let target = target(&[(FieldKind::Username, "e1")]);
            let checked = result("https://evil.example/login", vec![top_field("https://github.com/login")]);
            assert_eq!(
                check_fields(&target, &login_rule(), &checked, None, Length::Check).unwrap_err().code,
                Code::OriginMismatch
            );
        }

        #[test]
        fn a_top_frame_field_pins_its_url() {
            let target = target(&[(FieldKind::Username, "e1"), (FieldKind::Password, "e2")]);
            let password = FieldInfo { href: "https://github.com/login".to_owned(), ..info("input", "password") };
            let checked =
                result("https://github.com/login", vec![top_field("https://github.com/login"), probed(password)]);
            assert!(check_fields(&target, &exact(), &checked, None, Length::Check).is_ok());
            assert_eq!(pinned_url(&target, &exact(), &checked).unwrap().as_deref(), Some("https://github.com/login"));
        }

        #[test]
        fn a_top_frame_field_with_a_url_that_fails_the_rule_is_refused() {
            let target = target(&[(FieldKind::Username, "e1")]);
            let checked = result("https://github.com/login", vec![top_field("https://github.com/other")]);
            let failure = pinned_url(&target, &exact(), &checked).unwrap_err();
            assert_eq!((failure.code, failure.field), (Code::OriginMismatch, Some(FieldKind::Username)));
        }

        #[test]
        fn two_top_frame_fields_with_different_urls_are_a_changed_page() {
            let target = target(&[(FieldKind::Username, "e1"), (FieldKind::Password, "e2")]);
            let prefix = login_rule_for("https://github.com/login", Some(UriMatchType::StartsWith));
            let password = FieldInfo { href: "https://github.com/login/b".to_owned(), ..info("input", "password") };
            let checked =
                result("https://github.com/login/a", vec![top_field("https://github.com/login/a"), probed(password)]);
            assert_eq!(pinned_url(&target, &prefix, &checked).unwrap_err().code, Code::PageChanged);
        }

        #[test]
        fn a_subframe_field_uses_its_origin_and_pins_the_top_url() {
            let target = target(&[(FieldKind::Username, "e1")]);
            let field = probed(in_frame("https://github.com", &["https://github.com"]));
            let checked = result("https://github.com/login", vec![field]);
            assert!(check_fields(&target, &exact(), &checked, None, Length::Check).is_ok());
            assert_eq!(pinned_url(&target, &exact(), &checked).unwrap().as_deref(), Some("https://github.com/login"));
        }

        #[test]
        fn a_rule_without_exact_or_starts_with_pins_nothing() {
            let target = target(&[(FieldKind::Username, "e1")]);
            let checked = result("https://github.com/login", vec![top_field("https://github.com/login")]);
            assert_eq!(pinned_url(&target, &login_rule(), &checked).unwrap(), None);
        }

        #[test]
        fn the_fill_script_checks_the_pinned_url_before_it_sets_a_value() {
            let plan = [planned(FieldKind::Password, "e1", "pw")];
            let script = fill_script(
                &Origins { top: "https://github.com", allowed: &[], own_chain: false },
                Some("https://github.com/login"),
                "m",
                &plan,
                None,
                TEST_MARKER,
            );
            assert!(script.contains(r#"const pinned = "https://github.com/login";"#));
            let check = script.find("String(doc.location.href) !== a.pinned").unwrap();
            assert!(check < script.find("set.call(el, a.value)").unwrap());
        }
    }
}

/// Fills against a real browser tab with dummy values. Run by hand, see "Live fill test" in
/// docs/development.md. The tests print only codes.
#[cfg(test)]
mod live_tests {
    use super::*;

    fn env(name: &str) -> String {
        std::env::var(name).unwrap_or_else(|_| panic!("set {name}"))
    }

    fn tab_named(value: String) -> Tab {
        value.parse().map(Tab::Id).unwrap_or(Tab::Name(value))
    }

    fn outcome_code(outcome: &Result<Filled, Failure>) -> String {
        match outcome {
            Ok(filled) => format!("filled {:?} submitted={}", filled.fields, filled.submitted),
            Err(failure) => format!("{} at {:?} ({:?})", failure.code.as_str(), failure.step, failure.field),
        }
    }

    fn site_target(uri: &str) -> String {
        Site::parse(uri).map(|site| site.target()).unwrap_or_else(|| uri.to_owned())
    }

    fn site(uri: &str) -> Rule {
        let website = Website { uri: uri.into(), match_type: Some(UriMatchType::Host) };
        let site = Website { uri: site_target(uri), match_type: Some(UriMatchType::Host) };
        Rule::Login { site, websites: vec![website] }
    }

    #[tokio::test]
    #[ignore = "needs a browser tab"]
    async fn live_fill() {
        let tab = tab_named(env("AV_E2E_TAB"));
        let tokens = std::fs::read_to_string(env("AV_E2E_TOKEN_FILE")).unwrap();
        let mut tokens = tokens.lines();
        let (user, pass) = (tokens.next().unwrap(), tokens.next().unwrap());
        let values = Values::new().with(FieldKind::Username, Some(user)).with(FieldKind::Password, Some(pass));
        let program = crate::browse::program(None);
        let program = program.as_deref();
        let home = || site("https://the-internet.herokuapp.com");
        let refs = BTreeMap::from([
            (FieldKind::Username, env("AV_E2E_USER_REF")),
            (FieldKind::Password, env("AV_E2E_PASS_REF")),
        ]);
        let both = Target { tab: tab.clone(), refs: refs.clone(), submit: None };
        let swapped = Target {
            tab: tab.clone(),
            refs: BTreeMap::from([(FieldKind::Password, env("AV_E2E_USER_REF"))]),
            submit: None,
        };
        let missing =
            Target { tab: tab.clone(), refs: BTreeMap::from([(FieldKind::Password, "e9999".into())]), submit: None };
        let not_button = Target { tab: tab.clone(), refs: refs.clone(), submit: Some(env("AV_E2E_USER_REF")) };
        let no_tab = Target { tab: Tab::Id(987_654_321), refs: refs.clone(), submit: None };
        let submit = Target { tab: tab.clone(), refs: refs.clone(), submit: Some(env("AV_E2E_SUBMIT_REF")) };

        let mut cases = vec![
            (
                "precheck",
                match precheck(program, &both, &home(), None).await {
                    Ok(_) => "ok".to_owned(),
                    Err(failure) => failure.code.as_str().to_owned(),
                },
            ),
            ("other site", outcome_code(&run(program, &both, &site("https://github.com"), &values).await)),
            ("password into text", outcome_code(&run(program, &swapped, &home(), &values).await)),
            ("missing ref", outcome_code(&run(program, &missing, &home(), &values).await)),
            ("submit is not a button", outcome_code(&run(program, &not_button, &home(), &values).await)),
            ("no tab", outcome_code(&run(program, &no_tab, &home(), &values).await)),
        ];
        if let Ok(read_only) = std::env::var("AV_E2E_RO_TAB") {
            let target = Target { tab: tab_named(read_only), refs: refs.clone(), submit: None };
            cases.push(("read-only tab", outcome_code(&run(program, &target, &home(), &values).await)));
        }
        let exact = |uri: &str| {
            let website = Website { uri: uri.into(), match_type: Some(UriMatchType::Exact) };
            let site = Website { uri: site_target(uri), match_type: Some(UriMatchType::Host) };
            Rule::Login { site, websites: vec![website] }
        };
        let other_path = exact("https://the-internet.herokuapp.com/secure");
        cases.push(("exact, other path", outcome_code(&run(program, &both, &other_path, &values).await)));
        let same_path = exact("https://the-internet.herokuapp.com/login");
        cases.push(("exact, same path", outcome_code(&run(program, &both, &same_path, &values).await)));
        let filled = run(program, &both, &home(), &values).await;
        let text = reply(&filled, &values, json!({ "username": user })).body.to_string();
        cases.push(("fill", format!("{} leak={}", outcome_code(&filled), text.contains(pass))));
        if std::env::var("AV_E2E_KEEP").is_err() {
            cases.push(("fill and submit", outcome_code(&run(program, &submit, &home(), &values).await)));
        }
        for (name, code) in &cases {
            println!("{name}: {code}");
        }
        let code =
            |name: &str| cases.iter().find(|(case, _)| *case == name).map(|(_, code)| code.as_str()).unwrap_or("");
        assert_eq!(code("precheck"), "ok");
        assert!(code("other site").starts_with("origin_mismatch"));
        assert!(code("password into text").starts_with("not_a_password_field"));
        assert!(code("missing ref").starts_with("ref_not_found"));
        assert!(code("submit is not a button").starts_with("not_a_button"));
        assert!(code("no tab").starts_with("tab_not_found"));
        assert!(code("exact, other path").starts_with("origin_mismatch"));
        assert!(code("exact, same path").starts_with("filled"));
        assert!(code("fill").starts_with("filled") && code("fill").ends_with("leak=false"));
        if std::env::var("AV_E2E_RO_TAB").is_ok() {
            assert!(code("read-only tab").starts_with("tab_read_only"));
        }
        if std::env::var("AV_E2E_KEEP").is_err() {
            assert!(code("fill and submit").contains("submitted=true"));
        }
    }

    /// Stripe's public test card into the Stripe payment frame. `AV_E2E_SITE` is the host of the
    /// checkout page.
    #[tokio::test]
    #[ignore = "needs a browser tab"]
    async fn live_card() {
        let values = Values::new()
            .with(FieldKind::Number, Some("4242424242424242"))
            .with(FieldKind::Exp, Some("12/34"))
            .with(FieldKind::Code, Some("123"));
        let target = Target {
            tab: tab_named(env("AV_E2E_TAB")),
            refs: BTreeMap::from([
                (FieldKind::Number, env("AV_E2E_NUMBER_REF")),
                (FieldKind::Exp, env("AV_E2E_EXP_REF")),
                (FieldKind::Code, env("AV_E2E_CODE_REF")),
            ]),
            submit: None,
        };
        let shop =
            |host: &str| Rule::card(Website { uri: format!("https://{host}"), match_type: Some(UriMatchType::Host) });
        let program = crate::browse::program(None);
        let wrong = run(program.as_deref(), &target, &shop("example.com"), &values).await;
        println!("other site: {}", outcome_code(&wrong));
        let outcome = run(program.as_deref(), &target, &shop(&env("AV_E2E_SITE")), &values).await;
        println!("fill: {}", outcome_code(&outcome));
        assert!(outcome_code(&wrong).starts_with("origin_mismatch"));
        assert!(outcome.is_ok());
    }

    /// A dummy identity into a public form. \`AV_E2E_SITE\` is the host of the form page, and
    /// \`AV_E2E_TOKEN_FILE\` has five lines: first name, last name, email, phone, address.
    #[tokio::test]
    #[ignore = "needs a browser tab"]
    async fn live_identity() {
        let tokens = std::fs::read_to_string(env("AV_E2E_TOKEN_FILE")).unwrap();
        let lines: Vec<&str> = tokens.lines().collect();
        let kinds =
            [FieldKind::FirstName, FieldKind::LastName, FieldKind::Email, FieldKind::Phone, FieldKind::Address1];
        let names =
            ["AV_E2E_FIRST_REF", "AV_E2E_LAST_REF", "AV_E2E_EMAIL_REF", "AV_E2E_PHONE_REF", "AV_E2E_ADDRESS_REF"];
        let values =
            kinds.iter().zip(&lines).fold(Values::identity(), |values, (kind, line)| values.with(*kind, Some(line)));
        let target = Target {
            tab: tab_named(env("AV_E2E_TAB")),
            refs: kinds.iter().zip(names).map(|(kind, name)| (*kind, env(name))).collect(),
            submit: None,
        };
        let site = |host: &str| {
            Rule::identity(Website { uri: format!("https://{host}"), match_type: Some(UriMatchType::Host) })
        };
        let program = crate::browse::program(None);
        let wrong = run(program.as_deref(), &target, &site("example.com"), &values).await;
        println!("other site: {}", outcome_code(&wrong));
        let outcome = run(program.as_deref(), &target, &site(&env("AV_E2E_SITE")), &values).await;
        let text = reply(&outcome, &values, json!({ "name": "Dummy identity" })).body.to_string();
        let leak = lines.iter().any(|line| text.contains(line));
        println!("fill: {} leak={leak}", outcome_code(&outcome));
        assert!(outcome_code(&wrong).starts_with("origin_mismatch"));
        assert!(outcome.is_ok());
        assert!(!leak);
    }
}

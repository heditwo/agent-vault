//! The text of an approval prompt. The person decides from this text alone, so each part has
//! its own length limit: a long value from the agent can shorten only itself, never push the
//! site or the item out of the prompt.

use agent_vault_protocol::Parts;

use crate::vault::Kind;

/// The longest prompt that the phone and the desktop app show in full.
const MAX_PROMPT: usize = 240;
pub const MAX_REASON: usize = 160;
const MAX_HOST: usize = 64;
const MAX_NAME: usize = 40;
const MAX_LABEL: usize = 46;

/// The facts of a prompt (`Parts::facts`): what an approval gives that the other parts do not
/// say.
pub const GIVES_CODES: &str = "Also gives the one-time codes.";
pub const REPLACES_KEY: &str = "Replaces the saved TOTP key.";
pub const GIVES_CURRENT: &str = "Also fills the current password.";
pub const SAVES_KEY: &str = "Saves a TOTP key with the new login.";
pub const NOT_ENCRYPTED: &str = "The page is not encrypted (http).";

/// Control characters can change what a terminal shows, line and paragraph separators break a
/// line, text-direction characters can change the order of what a person reads, and the other
/// characters here show nothing: Unicode format characters, default-ignorable characters, and
/// blanks that are not white space. Joiners and
/// variation selectors go too, so an emoji sequence shows as its separate visible parts.
pub fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061c}'
                | '\u{06dd}'
                | '\u{070f}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08e2}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

/// True when the text shows as it is: no line breaks and no hidden characters.
pub fn is_plain(text: &str) -> bool {
    !text.chars().any(is_hidden)
}

/// Makes text from an agent safe to show: one line, no hidden characters.
pub fn clean(text: &str, max_chars: usize) -> String {
    let visible: String =
        text.chars().map(|c| if c.is_whitespace() { ' ' } else { c }).filter(|c| !is_hidden(*c)).collect();
    visible.split(' ').filter(|word| !word.is_empty()).collect::<Vec<_>>().join(" ").chars().take(max_chars).collect()
}

/// A name or user name for the prompt, with `…` at the end when it is cut.
pub fn name(text: &str) -> String {
    keep_start(&clean(text, usize::MAX), MAX_NAME)
}

fn keep_start(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut kept: String = text.chars().take(max - 1).collect();
    kept.push('…');
    kept
}

/// The end of a host name is the part that says who owns it, so that is the part to keep.
fn keep_end(text: &str, max: usize) -> String {
    let length = text.chars().count();
    if length <= max {
        return text.to_owned();
    }
    let kept: String = text.chars().skip(length - (max - 1)).collect();
    format!("…{kept}")
}

/// The request as the broker shows it: `parts` for an app that shows each part in its own
/// place, and `line` for an app older than `parts`, `[caller] host: summary. facts Reason:
/// reason`. The broker makes `summary` and `item` from bounded parts, so the line before the
/// facts is shorter than `MAX_PROMPT`. Only the reason is cut: to `MAX_PROMPT` characters, plus
/// the length of the facts, which are never cut.
pub struct Shown {
    pub line: String,
    pub parts: Parts,
}

pub fn compose(
    kind: &str,
    caller: Option<&str>,
    host: &str,
    summary: &str,
    item: &str,
    reason: &str,
    facts: &[&str],
) -> Shown {
    let caller = caller.map(|caller| keep_start(&clean(caller, usize::MAX), MAX_LABEL));
    let host = keep_end(host, MAX_HOST);
    let mut line = String::new();
    if let Some(caller) = &caller {
        line.push_str(&format!("[{caller}] "));
    }
    line.push_str(&format!("{host}: {summary}. "));
    let mut line: String = line.chars().take(MAX_PROMPT).collect();
    let facts_length: usize = facts.iter().map(|fact| fact.chars().count() + 1).sum();
    for fact in facts {
        line.push_str(fact);
        line.push(' ');
    }
    line.push_str("Reason: ");
    let room = (MAX_PROMPT + facts_length).saturating_sub(line.chars().count());
    line.push_str(&keep_start(reason, room.max(1)));
    Shown {
        line,
        parts: Parts {
            kind: kind.to_owned(),
            caller: caller.unwrap_or_default(),
            host,
            item: item.to_owned(),
            reason: reason.to_owned(),
            facts: facts.iter().map(|fact| (*fact).to_owned()).collect(),
        },
    }
}

/// The fact line for the frames of a card or identity fill. The frame origin comes from the page,
/// so each host gets the same cleaning and limit as the site.
pub fn frames(kind: Kind, origins: &[String]) -> Option<String> {
    let label = if kind == Kind::Identity { "Address fields in" } else { "Card fields in" };
    let hosts: Vec<String> = origins
        .iter()
        .map(|origin| keep_end(&clean(origin.strip_prefix("https://").unwrap_or(origin), usize::MAX), MAX_HOST))
        .collect();
    (!hosts.is_empty()).then(|| format!("{label}: {}", hosts.join(", ")))
}

pub fn last4(number: &str) -> String {
    let digits: Vec<char> = number.chars().filter(char::is_ascii_digit).collect();
    digits[digits.len().saturating_sub(4)..].iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_show_each_host_on_one_line() {
        let origins = ["https://flex.cybersource.com".to_owned(), "https://js.stripe.com".to_owned()];
        assert_eq!(
            frames(Kind::Card, &origins).as_deref(),
            Some("Card fields in: flex.cybersource.com, js.stripe.com")
        );
        assert_eq!(frames(Kind::Card, &[]), None);
    }

    #[test]
    fn identity_frames_have_their_own_label() {
        let origins = ["https://js.stripe.com".to_owned()];
        assert_eq!(frames(Kind::Identity, &origins).as_deref(), Some("Address fields in: js.stripe.com"));
    }

    #[test]
    fn frames_clean_and_limit_each_host() {
        let long = format!("https://{}.pay.example", "a".repeat(100));
        let line = frames(Kind::Card, &[long, "https://x\u{202e}y.example".to_owned()]).unwrap();
        assert!(is_plain(&line));
        let hosts: Vec<&str> = line.trim_start_matches("Card fields in: ").split(", ").collect();
        assert_eq!(hosts[0].chars().count(), MAX_HOST);
        assert!(hosts[0].starts_with('…') && hosts[0].ends_with(".pay.example"));
        assert_eq!(hosts[1], "xy.example");
    }
}

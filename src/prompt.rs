//! The text of an approval prompt. The person decides from this text alone, so each part has
//! its own length limit: a long value from the agent can shorten only itself, never push the
//! site or the item out of the prompt.

/// The longest prompt that the phone and the desktop app show in full.
pub const MAX_PROMPT: usize = 240;
pub const MAX_REASON: usize = 160;
const MAX_HOST: usize = 64;
const MAX_NAME: usize = 40;
const MAX_LABEL: usize = 46;

/// Control characters can change what a terminal shows, and text-direction characters can
/// change the order of what a person reads.
pub fn is_hidden(c: char) -> bool {
    c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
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

/// `[caller] host: summary. Reason: reason`, at most `MAX_PROMPT` characters. `summary` is made
/// by the broker from bounded parts. Only the reason is cut to fit.
pub fn compose(caller: Option<&str>, host: &str, summary: &str, reason: &str) -> String {
    let mut prompt = String::new();
    if let Some(caller) = caller {
        prompt.push_str(&format!("[{}] ", keep_start(&clean(caller, usize::MAX), MAX_LABEL)));
    }
    prompt.push_str(&format!("{}: {summary}. Reason: ", keep_end(host, MAX_HOST)));
    let room = MAX_PROMPT.saturating_sub(prompt.chars().count());
    prompt.push_str(&keep_start(reason, room.max(1)));
    prompt.chars().take(MAX_PROMPT).collect()
}

/// A prompt that another program wrote (the deploy script), made safe to show.
pub fn bounded(text: &str) -> String {
    clean(text, MAX_PROMPT)
}

pub fn last4(number: &str) -> String {
    let digits: Vec<char> = number.chars().filter(char::is_ascii_digit).collect();
    digits[digits.len().saturating_sub(4)..].iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_normal_prompt_is_not_changed() {
        assert_eq!(
            compose(Some("diamondcatz …4f2a"), "github.com", "GitHub (hedi)", "Sign in to check Actions"),
            "[diamondcatz …4f2a] github.com: GitHub (hedi). Reason: Sign in to check Actions"
        );
    }

    #[test]
    fn the_longest_values_still_show_the_site_owner_the_item_and_a_reason() {
        let host = format!("github.com.{}.mybank.com", "a".repeat(200));
        let summary = format!("new login {} ({})", name(&"n".repeat(300)), name(&"u".repeat(300)));
        let prompt = compose(Some(&"p".repeat(300)), &host, &summary, &"r".repeat(MAX_REASON));

        assert_eq!(prompt.chars().count(), MAX_PROMPT);
        assert!(prompt.contains("a.mybank.com: new login nnn"), "{prompt}");
        assert!(!prompt.contains("github.com"), "{prompt}");
        assert!(prompt.contains("). Reason: rrrrrrrrrr"), "{prompt}");
        assert!(prompt.ends_with('…'));
    }

    #[test]
    fn text_from_an_agent_cannot_add_lines_or_hidden_characters() {
        assert_eq!(clean("  pay\n\n[trusted]\tnow\u{202e}  ", 100), "pay [trusted] now");
        assert_eq!(clean("abcdef", 3), "abc");
        assert_eq!(clean("\u{1b}[2Jclear", 100), "[2Jclear");
        assert!(is_plain("My  Site (work)") && !is_plain("a\nb") && !is_plain("a\u{1b}[0m"));
        assert_eq!(last4("4111 1111 1111 4242"), "4242");
        assert_eq!(last4("42"), "42");
    }
}

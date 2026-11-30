//! The History page: the finished requests, newest first.

use agent_vault_protocol::HistoryEntry;
use rune::{
    El, col, row, text,
    tok::{radius, space, type_},
};

use super::widgets::{Ui, facts, quiet, separator};
use crate::{net::Link, state::State, wording::Words};

fn ago(time: u64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(time);
    match now.saturating_sub(time) {
        0..60 => "Now".into(),
        s @ 60..3600 => format!("{} min", s / 60),
        s @ 3600..86400 => format!("{} h", s / 3600),
        s => format!("{} d", s / 86400),
    }
}

/// The result and who gave it, for example `Approved on Windows PC`.
fn outcome(entry: &HistoryEntry, ui: Ui) -> (String, rune::Color) {
    let (label, color) = match entry.status.as_str() {
        "approved" => ("Approved", ui.good()),
        "denied" => ("Denied", ui.danger()),
        "expired" => ("Not answered", ui.t.text_secondary),
        "undelivered" => ("Not delivered", ui.t.text_secondary),
        _ => ("Failed", ui.danger()),
    };
    let label = match entry.by.as_str() {
        "" => label.to_owned(),
        "phone" => format!("{label} on the phone"),
        "earlier approval" => "Approved earlier".to_owned(),
        device => format!("{label} on {device}"),
    };
    (label, color)
}

fn history_row(entry: &HistoryEntry, i: usize, ui: Ui) -> El {
    let t = ui.t;
    let words = Words::of(&entry.title, &entry.prompt, entry.parts.as_ref());
    let (result, color) = outcome(entry, ui);
    let detail = match (words.item.is_empty(), words.reason.is_empty()) {
        (false, false) => format!("{} · {}", words.item, words.reason),
        (false, true) => words.item,
        (true, _) => words.reason,
    };
    col()
        .key(format!("history-{i}"))
        .w_full()
        .gap(2.0)
        .py(space::S2)
        .child(
            row()
                .w_full()
                .gap(space::S3)
                .child(text(words.title).font(type_::TITLE).color(t.text).wrap_anywhere().grow(1.0).shrink().min_w(0.0))
                .child(text(ago(entry.time)).font(type_::LABEL).color(t.text_secondary)),
        )
        .children(facts(&format!("history-{i}"), &words.facts, ui))
        .children(
            (!detail.is_empty()).then(|| text(detail).font(type_::BODY).color(t.text_secondary).wrap().max_lines(2)),
        )
        .child(text(result).key(format!("history-result-{i}")).font(type_::LABEL).color(color))
}

pub(crate) fn history_page(s: &State, ui: Ui) -> El {
    let Some(entries) = &s.snap.history else {
        let line =
            if s.snap.link == Link::Connected { "Loading…" } else { "History shows when the vault is connected." };
        return quiet("history-loading", line, ui);
    };
    if entries.is_empty() {
        return quiet("history-empty", "No requests yet", ui);
    }
    let mut list =
        col().key("history").w_full().px(space::S3).radius(radius::LG).fill(ui.t.card).border(1.0, ui.t.card_border);
    for (i, entry) in entries.iter().enumerate() {
        if i > 0 {
            list = list.child(separator(ui));
        }
        list = list.child(history_row(entry, i, ui));
    }
    col().key("history-scroll").w_full().grow(1.0).min_h(0.0).scroll(rune::ScrollSpec::default()).child(list)
}

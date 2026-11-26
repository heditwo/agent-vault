//! The History page: the finished requests, newest first.

use agent_vault_protocol::HistoryEntry;
use rune::{
    El, col, el, row, spacer, text,
    tok::{Theme, radius, space, type_},
};

use crate::state::State;

fn ago(time: u64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(time);
    match now.saturating_sub(time) {
        0..60 => "just now".into(),
        s @ 60..3600 => format!("{} min ago", s / 60),
        s @ 3600..86400 => format!("{} h ago", s / 3600),
        s => format!("{} d ago", s / 86400),
    }
}

fn history_row(entry: &HistoryEntry, i: usize, t: Theme) -> El {
    let (label, color) = match entry.status.as_str() {
        "approved" => ("Approved", rune::oklch(0.7, 0.17, 150.0)),
        "denied" => ("Denied", rune::oklch(0.65, 0.2, 25.0)),
        "expired" => ("Expired", t.text_secondary),
        "undelivered" => ("Not delivered", t.text_secondary),
        _ => ("Error", rune::oklch(0.65, 0.2, 25.0)),
    };
    let by = match entry.by.as_str() {
        "" => String::new(),
        "phone" => " · on phone".into(),
        "earlier approval" => " · earlier approval".into(),
        device => format!(" · on {device}"),
    };
    col()
        .key(format!("history-{i}"))
        .w_full()
        .gap(2.0)
        .py(space::S2)
        .child(
            row()
                .w_full()
                .gap(space::S2)
                .center_y()
                .child(
                    row()
                        .px(6.0)
                        .h(18.0)
                        .center()
                        .radius(9.0)
                        .fill(color.alpha(0.16))
                        .child(text(label).font(type_::LABEL).color(color)),
                )
                .child(text(entry.title.clone()).font(type_::LABEL).color(t.text).truncate())
                .child(spacer())
                .child(text(format!("{}{by}", ago(entry.time))).font(type_::LABEL).color(t.text_secondary)),
        )
        .child(text(entry.prompt.clone()).font(type_::LABEL).color(t.text_secondary).wrap().max_lines(2))
}

pub(crate) fn history_page(s: &State, t: Theme) -> El {
    let Some(entries) = &s.snap.history else {
        return text("Loading…").key("history-loading").font(type_::BODY).color(t.text_secondary);
    };
    if entries.is_empty() {
        return text("No finished requests yet.").key("history-empty").font(type_::BODY).color(t.text_secondary);
    }
    let mut list =
        col().key("history").w_full().px(space::S3).radius(radius::LG).fill(t.card).border(1.0, t.card_border);
    for (i, entry) in entries.iter().enumerate() {
        if i > 0 {
            list = list.child(el().w_full().h(1.0).fill(t.separator));
        }
        list = list.child(history_row(entry, i, t));
    }
    col().key("history-scroll").w_full().grow(1.0).min_h(0.0).scroll(rune::ScrollSpec::default()).child(list)
}

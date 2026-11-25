//! agent-vault desktop: approve agent requests from the tray with Windows Hello.
//! `cargo run -- --snap target/pending.png --scene pending` renders the window headless.

#![cfg_attr(windows, windows_subsystem = "windows")]

mod hello;
mod install;
mod net;

use std::sync::{Arc, Mutex};

use agent_vault_protocol::Item;
use net::{Command, Link, Snapshot};
use rune::tok::{self, Theme, radius, space, type_};
use rune::{
    App, AppSpec, Cx, El, OverlayHandle, OverlaySpec, TextEdit, Tray, TrayEvent, TrayIcon, TrayItem, TraySpec, col, el,
    row, spacer, text, text_input,
};
use tokio::sync::mpsc::UnboundedSender;

const APP_ID: &str = "agent-vault.desktop";

trait Sends {
    fn commands(&self) -> Option<&UnboundedSender<Command>>;
    fn send(&self, command: Command) {
        if let Some(commands) = self.commands() {
            let _ = commands.send(command);
        }
    }
}

#[derive(Default)]
struct State {
    snap: Snapshot,
    ticket: TextEdit,
    commands: Option<UnboundedSender<Command>>,
}

impl Sends for State {
    fn commands(&self) -> Option<&UnboundedSender<Command>> {
        self.commands.as_ref()
    }
}

#[derive(Default)]
struct Card {
    snap: Snapshot,
    commands: Option<UnboundedSender<Command>>,
}

impl Sends for Card {
    fn commands(&self) -> Option<&UnboundedSender<Command>> {
        self.commands.as_ref()
    }
}

fn button<S: 'static>(key: String, label: &str, primary: bool, enabled: bool, t: Theme, dark: bool, f: impl Fn(&mut S) + 'static) -> El {
    let fill = if primary { tok::accent(0, dark) } else { t.card };
    let color = if primary { rune::oklch(0.99, 0.0, 0.0) } else { t.text };
    let b = row()
        .key(key)
        .role("button")
        .label(label)
        .h(30.0)
        .px(space::S3)
        .center()
        .radius(radius::MD)
        .fill(fill)
        .border(1.0, if primary { fill } else { t.card_border })
        .opacity(if enabled { 1.0 } else { 0.5 })
        .child(text(label.to_owned()).font(type_::LABEL).color(color));
    if enabled { b.hover(t.hover).on_press(f) } else { b }
}

fn request<S: Sends + 'static>(item: &Item, snap: &Snapshot, t: Theme, dark: bool) -> El {
    let idle = snap.busy.is_none() && snap.link == Link::Connected;
    let working = snap.busy.as_deref() == Some(item.id.as_str());
    let (approve, deny) = (item.id.clone(), item.id.clone());
    col()
        .key(format!("request-{}", item.id))
        .w_full()
        .gap(space::S2)
        .px(space::S3).py(space::S3)
        .radius(radius::LG)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(text(item.title.clone()).font(type_::TITLE).color(t.text))
        .child(text(item.prompt.clone()).font(type_::BODY).color(t.text_secondary).wrap().max_lines(4))
        .child(
            row()
                .gap(space::S2)
                .center_y()
                .child(button::<S>(
                    format!("approve-{}", item.id),
                    if working { "Waiting for Windows Hello…" } else { "Approve" },
                    true,
                    idle,
                    t,
                    dark,
                    move |s| s.send(Command::Approve(approve.clone())),
                ))
                .child(button::<S>(format!("deny-{}", item.id), "Deny", false, idle, t, dark, move |s| {
                    s.send(Command::Deny(deny.clone()))
                })),
        )
}

fn status(snap: &Snapshot, t: Theme) -> El {
    let (label, color) = match &snap.link {
        Link::Starting => ("Starting".to_owned(), t.text_secondary),
        Link::NotPaired => ("Not paired".to_owned(), rune::oklch(0.75, 0.15, 75.0)),
        Link::Connecting => ("Connecting".to_owned(), t.text_secondary),
        Link::Connected => ("Connected".to_owned(), rune::oklch(0.7, 0.17, 150.0)),
        Link::Offline(_) => ("Offline".to_owned(), rune::oklch(0.65, 0.2, 25.0)),
    };
    row()
        .key("status")
        .gap(space::S1)
        .center_y()
        .child(el().size(8.0, 8.0).radius(4.0).fill(color))
        .child(text(label).font(type_::LABEL).color(t.text_secondary))
}

fn setup(s: &State, t: Theme, dark: bool) -> El {
    let busy = s.snap.busy.as_deref() == Some("pair");
    let ready = !busy && s.ticket.text.trim().starts_with("av1.");
    col()
        .key("setup")
        .w_full()
        .gap(space::S3)
        .px(space::S3).py(space::S3)
        .radius(radius::LG)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(text("Pair this PC with your vault").font(type_::TITLE).color(t.text))
        .child(
            text("1. Over SSH, run:  agent-vault device add\n2. Paste the ticket it shows here.\n3. Confirm with Windows Hello.")
                .font(type_::BODY)
                .color(t.text_secondary)
                .wrap(),
        )
        .child(
            el().key("ticket-field")
                .w_full()
                .h(32.0)
                .px(space::S2)
                .radius(radius::MD)
                .fill(t.bg)
                .border(1.0, t.card_border)
                .center_y()
                .child(
                    text_input(&s.ticket, type_::BODY)
                        .key("ticket")
                        .label("Ticket")
                        .single_line()
                        .w_full()
                        .placeholder("av1.…", t.text_secondary)
                        .color(t.text)
                        .on_edit(|s: &mut State| &mut s.ticket)
                        .on_submit(|s: &mut State, _| {
                            if s.ticket.text.trim().starts_with("av1.") && s.snap.busy.is_none() {
                                s.send(Command::Pair(s.ticket.text.trim().to_owned()));
                            }
                        }),
                ),
        )
        .child(button::<State>(
            "pair".into(),
            if busy { "Waiting for Windows Hello…" } else { "Pair with Windows Hello" },
            true,
            ready,
            t,
            dark,
            |s| s.send(Command::Pair(s.ticket.text.trim().to_owned())),
        ))
}

fn view(s: &State, cx: &mut Cx<State>) -> El {
    let dark = cx.system_dark();
    let t = tok::theme(dark);
    let mut body = col().key("body").w_full().gap(space::S3);
    if s.snap.link == Link::NotPaired || s.snap.busy.as_deref() == Some("pair") {
        body = body.child(setup(s, t, dark));
    } else if s.snap.items.is_empty() {
        let note = match &s.snap.link {
            Link::Offline(reason) => reason.clone(),
            _ => "No requests. New requests show here and in the corner of the screen.".into(),
        };
        body = body.child(text(note).key("empty").font(type_::BODY).color(t.text_secondary).wrap());
    } else {
        for item in &s.snap.items {
            body = body.child(request::<State>(item, &s.snap, t, dark));
        }
    }
    if let Some(message) = &s.snap.message {
        body = body.child(text(message.clone()).key("message").font(type_::BODY).color(t.text_secondary).wrap());
    }
    col()
        .key("window")
        .w_full()
        .h_full()
        .fill(t.bg)
        .px(space::S6).py(space::S6)
        .gap(space::S3)
        .child(
            row()
                .w_full()
                .center_y()
                .child(text("agent-vault").font(type_::TITLE).color(t.text))
                .child(spacer())
                .child(status(&s.snap, t)),
        )
        .child(body)
        .child(spacer())
        .child(text(format!("Version {}", install::version())).key("version").font(type_::LABEL).color(t.text_secondary))
}

fn card(c: &Card, cx: &mut Cx<Card>) -> El {
    let dark = cx.system_dark();
    let t = tok::theme(dark);
    let Some(first) = c.snap.items.first() else {
        return el().key("card").w_full().h_full();
    };
    let mut inner = col()
        .w_full()
        .gap(space::S2)
        .px(space::S2).py(space::S2)
        .radius(radius::LG + 4.0)
        .fill(t.bg)
        .border(1.0, t.card_border)
        .shadow(8.0, 24.0, t.shadow)
        .child(request::<Card>(first, &c.snap, t, dark));
    if c.snap.items.len() > 1 {
        inner = inner.child(
            text(format!("{} more open requests", c.snap.items.len() - 1)).font(type_::LABEL).color(t.text_secondary),
        );
    }
    if let Some(message) = &c.snap.message {
        inner = inner.child(text(message.clone()).font(type_::LABEL).color(t.text_secondary).wrap());
    }
    col().key("card").w_full().h_full().justify_end().child(inner)
}

fn sample(s: &mut State) {
    s.snap.link = Link::Connected;
    s.snap.items = vec![
        Item {
            id: "a1".into(),
            title: "Agent wants a password".into(),
            prompt: "[diamondcatz …4f2a] github.com: GitHub (hedi). Reason: Sign in to check Actions".into(),
            expires_in: 170,
        },
        Item {
            id: "b2".into(),
            title: "Agent wants a card (one use)".into(),
            prompt: "[shop …9c1d] shop.example: card Visa (Visa •••• 4242). Reason: Pay for order 1234".into(),
            expires_in: 140,
        },
    ];
}

fn tray_icon(alert: bool) -> TrayIcon {
    const SIZE: u32 = 32;
    let center = (SIZE as f32 - 1.0) * 0.5;
    let rgb = if alert { [235, 87, 68] } else { [34, 170, 90] };
    let mut pixels = vec![0u8; (SIZE * SIZE * 4) as usize];
    for y in 0..SIZE {
        for x in 0..SIZE {
            let (dx, dy) = (x as f32 - center, y as f32 - center);
            let body = (y >= 14 && y <= 27 && dx.abs() <= 10.0) as u8 as f32;
            let arc = dy < 0.0 || y < 15;
            let ring = if arc { (1.6 - ((dx * dx + (y as f32 - 14.0).powi(2)).sqrt() - 7.0).abs()).clamp(0.0, 1.0) } else { 0.0 };
            let ring = if y <= 14 { ring } else { 0.0 };
            let alpha = (body.max(ring) * 255.0) as u8;
            let i = ((y * SIZE + x) * 4) as usize;
            pixels[i..i + 4].copy_from_slice(&[rgb[0], rgb[1], rgb[2], alpha]);
        }
    }
    TrayIcon::rgba(SIZE, SIZE, pixels)
}

fn main() {
    let headless = std::env::args().any(|a| a.starts_with("--snap") || a.starts_with("--tree") || a == "--list-scenes" || a.starts_with("--script"));
    if !headless {
        let after_update = std::env::args().any(|a| a == "--after-update");
        let mut claimed = false;
        if !install::prepare(|| {
            claimed = rune::single_instance(APP_ID);
            claimed
        }) {
            return;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(if after_update { 15 } else { 0 });
        while !claimed {
            claimed = rune::single_instance(APP_ID);
            if claimed || std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        if !claimed {
            return;
        }
    }

    let mut app = App::new(AppSpec::<State> {
        scenes: &[
            ("setup", |s| s.snap.link = Link::NotPaired),
            ("pending", sample),
            ("empty", |s| s.snap.link = Link::Connected),
            ("offline", |s| s.snap.link = Link::Offline("Cannot reach the vault: timed out".into())),
        ],
        ..AppSpec::new("agent-vault", (420.0, 460.0), State::default, view)
    })
    .keep_running()
    .windowless();
    if headless {
        return app.run();
    }

    let overlay: OverlayHandle<Card> = app.overlay(
        OverlaySpec {
            name: "agent-vault-request",
            size: (380.0, 230.0),
            edge: rune::ScreenEdge::Bottom,
            margin: 16.0,
            align: rune::Align::End,
            inset: 16.0,
            interactive: true,
            view: card,
        },
        Card::default(),
    );

    let window = app.handle();
    let opened_for_setup = Arc::new(Mutex::new(false));
    let (publish_window, publish_overlay, opened) = (window.clone(), overlay.clone(), opened_for_setup.clone());
    let commands = net::start(Box::new(move |snap: Snapshot| {
        if snap.link == Link::NotPaired {
            let mut opened = opened.lock().unwrap();
            if !*opened {
                *opened = true;
                publish_window.open();
            }
        }
        if snap.items.is_empty() { publish_overlay.hide() } else { publish_overlay.show() }
        let for_overlay = snap.clone();
        publish_overlay.update(move |c, _| c.snap = for_overlay);
        publish_window.update(move |s, _| s.snap = snap);
    }));
    let (to_window, to_overlay) = (commands.clone(), commands);
    window.update(move |s, _| s.commands = Some(to_window));
    overlay.update(move |c, _| c.commands = Some(to_overlay));

    let tray_window = window.clone();
    let tray = Tray::new(
        TraySpec::new(APP_ID, "agent-vault", tray_icon(false))
            .tooltip("agent-vault: approvals")
            .menu(vec![TrayItem::action("open", "Open agent-vault"), TrayItem::Separator, TrayItem::action("quit", "Quit")]),
        move |event| match event {
            TrayEvent::Activate { .. } => tray_window.open(),
            TrayEvent::Menu(id) if id == "open" => tray_window.open(),
            TrayEvent::Menu(id) if id == "quit" => tray_window.quit(),
            _ => {}
        },
    );
    let _tray = tray.ok();
    app.run();
}

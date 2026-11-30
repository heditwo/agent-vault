//! The requests that wait for an answer, as the desktop apps list them.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use agent_vault_protocol::{Item, Parts};
use tokio::sync::oneshot;

use crate::{approvals::Answer, prompt::Shown};

struct Open {
    title: String,
    prompt: String,
    parts: Parts,
    expires: Instant,
    /// Taken by the first answer, so a second one finds nothing to answer.
    answer: Option<oneshot::Sender<Answer>>,
}

impl Open {
    fn waits(&self, now: Instant) -> bool {
        self.answer.is_some() && self.expires > now
    }
}

#[derive(Default)]
pub struct OpenRequests(Mutex<HashMap<String, Open>>);

impl OpenRequests {
    pub fn insert(&self, id: &str, title: &str, shown: &Shown, expires_in: Duration) -> oneshot::Receiver<Answer> {
        let (answer, receiver) = oneshot::channel();
        let now = Instant::now();
        let mut open = self.0.lock().unwrap();
        open.retain(|_, item| item.expires > now);
        open.insert(
            id.to_owned(),
            Open {
                title: title.to_owned(),
                prompt: shown.line.clone(),
                parts: shown.parts.clone(),
                expires: now + expires_in,
                answer: Some(answer),
            },
        );
        receiver
    }

    pub fn remove(&self, id: &str) -> bool {
        self.0.lock().unwrap().remove(id).is_some()
    }

    pub fn is_waiting(&self, id: &str) -> bool {
        self.0.lock().unwrap().get(id).is_some_and(|item| item.waits(Instant::now()))
    }

    /// Gives the answer to the request. False when it was answered before or it expired.
    pub fn answer(&self, id: &str, status: &str, by: &str) -> bool {
        let now = Instant::now();
        let sender =
            self.0.lock().unwrap().get_mut(id).filter(|item| item.waits(now)).and_then(|item| item.answer.take());
        sender.is_some_and(|sender| sender.send((status.to_owned(), by.to_owned())).is_ok())
    }

    /// The requests that wait, the one that expires first at the start.
    pub fn list(&self) -> Vec<Item> {
        let now = Instant::now();
        let open = self.0.lock().unwrap();
        let mut waiting: Vec<(&String, &Open)> = open.iter().filter(|(_, item)| item.waits(now)).collect();
        waiting.sort_by_key(|(_, item)| item.expires);
        waiting
            .into_iter()
            .map(|(id, item)| Item {
                id: id.clone(),
                title: item.title.clone(),
                prompt: item.prompt.clone(),
                expires_in: item.expires.saturating_duration_since(now).as_secs(),
                parts: Some(item.parts.clone()),
            })
            .collect()
    }
}

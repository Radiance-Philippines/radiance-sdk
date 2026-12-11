//! **Radiance Board** (`https://board.radianceph.com`) REST API, `/api/v1`, for apps that report their work to the
//! Board: create cards, comment, attach files, move them, ask for review.
//!
//! A token is a personal access token from Board → Settings → API tokens; it acts as its owner inside one
//! organization (read or read + write). The full contract is the Board's own `GET /api/v1/openapi.json`.
//!
//! ```no_run
//! # async fn demo() -> Result<(), radiance_board::Error> {
//! use radiance_board::{Board, NewCard};
//!
//! let board = Board::new(std::env::var("BOARD_TOKEN").unwrap_or_default())?;
//! let card = board.create_card(108, &NewCard::new("Nightly backup failed", "The 03:00 run exited 1. Done when it runs.")).await?;
//! board.comment(card.id(), "Log: /srv/data/backups/run.log").await?;
//! # Ok(()) }
//! ```

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// The Board's API.
pub const BASE_URL: &str = "https://board.radianceph.com/api/v1";

/// What can go wrong.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The Board answered with an error: 401 (token), 403 (read-only token or no right), 404, 422 (`errors` has the
    /// fields), 429 (`retry_after` seconds).
    #[error("board HTTP {status}: {message}")]
    Api {
        /// HTTP status.
        status: u16,
        /// The Board's message.
        message: String,
        /// Field errors (422).
        errors: Option<serde_json::Value>,
        /// Seconds to wait (429).
        retry_after: Option<u64>,
    },
    /// The Board could not be reached.
    #[error("board unreachable: {0}")]
    Unreachable(String),
    /// The configuration is wrong.
    #[error("configuration: {0}")]
    Config(String),
}

/// The crate's result type.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// A record: the `data` of an answer.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(transparent)]
pub struct Record(pub serde_json::Value);

impl Record {
    /// Its id (0 when none).
    pub fn id(&self) -> u64 {
        self.0.get("id").and_then(serde_json::Value::as_u64).unwrap_or(0)
    }
    /// A field.
    pub fn get(&self, k: &str) -> Option<&serde_json::Value> {
        self.0.get(k)
    }
}

/// A page: `data` and `meta` (`current_page`, `last_page`, `per_page`, `total`).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Page {
    /// The records.
    pub data: Vec<Record>,
    /// Paging.
    #[serde(default)]
    pub meta: serde_json::Value,
}

impl Page {
    /// Whether a later page exists.
    pub fn has_more(&self) -> bool {
        let n = |k: &str| self.meta.get(k).and_then(serde_json::Value::as_u64).unwrap_or(0);
        n("current_page") < n("last_page")
    }
}

/// A new card: title and description are required (the description says the goal and when it is done).
#[derive(Debug, Clone, Default, Serialize)]
pub struct NewCard {
    /// Title (≤ 200).
    pub title: String,
    /// Description, Markdown (1 to 10 000).
    pub description: String,
    /// Assignees, by member id.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub assignee_ids: Vec<u64>,
    /// Labels of this board.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub label_ids: Vec<u64>,
    /// `none`, `low`, `medium`, `high` or `urgent`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<String>,
    /// YYYY-MM-DD (Asia/Manila).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_on: Option<String>,
    /// YYYY-MM-DD (Asia/Manila).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub due_on: Option<String>,
}

impl NewCard {
    /// A card with a title and a description.
    pub fn new(title: impl Into<String>, description: impl Into<String>) -> Self {
        Self { title: title.into(), description: description.into(), ..Self::default() }
    }
    /// Its priority.
    #[must_use]
    pub fn priority(mut self, p: impl Into<String>) -> Self {
        self.priority = Some(p.into());
        self
    }
    /// Its labels.
    #[must_use]
    pub fn labels(mut self, ids: impl IntoIterator<Item = u64>) -> Self {
        self.label_ids = ids.into_iter().collect();
        self
    }
    /// Its assignees.
    #[must_use]
    pub fn assignees(mut self, ids: impl IntoIterator<Item = u64>) -> Self {
        self.assignee_ids = ids.into_iter().collect();
        self
    }
    /// Its due date.
    #[must_use]
    pub fn due(mut self, ymd: impl Into<String>) -> Self {
        self.due_on = Some(ymd.into());
        self
    }
}

/// The Board client. Cheap to clone.
#[derive(Clone)]
pub struct Board {
    base: String,
    token: String,
    http: reqwest::Client,
}

impl Board {
    /// A client for the Board at [`BASE_URL`].
    pub fn new(token: impl Into<String>) -> Result<Self> {
        Self::with_base(BASE_URL, token)
    }

    /// A client for another Board (`https://…/api/v1`).
    pub fn with_base(base: &str, token: impl Into<String>) -> Result<Self> {
        let token = token.into();
        let base = base.trim().trim_end_matches('/').to_string();
        if token.is_empty() || !(base.starts_with("https://") || base.starts_with("http://127.0.0.1") || base.starts_with("http://localhost")) {
            return Err(Error::Config("a token and an https:// API address are required".into()));
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .user_agent(concat!("radiance-board-rs/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| Error::Config(e.to_string()))?;
        Ok(Self { base, token, http })
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> Result<serde_json::Value> {
        let r = req.bearer_auth(&self.token).header("accept", "application/json").send().await.map_err(|e| Error::Unreachable(e.to_string()))?;
        let status = r.status();
        let retry_after = r.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
        let text = r.text().await.map_err(|e| Error::Unreachable(e.to_string()))?;
        let v: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
        if !status.is_success() {
            return Err(Error::Api {
                status: status.as_u16(),
                message: v.get("message").and_then(|m| m.as_str()).unwrap_or("").to_string(),
                errors: v.get("errors").cloned(),
                retry_after,
            });
        }
        Ok(v)
    }

    fn url(&self, path: &str) -> String {
        format!("{}/{}", self.base, path.trim_start_matches('/'))
    }

    /// `GET` any path, e.g. `get("boards/18", &[])`.
    pub async fn get(&self, path: &str, query: &[(&str, String)]) -> Result<serde_json::Value> {
        self.send(self.http.get(self.url(path)).query(query)).await
    }

    /// `POST`/`PATCH`/`PUT`/`DELETE` any path with a JSON body.
    pub async fn request(&self, method: reqwest::Method, path: &str, body: &serde_json::Value) -> Result<serde_json::Value> {
        let mut req = self.http.request(method, self.url(path));
        if !body.is_null() {
            req = req.json(body);
        }
        self.send(req).await
    }

    async fn record(&self, v: serde_json::Value) -> Result<Record> {
        Ok(Record(v.get("data").cloned().unwrap_or(v)))
    }

    async fn page(&self, path: &str, query: &[(&str, String)]) -> Result<Page> {
        serde_json::from_value(self.get(path, query).await?).map_err(|e| Error::Unreachable(e.to_string()))
    }

    /// The token's owner.
    pub async fn me(&self) -> Result<Record> {
        let v = self.get("me", &[]).await?;
        self.record(v).await
    }

    /// Projects (page 1-based).
    pub async fn projects(&self, page: u32) -> Result<Page> {
        self.page("projects", &[("page", page.to_string())]).await
    }

    /// Boards, of one project or all.
    pub async fn boards(&self, project_id: Option<u64>, page: u32) -> Result<Page> {
        let mut q = vec![("page", page.to_string())];
        if let Some(p) = project_id {
            q.push(("project_id", p.to_string()));
        }
        self.page("boards", &q).await
    }

    /// One board with its lists, labels, custom fields and members (the ids you need for cards).
    pub async fn board(&self, id: u64) -> Result<Record> {
        let v = self.get(&format!("boards/{id}"), &[]).await?;
        self.record(v).await
    }

    /// A board's cards; `filters` are the board filters (`q`, `label`, `assignee`, `priority`, ...).
    pub async fn cards(&self, board_id: u64, filters: &[(&str, String)]) -> Result<Page> {
        self.page(&format!("boards/{board_id}/cards"), filters).await
    }

    /// Open cards assigned to the token's owner.
    pub async fn my_cards(&self, page: u32) -> Result<Page> {
        self.page("my/cards", &[("page", page.to_string())]).await
    }

    /// One card.
    pub async fn card(&self, id: u64) -> Result<Record> {
        let v = self.get(&format!("cards/{id}"), &[]).await?;
        self.record(v).await
    }

    /// A new card at the end of a list.
    pub async fn create_card(&self, list_id: u64, card: &NewCard) -> Result<Record> {
        let body = serde_json::to_value(card).map_err(|e| Error::Config(e.to_string()))?;
        let v = self.request(reqwest::Method::POST, &format!("lists/{list_id}/cards"), &body).await?;
        self.record(v).await
    }

    /// Changes card fields (`title`, `description`, `priority`, `due_on`, `percent_done`, `label_ids`, ...).
    pub async fn update_card(&self, id: u64, fields: &serde_json::Value) -> Result<Record> {
        let v = self.request(reqwest::Method::PATCH, &format!("cards/{id}"), fields).await?;
        self.record(v).await
    }

    /// Moves a card to a list (at the end, or at `position`).
    pub async fn move_card(&self, id: u64, list_id: u64, position: Option<u32>) -> Result<Record> {
        let mut body = serde_json::json!({ "list_id": list_id });
        if let Some(p) = position {
            body["position"] = p.into();
        }
        let v = self.request(reqwest::Method::POST, &format!("cards/{id}/move"), &body).await?;
        self.record(v).await
    }

    /// A comment (≤ 5000 characters, Markdown).
    pub async fn comment(&self, card_id: u64, body: &str) -> Result<Record> {
        let v = self.request(reqwest::Method::POST, &format!("cards/{card_id}/comments"), &serde_json::json!({ "body": body })).await?;
        self.record(v).await
    }

    /// Attaches a file.
    pub async fn attach(&self, card_id: u64, file_name: &str, bytes: Vec<u8>, mime: &str) -> Result<Record> {
        let part = reqwest::multipart::Part::bytes(bytes).file_name(file_name.to_string()).mime_str(mime).map_err(|e| Error::Config(e.to_string()))?;
        let form = reqwest::multipart::Form::new().part("file", part);
        let v = self.send(self.http.post(self.url(&format!("cards/{card_id}/attachments"))).multipart(form)).await?;
        self.record(v).await
    }

    /// A checklist with items.
    pub async fn add_checklist(&self, card_id: u64, title: &str, items: &[&str]) -> Result<Record> {
        let v = self.request(reqwest::Method::POST, &format!("cards/{card_id}/checklists"), &serde_json::json!({ "title": title, "items": items })).await?;
        self.record(v).await
    }

    /// More items at the end of a checklist.
    pub async fn add_checklist_items(&self, checklist_id: u64, items: &[&str]) -> Result<serde_json::Value> {
        self.request(reqwest::Method::POST, &format!("checklists/{checklist_id}/items"), &serde_json::json!({ "items": items })).await
    }

    /// Asks the card's reviewers for a review.
    pub async fn request_review(&self, card_id: u64) -> Result<Record> {
        let v = self.request(reqwest::Method::POST, &format!("cards/{card_id}/review/request"), &serde_json::json!({})).await?;
        self.record(v).await
    }

    /// Marks a card done (refused while it waits for a reviewer's approval).
    pub async fn done(&self, card_id: u64) -> Result<Record> {
        let v = self.request(reqwest::Method::POST, &format!("cards/{card_id}/done"), &serde_json::json!({})).await?;
        self.record(v).await
    }

    /// Searches cards, boards and wiki pages.
    pub async fn search(&self, q: &str, page: u32) -> Result<serde_json::Value> {
        self.get("search", &[("q", q.to_string()), ("page", page.to_string())]).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn a_new_card_sends_only_what_is_set() {
        let v = serde_json::to_value(NewCard::new("T", "D").priority("high").labels([109])).unwrap();
        assert_eq!(v, serde_json::json!({"title": "T", "description": "D", "label_ids": [109], "priority": "high"}));
    }

    #[test]
    fn a_page_knows_if_more_follow() {
        let p: Page = serde_json::from_value(serde_json::json!({"data": [{"id": 1}], "meta": {"current_page": 1, "last_page": 3}})).unwrap();
        assert!(p.has_more());
        assert_eq!(p.data[0].id(), 1);
    }

    #[test]
    fn a_client_needs_a_token_and_https() {
        assert!(Board::new("").is_err());
        assert!(Board::with_base("http://board.radianceph.com/api/v1", "t").is_err());
        assert!(Board::new("t").is_ok());
    }

    #[tokio::test]
    async fn an_unreachable_board_is_reported() {
        let b = Board::with_base("http://127.0.0.1:9/api/v1", "t").unwrap();
        assert!(matches!(b.me().await, Err(Error::Unreachable(_))));
    }
}

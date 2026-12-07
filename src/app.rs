use argon2::{Argon2, PasswordHash, PasswordVerifier};
use askama::Template;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{
        Html, IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{delete, get, post, put},
};
use chrono::{DateTime, FixedOffset, SecondsFormat, Utc};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rand::{TryRng, rngs::SysRng};
use serde::{Deserialize, Serialize};
use sqlx::{
    FromRow, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    convert::Infallible,
    env,
    path::{Path as FsPath, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncWriteExt,
    sync::{Mutex as AsyncMutex, broadcast, watch},
};
use tower_http::{compression::CompressionLayer, trace::TraceLayer};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

const SESSION_COOKIE: &str = "session";
const PATH_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');
/// Signed-in session: expires after 30 days without opening the panel; each visit to `/_/` extends it.
const SESSION_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// Anonymous session of the sign-in page, which only carries the form's CSRF token.
const LOGIN_SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
const LOGIN_WINDOW: Duration = Duration::from_secs(60);
const LOGIN_ATTEMPTS: usize = 10;
const GROUP_NAME_MAX_CHARS: usize = 100;
/// How often an open event stream re-checks that its session is still valid.
const EVENTS_SESSION_CHECK: Duration = Duration::from_secs(60);
const EVENTS_KEEP_ALIVE: Duration = Duration::from_secs(25);
/// Inserts a file record placed at the top of the root level; overwriting keeps group and position.
const UPSERT_FILE: &str = "INSERT INTO files(name, size, mime, uploaded_at, position) VALUES (?, ?, ?, ?, \
    (SELECT COALESCE(MIN(p), 0) - 1 FROM (SELECT position AS p FROM files WHERE group_id IS NULL \
    UNION ALL SELECT position FROM file_groups))) \
    ON CONFLICT(name) DO UPDATE SET size=excluded.size, mime=excluded.mime, uploaded_at=excluded.uploaded_at";
const PRUNE_GROUPS: &str = "DELETE FROM file_groups WHERE id NOT IN \
    (SELECT group_id FROM files WHERE group_id IS NOT NULL)";
/// Length of the token in a public upload link (`/_/?p=<token>`), from `[A-Za-z0-9]` (~59 bits).
const PUBLIC_TOKEN_LEN: usize = 10;
/// How many `name (n).ext` variants a public upload tries before giving up on a name conflict.
const PUBLIC_NAME_ATTEMPTS: u32 = 99;
/// Selects the columns of `PublicLink`; a macro because SQLx accepts only static query strings.
macro_rules! public_link_select {
    ($rest:literal) => {
        concat!(
            "SELECT id, token, csrf, group_name, created_at, expires_at, max_files, max_bytes, \
             used_files, used_bytes FROM public_links ",
            $rest
        )
    };
}

#[derive(Clone)]
pub struct Config {
    pub listen: String,
    data: PathBuf,
    origin: String,
    password_hash: String,
}

impl Config {
    pub fn from_env() -> Result<Self, Box<dyn std::error::Error>> {
        let config = Self {
            listen: env::var("LISTEN_ADDR").unwrap_or_else(|_| "0.0.0.0:3000".into()),
            data: env::var("DATA_DIR")
                .unwrap_or_else(|_| "/data".into())
                .into(),
            origin: env::var("APP_ORIGIN").map_err(|_| "APP_ORIGIN must be set")?,
            password_hash: env::var("APP_PASSWORD_HASH")?,
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), Box<dyn std::error::Error>> {
        let url = url::Url::parse(&self.origin)?;
        if url.scheme() != "https" || url.origin().ascii_serialization() != self.origin {
            return Err("APP_ORIGIN must be an HTTPS origin without a trailing slash".into());
        }
        let hash = PasswordHash::new(&self.password_hash)
            .map_err(|e| format!("invalid APP_PASSWORD_HASH: {e}"))?;
        if hash.algorithm.as_str() != "argon2id" {
            return Err("APP_PASSWORD_HASH must be an Argon2id hash".into());
        }
        Ok(())
    }
}

struct Session {
    csrf: String,
    authenticated: bool,
    expires: Instant,
}

#[derive(Clone)]
pub struct AppState {
    config: Arc<Config>,
    db: SqlitePool,
    sessions: Arc<Mutex<HashMap<String, Session>>>,
    attempts: Arc<Mutex<VecDeque<Instant>>>,
    files_lock: Arc<AsyncMutex<()>>,
    /// Incremented on every change to files or layout; pushed to open panels over `/_/api/events`.
    revision: Arc<AtomicU64>,
    changes: broadcast::Sender<u64>,
    shutdown: Arc<watch::Sender<bool>>,
}

impl AppState {
    /// Ends open event streams so that a graceful shutdown does not wait for them.
    pub fn shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    fn notify_change(&self) {
        let revision = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        // No open panels is not an error.
        let _ = self.changes.send(revision);
    }

    /// Re-synchronizes the database with the disk after a failed operation and tells open panels.
    async fn reconcile_after_failure(&self, operation: &str) {
        if let Err(error) = self.reconcile().await {
            tracing::error!("failed to reconcile after {operation}: {error}");
        }
        self.notify_change();
    }

    pub async fn new(config: Config) -> Result<Self, Box<dyn std::error::Error>> {
        config.validate()?;
        tokio::fs::create_dir_all(config.data.join("files")).await?;
        tokio::fs::create_dir_all(config.data.join("tmp")).await?;
        let options = SqliteConnectOptions::new()
            .filename(config.data.join("db.sqlite"))
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_secs(5));
        let db = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await?;
        sqlx::migrate!().run(&db).await?;
        let state = Self {
            config: Arc::new(config),
            db,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            attempts: Arc::new(Mutex::new(VecDeque::new())),
            files_lock: Arc::new(AsyncMutex::new(())),
            revision: Arc::new(AtomicU64::new(0)),
            changes: broadcast::channel(16).0,
            shutdown: Arc::new(watch::channel(false).0),
        };
        let mut temporary = tokio::fs::read_dir(state.config.data.join("tmp")).await?;
        while let Some(entry) = temporary.next_entry().await? {
            if entry.file_type().await?.is_file() {
                tokio::fs::remove_file(entry.path()).await?;
            }
        }
        state.reconcile().await?;
        Ok(state)
    }

    async fn reconcile(&self) -> Result<(), Box<dyn std::error::Error>> {
        let mut dir = tokio::fs::read_dir(self.config.data.join("files")).await?;
        let mut names = HashSet::new();
        while let Some(entry) = dir.next_entry().await? {
            let metadata = entry.metadata().await?;
            if !entry.file_type().await?.is_file() {
                continue;
            }
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| "non-UTF-8 filename in files directory")?;
            if valid_name(&name).as_deref() != Ok(name.as_str()) {
                return Err(format!("invalid filename in files directory: {name:?}").into());
            }
            let size = i64::try_from(metadata.len())?;
            let timestamp: DateTime<Utc> = metadata.modified()?.into();
            sqlx::query(UPSERT_FILE)
                .bind(&name)
                .bind(size)
                .bind(mime(&name))
                .bind(timestamp.to_rfc3339())
                .execute(&self.db)
                .await?;
            names.insert(name);
        }
        let stored: Vec<String> = sqlx::query_scalar("SELECT name FROM files")
            .fetch_all(&self.db)
            .await?;
        for name in stored {
            if !names.contains(&name) {
                sqlx::query("DELETE FROM files WHERE name = ?")
                    .bind(name)
                    .execute(&self.db)
                    .await?;
            }
        }
        sqlx::query(PRUNE_GROUPS).execute(&self.db).await?;
        Ok(())
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(|| async { axum::response::Redirect::to("/_/") }))
        .route("/_/healthz", get(|| async { "ok" }))
        .route("/_/login", get(login_page).post(login))
        .route("/_/logout", post(logout))
        .route("/_/", get(index))
        .route(
            "/_/static/app.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("../static/app.css"),
                )
            }),
        )
        .route(
            "/_/static/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../static/app.js"),
                )
            }),
        )
        .route(
            "/_/static/favicon.svg",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "image/svg+xml")],
                    include_str!("../static/favicon.svg"),
                )
            }),
        )
        .route(
            "/_/api/upload",
            post(upload).layer(DefaultBodyLimit::disable()),
        )
        .route("/_/api/events", get(events))
        .route("/_/api/exists", get(exists))
        .route("/_/api/files/{name}", delete(remove).put(rename))
        .route("/_/api/layout", put(layout))
        .route("/_/api/public-links", post(create_public_link))
        .route("/_/api/public-links/{token}", delete(delete_public_link))
        .route(
            "/_/api/public/upload",
            post(public_upload).layer(DefaultBodyLimit::disable()),
        )
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

#[derive(Debug)]
struct AppError(StatusCode, &'static str);
impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({"error": self.1}))).into_response()
    }
}
fn internal(error: impl std::fmt::Display) -> AppError {
    tracing::error!("{error}");
    AppError(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
}
fn bad_request() -> AppError {
    AppError(StatusCode::BAD_REQUEST, "invalid_request")
}

fn random_token() -> String {
    let mut bytes = [0; 32];
    SysRng
        .try_fill_bytes(&mut bytes)
        .expect("operating system random number generator failed");
    hex::encode(bytes)
}
/// Short alphanumeric token for public links; rejection sampling keeps every character equally likely.
fn public_token() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut token = String::with_capacity(PUBLIC_TOKEN_LEN);
    while token.len() < PUBLIC_TOKEN_LEN {
        let mut bytes = [0; 32];
        SysRng
            .try_fill_bytes(&mut bytes)
            .expect("operating system random number generator failed");
        for byte in bytes {
            if token.len() < PUBLIC_TOKEN_LEN && usize::from(byte) < ALPHABET.len() * 4 {
                token.push(char::from(ALPHABET[usize::from(byte) % ALPHABET.len()]));
            }
        }
    }
    token
}
/// Current UTC time in the fixed format used for comparable timestamps in SQLite.
fn now_utc() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}
fn cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|part| {
            let (key, value) = part.trim().split_once('=')?;
            (key == SESSION_COOKIE).then_some(value)
        })
}
fn new_session(state: &AppState, authenticated: bool) -> (String, String) {
    let id = random_token();
    let csrf = random_token();
    let mut sessions = state.sessions.lock().unwrap();
    sessions.retain(|_, session| session.expires > Instant::now());
    sessions.insert(
        id.clone(),
        Session {
            csrf: csrf.clone(),
            authenticated,
            expires: Instant::now() + session_ttl(authenticated),
        },
    );
    (id, csrf)
}
fn session_ttl(authenticated: bool) -> Duration {
    if authenticated {
        SESSION_TTL
    } else {
        LOGIN_SESSION_TTL
    }
}
/// Validates the signed-in session and extends it by another `SESSION_TTL`; returns its id and CSRF token.
fn refresh_session(state: &AppState, headers: &HeaderMap) -> Result<(String, String), AppError> {
    let mut sessions = state.sessions.lock().unwrap();
    let now = Instant::now();
    let (id, session) = cookie(headers)
        .and_then(|id| sessions.get_mut(id).map(|session| (id, session)))
        .filter(|(_, s)| s.expires > now && s.authenticated)
        .ok_or(AppError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    session.expires = now + SESSION_TTL;
    Ok((id.to_owned(), session.csrf.clone()))
}
fn session(state: &AppState, headers: &HeaderMap, authenticated: bool) -> Result<String, AppError> {
    let sessions = state.sessions.lock().unwrap();
    let value = cookie(headers)
        .and_then(|id| sessions.get(id))
        .filter(|s| s.expires > Instant::now() && (!authenticated || s.authenticated))
        .ok_or(AppError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    Ok(value.csrf.clone())
}
fn check_origin(state: &AppState, headers: &HeaderMap) -> Result<(), AppError> {
    if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok())
        != Some(state.config.origin.as_str())
    {
        return Err(AppError(StatusCode::FORBIDDEN, "invalid_origin"));
    }
    Ok(())
}
fn authorize_csrf(
    state: &AppState,
    headers: &HeaderMap,
    authenticated: bool,
) -> Result<(), AppError> {
    check_origin(state, headers)?;
    let csrf = session(state, headers, authenticated)?;
    if headers.get("x-csrf-token").and_then(|v| v.to_str().ok()) != Some(csrf.as_str()) {
        return Err(AppError(StatusCode::FORBIDDEN, "invalid_csrf"));
    }
    Ok(())
}
fn authorize_write(state: &AppState, headers: &HeaderMap) -> Result<(), AppError> {
    authorize_csrf(state, headers, true)
}
fn set_cookie(id: &str, ttl: Duration) -> String {
    format!(
        "{SESSION_COOKIE}={id}; Path=/_/; Max-Age={}; HttpOnly; Secure; SameSite=Strict",
        ttl.as_secs()
    )
}
fn page<T: Template>(template: T) -> Result<Response, AppError> {
    let html = template.render().map_err(internal)?;
    let mut response = Html(html).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        ),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    Ok(response)
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    csrf: String,
}

async fn login_page(State(state): State<AppState>) -> Result<Response, AppError> {
    let (id, csrf) = new_session(&state, false);
    let mut response = page(LoginTemplate { csrf })?;
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&set_cookie(&id, LOGIN_SESSION_TTL)).map_err(internal)?,
    );
    Ok(response)
}

#[derive(Deserialize)]
struct LoginForm {
    password: String,
}

async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<LoginForm>,
) -> Result<Response, AppError> {
    authorize_csrf(&state, &headers, false)?;
    {
        let mut attempts = state.attempts.lock().unwrap();
        let now = Instant::now();
        while attempts
            .front()
            .is_some_and(|t| now.duration_since(*t) >= LOGIN_WINDOW)
        {
            attempts.pop_front();
        }
        if attempts.len() >= LOGIN_ATTEMPTS {
            return Err(AppError(StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
        }
        attempts.push_back(now);
    }
    let hash = state.config.password_hash.clone();
    let valid = tokio::task::spawn_blocking(move || {
        PasswordHash::new(&hash).ok().is_some_and(|h| {
            Argon2::default()
                .verify_password(form.password.as_bytes(), &h)
                .is_ok()
        })
    })
    .await
    .map_err(internal)?;
    if !valid {
        return Err(AppError(StatusCode::UNAUTHORIZED, "invalid_password"));
    }
    if let Some(id) = cookie(&headers) {
        state.sessions.lock().unwrap().remove(id);
    }
    let (id, _) = new_session(&state, true);
    let mut response = axum::response::Redirect::to("/_/").into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&set_cookie(&id, SESSION_TTL)).map_err(internal)?,
    );
    Ok(response)
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, AppError> {
    authorize_write(&state, &headers)?;
    if let Some(id) = cookie(&headers) {
        state.sessions.lock().unwrap().remove(id);
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "session=; Path=/_/; Max-Age=0; HttpOnly; Secure; SameSite=Strict",
        ),
    );
    Ok(response)
}

struct EventStream {
    state: AppState,
    session_id: String,
    changes: broadcast::Receiver<u64>,
    shutdown: watch::Receiver<bool>,
    session_check: tokio::time::Interval,
    initial: bool,
}

fn session_valid(state: &AppState, id: &str) -> bool {
    state
        .sessions
        .lock()
        .unwrap()
        .get(id)
        .is_some_and(|s| s.authenticated && s.expires > Instant::now())
}
fn revision_event(state: &AppState) -> Result<Event, Infallible> {
    Ok(Event::default()
        .event("revision")
        .data(state.revision.load(Ordering::SeqCst).to_string()))
}

/// Yields the current revision first, then again after every change, until the session ends or the
/// server shuts down.
async fn next_event(mut stream: EventStream) -> Option<(Result<Event, Infallible>, EventStream)> {
    if *stream.shutdown.borrow() {
        return None;
    }
    if stream.initial {
        stream.initial = false;
        return Some((revision_event(&stream.state), stream));
    }
    loop {
        tokio::select! {
            change = stream.changes.recv() => match change {
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {
                    return Some((revision_event(&stream.state), stream));
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            },
            _ = stream.session_check.tick() => {
                if !session_valid(&stream.state, &stream.session_id) {
                    return None;
                }
            }
            _ = stream.shutdown.changed() => return None,
        }
    }
}

/// Server-Sent Events with the layout revision, so open panels refresh their file list live.
async fn events(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, AppError> {
    session(&state, &headers, true)?;
    let session_id = cookie(&headers).unwrap_or_default().to_owned();
    let stream = EventStream {
        changes: state.changes.subscribe(),
        shutdown: state.shutdown.subscribe(),
        session_check: tokio::time::interval_at(
            tokio::time::Instant::now() + EVENTS_SESSION_CHECK,
            EVENTS_SESSION_CHECK,
        ),
        initial: true,
        session_id,
        state,
    };
    let mut response = Sse::new(futures_util::stream::unfold(stream, next_event))
        .keep_alive(KeepAlive::new().interval(EVENTS_KEEP_ALIVE))
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    Ok(response)
}

#[derive(FromRow)]
struct FileRecord {
    name: String,
    size: i64,
    uploaded_at: String,
    group_id: Option<i64>,
    position: i64,
}
#[derive(FromRow)]
struct GroupRecord {
    id: i64,
    name: String,
    position: i64,
}
struct FileView {
    name: String,
    size: i64,
    uploaded_at: String,
    url: String,
    kind: &'static str,
}
struct GroupView {
    name: String,
    files: Vec<FileView>,
}
enum Entry {
    File(FileView),
    Group(GroupView),
}
struct LinkView {
    token: String,
    url: String,
    created_at: String,
    expires_at: Option<String>,
    used_files: i64,
    max_files: Option<i64>,
    used_bytes: i64,
    max_bytes: Option<i64>,
}
#[derive(Template)]
#[template(path = "index.html")]
struct IndexTemplate {
    csrf: String,
    entries: Vec<Entry>,
    has_groups: bool,
    revision: u64,
    links: Vec<LinkView>,
}

#[derive(Deserialize)]
struct IndexQuery {
    p: Option<String>,
}

async fn index(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<IndexQuery>,
) -> Result<Response, AppError> {
    if let Some(token) = query.p {
        return public_page(&state, &token).await;
    }
    let (id, csrf) = match refresh_session(&state, &headers) {
        Ok(session) => session,
        Err(_) => return Ok(axum::response::Redirect::to("/_/login").into_response()),
    };
    // Read before the query: a change during it makes the page look stale, never newer than it is.
    let revision = state.revision.load(Ordering::SeqCst);
    let records: Vec<FileRecord> = sqlx::query_as(
        "SELECT name, size, uploaded_at, group_id, position FROM files \
         ORDER BY position, uploaded_at DESC, id DESC",
    )
    .fetch_all(&state.db)
    .await
    .map_err(internal)?;
    let groups: Vec<GroupRecord> =
        sqlx::query_as("SELECT id, name, position FROM file_groups ORDER BY position, id")
            .fetch_all(&state.db)
            .await
            .map_err(internal)?;
    let has_groups = !groups.is_empty();
    let mut group_index = HashMap::new();
    let mut entries: Vec<(i64, Entry)> = Vec::with_capacity(records.len());
    for group in groups {
        group_index.insert(group.id, entries.len());
        entries.push((
            group.position,
            Entry::Group(GroupView {
                name: group.name,
                files: Vec::new(),
            }),
        ));
    }
    for record in records {
        let encoded = utf8_percent_encode(&record.name, PATH_COMPONENT);
        let view = FileView {
            url: format!("{}/{}", state.config.origin, encoded),
            kind: file_kind(&record.name),
            name: record.name,
            size: record.size,
            uploaded_at: record.uploaded_at,
        };
        match record.group_id.and_then(|id| group_index.get(&id)) {
            Some(&index) => {
                if let (_, Entry::Group(group)) = &mut entries[index] {
                    group.files.push(view);
                }
            }
            None => entries.push((record.position, Entry::File(view))),
        }
    }
    entries.sort_by_key(|(position, _)| *position);
    let entries = entries.into_iter().map(|(_, entry)| entry).collect();
    prune_expired_links(&state).await.map_err(internal)?;
    let links: Vec<PublicLink> = sqlx::query_as(public_link_select!("ORDER BY id DESC"))
        .fetch_all(&state.db)
        .await
        .map_err(internal)?;
    let links = links
        .into_iter()
        .map(|link| LinkView {
            url: public_url(&state, &link.token),
            token: link.token,
            created_at: link.created_at,
            expires_at: link.expires_at,
            used_files: link.used_files,
            max_files: link.max_files,
            used_bytes: link.used_bytes,
            max_bytes: link.max_bytes,
        })
        .collect();
    let mut response = page(IndexTemplate {
        csrf,
        entries,
        has_groups,
        revision,
        links,
    })?;
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&set_cookie(&id, SESSION_TTL)).map_err(internal)?,
    );
    Ok(response)
}

fn file_kind(name: &str) -> &'static str {
    const ARCHIVES: &[&str] = &[
        ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".zst",
        ".lz", ".lzma", ".cab", ".iso",
    ];
    let lower = name.to_lowercase();
    if ARCHIVES.iter().any(|extension| lower.ends_with(extension)) {
        return "archive";
    }
    match mime_guess::from_path(&lower).first() {
        Some(mime) if mime.type_() == mime_guess::mime::IMAGE => "image",
        Some(mime) if mime.type_() == mime_guess::mime::VIDEO => "video",
        Some(mime) if mime.type_() == mime_guess::mime::AUDIO => "audio",
        _ => "other",
    }
}

fn valid_name(input: &str) -> Result<String, &'static str> {
    let name: String = input.nfc().collect();
    if name.is_empty()
        || name.len() > 255
        || name.starts_with('.')
        || name.starts_with('_')
        || name.contains("..")
        || name
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control())
        || FsPath::new(&name).file_name().and_then(|v| v.to_str()) != Some(name.as_str())
    {
        return Err("invalid_name");
    }
    Ok(name)
}
fn mime(name: &str) -> String {
    mime_guess::from_path(name)
        .first_or_octet_stream()
        .to_string()
}

#[derive(Deserialize)]
struct NameQuery {
    name: String,
}
async fn exists(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<NameQuery>,
) -> Result<StatusCode, AppError> {
    session(&state, &headers, true)?;
    let name = valid_name(&query.name).map_err(|_| bad_request())?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM files WHERE name = ?)")
        .bind(name)
        .fetch_one(&state.db)
        .await
        .map_err(internal)?;
    Ok(if exists {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    })
}

#[derive(Deserialize)]
struct UploadQuery {
    overwrite: Option<u8>,
}
#[derive(Serialize)]
struct UploadResult {
    name: String,
    size: u64,
}
struct TempFile(PathBuf);
impl Drop for TempFile {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.0)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!("temporary file cleanup failed: {e}");
        }
    }
}

/// Streams the single `file` field of a multipart body to `DATA_DIR/tmp`. Stops with
/// `413 limit_exceeded` as soon as more than `cap` bytes arrive.
async fn receive_upload(
    state: &AppState,
    multipart: &mut Multipart,
    cap: Option<u64>,
) -> Result<(String, TempFile, u64), AppError> {
    let mut field = multipart
        .next_field()
        .await
        .map_err(|e| {
            tracing::warn!("invalid multipart header: {e}");
            AppError(StatusCode::BAD_REQUEST, "invalid_multipart")
        })?
        .ok_or_else(bad_request)?;
    if field.name() != Some("file") {
        return Err(bad_request());
    }
    let name = valid_name(field.file_name().ok_or_else(bad_request)?)
        .map_err(|_| AppError(StatusCode::BAD_REQUEST, "invalid_name"))?;
    let temp = TempFile(
        state
            .config
            .data
            .join("tmp")
            .join(Uuid::new_v4().to_string()),
    );
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp.0)
        .await
        .map_err(internal)?;
    let mut size = 0u64;
    while let Some(chunk) = field.chunk().await.map_err(|e| {
        tracing::warn!("invalid multipart body: {e}");
        AppError(StatusCode::BAD_REQUEST, "invalid_multipart")
    })? {
        size = size
            .checked_add(chunk.len() as u64)
            .ok_or_else(bad_request)?;
        if cap.is_some_and(|cap| size > cap) {
            return Err(AppError(StatusCode::PAYLOAD_TOO_LARGE, "limit_exceeded"));
        }
        file.write_all(&chunk).await.map_err(internal)?;
    }
    file.flush().await.map_err(internal)?;
    drop(file);
    drop(field);
    if multipart
        .next_field()
        .await
        .map_err(|e| {
            tracing::warn!("invalid multipart ending: {e}");
            AppError(StatusCode::BAD_REQUEST, "invalid_multipart")
        })?
        .is_some()
    {
        return Err(bad_request());
    }
    Ok((name, temp, size))
}

async fn upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<UploadQuery>,
    mut multipart: Multipart,
) -> Result<Json<UploadResult>, AppError> {
    authorize_write(&state, &headers)?;
    let overwrite = match query.overwrite.unwrap_or(0) {
        0 => false,
        1 => true,
        _ => return Err(bad_request()),
    };
    let (name, temp, size) = receive_upload(&state, &mut multipart, None).await?;
    let size_db = i64::try_from(size).map_err(|_| bad_request())?;
    let _guard = state.files_lock.lock().await;
    let target = state.config.data.join("files").join(&name);
    if overwrite {
        tokio::fs::rename(&temp.0, &target)
            .await
            .map_err(internal)?;
    } else {
        match tokio::fs::hard_link(&temp.0, &target).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(AppError(StatusCode::CONFLICT, "exists"));
            }
            Err(e) => return Err(internal(e)),
        }
    }
    let update = sqlx::query(UPSERT_FILE)
        .bind(&name)
        .bind(size_db)
        .bind(mime(&name))
        .bind(Utc::now().to_rfc3339())
        .execute(&state.db)
        .await;
    if let Err(error) = update {
        state.reconcile_after_failure("upload").await;
        return Err(internal(error));
    }
    state.notify_change();
    Ok(Json(UploadResult { name, size }))
}

async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, AppError> {
    authorize_write(&state, &headers)?;
    let name = valid_name(&name).map_err(|_| bad_request())?;
    let _guard = state.files_lock.lock().await;
    match tokio::fs::remove_file(state.config.data.join("files").join(&name)).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(AppError(StatusCode::NOT_FOUND, "not_found"));
        }
        Err(e) => return Err(internal(e)),
    }
    let deleted = sqlx::query("DELETE FROM files WHERE name = ?")
        .bind(name)
        .execute(&state.db)
        .await;
    let pruned = match deleted {
        Ok(_) => sqlx::query(PRUNE_GROUPS).execute(&state.db).await,
        Err(error) => Err(error),
    };
    if let Err(error) = pruned {
        state.reconcile_after_failure("deletion").await;
        return Err(internal(error));
    }
    state.notify_change();
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct RenameRequest {
    name: String,
}

async fn rename(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(current_name): Path<String>,
    Json(request): Json<RenameRequest>,
) -> Result<StatusCode, AppError> {
    authorize_write(&state, &headers)?;
    let current_name = valid_name(&current_name).map_err(|_| bad_request())?;
    let new_name =
        valid_name(&request.name).map_err(|_| AppError(StatusCode::BAD_REQUEST, "invalid_name"))?;
    let _guard = state.files_lock.lock().await;
    let files_dir = state.config.data.join("files");
    let current_path = files_dir.join(&current_name);
    let new_path = files_dir.join(&new_name);

    let source_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM files WHERE name = ?)")
            .bind(&current_name)
            .fetch_one(&state.db)
            .await
            .map_err(internal)?;
    if !source_exists {
        return Err(AppError(StatusCode::NOT_FOUND, "not_found"));
    }
    match tokio::fs::symlink_metadata(&current_path).await {
        Ok(metadata) if metadata.file_type().is_file() => {}
        Ok(_) => return Err(AppError(StatusCode::NOT_FOUND, "not_found")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(AppError(StatusCode::NOT_FOUND, "not_found"));
        }
        Err(error) => return Err(internal(error)),
    }
    if current_name == new_name {
        return Ok(StatusCode::NO_CONTENT);
    }

    let target_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM files WHERE name = ?)")
            .bind(&new_name)
            .fetch_one(&state.db)
            .await
            .map_err(internal)?;
    if target_exists {
        return Err(AppError(StatusCode::CONFLICT, "exists"));
    }
    match tokio::fs::symlink_metadata(&new_path).await {
        Ok(_) => return Err(AppError(StatusCode::CONFLICT, "exists")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(internal(error)),
    }
    match tokio::fs::hard_link(&current_path, &new_path).await {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(AppError(StatusCode::CONFLICT, "exists"));
        }
        Err(error) => return Err(internal(error)),
    }
    if let Err(error) = tokio::fs::remove_file(&current_path).await {
        let cleanup = tokio::fs::remove_file(&new_path).await;
        let reconcile = error.kind() == std::io::ErrorKind::NotFound || cleanup.is_err();
        if let Err(cleanup_error) = cleanup {
            tracing::error!("failed to clean up destination after rename failure: {cleanup_error}");
        }
        if reconcile {
            state.reconcile_after_failure("rename failure").await;
        }
        if error.kind() == std::io::ErrorKind::NotFound {
            return Err(AppError(StatusCode::NOT_FOUND, "not_found"));
        }
        return Err(internal(error));
    }
    let update = sqlx::query("UPDATE files SET name = ?, mime = ? WHERE name = ?")
        .bind(&new_name)
        .bind(mime(&new_name))
        .bind(&current_name)
        .execute(&state.db)
        .await;
    match update {
        Ok(update) if update.rows_affected() == 1 => {}
        Ok(_) => {
            let restore = tokio::fs::hard_link(&new_path, &current_path).await;
            let cleanup = tokio::fs::remove_file(&new_path).await;
            if let Err(error) = restore {
                tracing::error!("failed to restore source after rename database update: {error}");
            }
            if let Err(error) = cleanup {
                tracing::error!(
                    "failed to clean up destination after rename database update: {error}"
                );
            }
            state
                .reconcile_after_failure("rename database update")
                .await;
            return Err(AppError(StatusCode::NOT_FOUND, "not_found"));
        }
        Err(error) => {
            let restore = tokio::fs::hard_link(&new_path, &current_path).await;
            let cleanup = tokio::fs::remove_file(&new_path).await;
            let recovery_failed = restore.is_err() || cleanup.is_err();
            if let Err(recovery_error) = restore {
                tracing::error!(
                    "failed to restore source after rename database error: {recovery_error}"
                );
            }
            if let Err(cleanup_error) = cleanup {
                tracing::error!(
                    "failed to clean up destination after rename database error: {cleanup_error}"
                );
            }
            if recovery_failed {
                state.reconcile_after_failure("rename database error").await;
            }
            return Err(internal(error));
        }
    }
    state.notify_change();
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum LayoutItem {
    File(String),
    Group(LayoutGroup),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LayoutGroup {
    name: String,
    files: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LayoutRequest {
    items: Vec<LayoutItem>,
}

fn valid_group_name(input: &str) -> Result<String, &'static str> {
    let name: String = input.trim().nfc().collect();
    if name.is_empty()
        || name.chars().count() > GROUP_NAME_MAX_CHARS
        || name.chars().any(char::is_control)
    {
        return Err("invalid_group_name");
    }
    Ok(name)
}

/// Replaces the whole virtual layout: root order, groups and their contents.
async fn layout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<LayoutRequest>,
) -> Result<StatusCode, AppError> {
    authorize_write(&state, &headers)?;
    let mut seen = HashSet::new();
    let mut entries: Vec<(Option<String>, Vec<String>)> = Vec::with_capacity(request.items.len());
    for item in request.items {
        let (group, files) = match item {
            LayoutItem::File(name) => (None, vec![name]),
            LayoutItem::Group(group) => {
                let name = valid_group_name(&group.name)
                    .map_err(|e| AppError(StatusCode::BAD_REQUEST, e))?;
                if group.files.is_empty() {
                    return Err(bad_request());
                }
                (Some(name), group.files)
            }
        };
        let mut names = Vec::with_capacity(files.len());
        for file in files {
            let name = valid_name(&file).map_err(|_| bad_request())?;
            if !seen.insert(name.clone()) {
                return Err(bad_request());
            }
            names.push(name);
        }
        entries.push((group, names));
    }

    let _guard = state.files_lock.lock().await;
    let mut tx = state.db.begin().await.map_err(internal)?;
    let stored: HashSet<String> = sqlx::query_scalar("SELECT name FROM files")
        .fetch_all(&mut *tx)
        .await
        .map_err(internal)?
        .into_iter()
        .collect();
    if stored != seen {
        return Err(AppError(StatusCode::CONFLICT, "stale"));
    }
    sqlx::query("UPDATE files SET group_id = NULL")
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    sqlx::query("DELETE FROM file_groups")
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    for (position, (group, files)) in entries.into_iter().enumerate() {
        let position = i64::try_from(position).map_err(internal)?;
        let group_id: Option<i64> = match group {
            Some(name) => Some(
                sqlx::query_scalar(
                    "INSERT INTO file_groups(name, position) VALUES (?, ?) RETURNING id",
                )
                .bind(name)
                .bind(position)
                .fetch_one(&mut *tx)
                .await
                .map_err(internal)?,
            ),
            None => None,
        };
        for (index, name) in files.into_iter().enumerate() {
            let file_position = match group_id {
                Some(_) => i64::try_from(index).map_err(internal)?,
                None => position,
            };
            sqlx::query("UPDATE files SET group_id = ?, position = ? WHERE name = ?")
                .bind(group_id)
                .bind(file_position)
                .bind(name)
                .execute(&mut *tx)
                .await
                .map_err(internal)?;
        }
    }
    tx.commit().await.map_err(internal)?;
    state.notify_change();
    Ok(StatusCode::NO_CONTENT)
}

#[derive(FromRow)]
struct PublicLink {
    id: i64,
    token: String,
    csrf: String,
    group_name: String,
    created_at: String,
    expires_at: Option<String>,
    max_files: Option<i64>,
    max_bytes: Option<i64>,
    used_files: i64,
    used_bytes: i64,
}

impl PublicLink {
    fn remaining_files(&self) -> Option<i64> {
        self.max_files.map(|max| (max - self.used_files).max(0))
    }
    fn remaining_bytes(&self) -> Option<i64> {
        self.max_bytes.map(|max| (max - self.used_bytes).max(0))
    }
}

fn public_url(state: &AppState, token: &str) -> String {
    format!("{}/_/?p={token}", state.config.origin)
}

/// Returns the link with this token if it exists and has not expired.
async fn active_link(state: &AppState, token: &str) -> Result<Option<PublicLink>, AppError> {
    sqlx::query_as(public_link_select!(
        "WHERE token = ? AND (expires_at IS NULL OR expires_at > ?)"
    ))
    .bind(token)
    .bind(now_utc())
    .fetch_optional(&state.db)
    .await
    .map_err(internal)
}

/// Removes expired links. Their files stay where they are, only detached from the link.
async fn prune_expired_links(state: &AppState) -> Result<(), sqlx::Error> {
    let now = now_utc();
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE files SET public_link_id = NULL WHERE public_link_id IN \
         (SELECT id FROM public_links WHERE expires_at <= ?)",
    )
    .bind(&now)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM public_links WHERE expires_at <= ?")
        .bind(&now)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateLinkRequest {
    max_files: Option<u32>,
    max_mb: Option<u32>,
    expires_hours: Option<u32>,
    utc_offset_minutes: i32,
}
#[derive(Serialize)]
struct CreateLinkResult {
    token: String,
    url: String,
}

async fn create_public_link(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateLinkRequest>,
) -> Result<(StatusCode, Json<CreateLinkResult>), AppError> {
    authorize_write(&state, &headers)?;
    if [request.max_files, request.max_mb, request.expires_hours].contains(&Some(0)) {
        return Err(bad_request());
    }
    let offset = request
        .utc_offset_minutes
        .checked_mul(60)
        .filter(|seconds| seconds.abs() <= 14 * 60 * 60)
        .and_then(FixedOffset::east_opt)
        .ok_or_else(bad_request)?;
    let now = Utc::now();
    let expires_at = match request.expires_hours {
        Some(hours) => Some(
            now.checked_add_signed(chrono::TimeDelta::hours(i64::from(hours)))
                .ok_or_else(bad_request)?
                .to_rfc3339_opts(SecondsFormat::Secs, true),
        ),
        None => None,
    };
    let max_bytes = request.max_mb.map(|mb| i64::from(mb) * 1024 * 1024);
    let token = public_token();
    let group_name = format!(
        "{token} - {}",
        now.with_timezone(&offset).format("%Y-%m-%d")
    );
    sqlx::query(
        "INSERT INTO public_links(token, csrf, group_name, created_at, expires_at, max_files, \
         max_bytes) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&token)
    .bind(random_token())
    .bind(group_name)
    .bind(now.to_rfc3339_opts(SecondsFormat::Secs, true))
    .bind(expires_at)
    .bind(request.max_files.map(i64::from))
    .bind(max_bytes)
    .execute(&state.db)
    .await
    .map_err(internal)?;
    state.notify_change();
    Ok((
        StatusCode::CREATED,
        Json(CreateLinkResult {
            url: public_url(&state, &token),
            token,
        }),
    ))
}

async fn delete_public_link(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> Result<StatusCode, AppError> {
    authorize_write(&state, &headers)?;
    let mut tx = state.db.begin().await.map_err(internal)?;
    sqlx::query(
        "UPDATE files SET public_link_id = NULL WHERE public_link_id IN \
         (SELECT id FROM public_links WHERE token = ?)",
    )
    .bind(&token)
    .execute(&mut *tx)
    .await
    .map_err(internal)?;
    let deleted = sqlx::query("DELETE FROM public_links WHERE token = ?")
        .bind(&token)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    if deleted.rows_affected() == 0 {
        return Err(AppError(StatusCode::NOT_FOUND, "not_found"));
    }
    tx.commit().await.map_err(internal)?;
    state.notify_change();
    Ok(StatusCode::NO_CONTENT)
}

struct PublicView {
    token: String,
    csrf: String,
    used_files: i64,
    max_files: Option<i64>,
    used_bytes: i64,
    max_bytes: Option<i64>,
}
#[derive(Template)]
#[template(path = "public.html")]
struct PublicTemplate {
    link: Option<PublicView>,
}

/// The upload page behind a public link. It never touches the owner's session cookie.
async fn public_page(state: &AppState, token: &str) -> Result<Response, AppError> {
    let link = active_link(state, token).await?.map(|link| PublicView {
        token: link.token,
        csrf: link.csrf,
        used_files: link.used_files,
        max_files: link.max_files,
        used_bytes: link.used_bytes,
        max_bytes: link.max_bytes,
    });
    let found = link.is_some();
    let mut response = page(PublicTemplate { link })?;
    if !found {
        *response.status_mut() = StatusCode::NOT_FOUND;
    }
    Ok(response)
}

#[derive(Deserialize)]
struct PublicQuery {
    p: String,
}
#[derive(Serialize)]
struct PublicUploadResult {
    name: String,
    size: u64,
    remaining_files: Option<i64>,
    remaining_bytes: Option<i64>,
}

fn link_not_found() -> AppError {
    AppError(StatusCode::NOT_FOUND, "link_not_found")
}
fn file_limit() -> AppError {
    AppError(StatusCode::FORBIDDEN, "file_limit")
}

/// Publishes `source` under `name`, or `stem (n).ext` if taken; never replaces an existing file.
async fn link_unique_name(source: &FsPath, dir: &FsPath, name: &str) -> Result<String, AppError> {
    let (stem, extension) = match name.rfind('.') {
        Some(index) if index > 0 => name.split_at(index),
        _ => (name, ""),
    };
    for attempt in 1..=PUBLIC_NAME_ATTEMPTS {
        let candidate = if attempt == 1 {
            name.to_owned()
        } else {
            format!("{stem} ({attempt}){extension}")
        };
        if valid_name(&candidate).as_deref() != Ok(candidate.as_str()) {
            continue;
        }
        match tokio::fs::hard_link(source, dir.join(&candidate)).await {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(internal(e)),
        }
    }
    Err(AppError(StatusCode::CONFLICT, "exists"))
}

/// Counts the upload against the link's limits and records the file in the link's group, all in one
/// transaction. Returns the updated counters, or `None` when a limit or the expiry no longer allows it.
async fn record_public_upload(
    state: &AppState,
    link: &PublicLink,
    name: &str,
    size: i64,
) -> Result<Option<(i64, i64)>, sqlx::Error> {
    let mut tx = state.db.begin().await?;
    let counters: Option<(i64, i64)> = sqlx::query_as(
        "UPDATE public_links SET used_files = used_files + 1, used_bytes = used_bytes + ?1 \
         WHERE id = ?2 AND (expires_at IS NULL OR expires_at > ?3) \
         AND (max_files IS NULL OR used_files < max_files) \
         AND (max_bytes IS NULL OR used_bytes + ?1 <= max_bytes) \
         RETURNING used_files, used_bytes",
    )
    .bind(size)
    .bind(link.id)
    .bind(now_utc())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(counters) = counters else {
        return Ok(None);
    };
    // Layout changes recreate groups, so the link's group is found through its files.
    let existing: Option<i64> = sqlx::query_scalar(
        "SELECT group_id FROM files WHERE public_link_id = ? AND group_id IS NOT NULL LIMIT 1",
    )
    .bind(link.id)
    .fetch_optional(&mut *tx)
    .await?;
    let group_id: i64 = match existing {
        Some(id) => id,
        None => {
            sqlx::query_scalar(
                "INSERT INTO file_groups(name, position) VALUES (?, \
                 (SELECT COALESCE(MIN(p), 0) - 1 FROM (SELECT position AS p FROM files \
                 WHERE group_id IS NULL UNION ALL SELECT position FROM file_groups))) RETURNING id",
            )
            .bind(&link.group_name)
            .fetch_one(&mut *tx)
            .await?
        }
    };
    sqlx::query(
        "INSERT INTO files(name, size, mime, uploaded_at, group_id, position, public_link_id) \
         VALUES (?1, ?2, ?3, ?4, ?5, (SELECT COALESCE(MAX(position), -1) + 1 FROM files \
         WHERE group_id = ?5), ?6) \
         ON CONFLICT(name) DO UPDATE SET size = excluded.size, mime = excluded.mime, \
         uploaded_at = excluded.uploaded_at, group_id = excluded.group_id, \
         position = excluded.position, public_link_id = excluded.public_link_id",
    )
    .bind(name)
    .bind(size)
    .bind(mime(name))
    .bind(Utc::now().to_rfc3339())
    .bind(group_id)
    .bind(link.id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(counters))
}

/// Upload through a public link: never overwrites, groups files per link and enforces its limits.
async fn public_upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PublicQuery>,
    mut multipart: Multipart,
) -> Result<Json<PublicUploadResult>, AppError> {
    check_origin(&state, &headers)?;
    let link = active_link(&state, &query.p)
        .await?
        .ok_or_else(link_not_found)?;
    if headers.get("x-csrf-token").and_then(|v| v.to_str().ok()) != Some(link.csrf.as_str()) {
        return Err(AppError(StatusCode::FORBIDDEN, "invalid_csrf"));
    }
    if link.remaining_files() == Some(0) {
        return Err(file_limit());
    }
    let cap = link
        .remaining_bytes()
        .map(|bytes| u64::try_from(bytes).unwrap_or(0));
    let (name, temp, size) = receive_upload(&state, &mut multipart, cap).await?;
    let size_db = i64::try_from(size).map_err(|_| bad_request())?;
    let _guard = state.files_lock.lock().await;
    let files_dir = state.config.data.join("files");
    let name = link_unique_name(&temp.0, &files_dir, &name).await?;
    let recorded = record_public_upload(&state, &link, &name, size_db).await;
    let counters = match recorded {
        Ok(Some(counters)) => counters,
        Ok(None) | Err(_) => {
            let cleanup = tokio::fs::remove_file(files_dir.join(&name)).await;
            if let Err(error) = &cleanup {
                tracing::error!("failed to remove rejected public upload: {error}");
            }
            if let Err(error) = recorded {
                state.reconcile_after_failure("public upload").await;
                return Err(internal(error));
            }
            if cleanup.is_err() {
                state.reconcile_after_failure("public upload").await;
            }
            return Err(match active_link(&state, &query.p).await? {
                None => link_not_found(),
                Some(current) if current.remaining_files() == Some(0) => file_limit(),
                Some(_) => AppError(StatusCode::PAYLOAD_TOO_LARGE, "limit_exceeded"),
            });
        }
    };
    state.notify_change();
    let (used_files, used_bytes) = counters;
    Ok(Json(PublicUploadResult {
        name,
        size,
        remaining_files: link.max_files.map(|max| (max - used_files).max(0)),
        remaining_bytes: link.max_bytes.map(|max| (max - used_bytes).max(0)),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::PasswordHasher;
    use axum_test::TestServer;

    async fn test_state() -> (tempfile::TempDir, AppState) {
        let dir = tempfile::tempdir().unwrap();
        let hash = Argon2::default()
            .hash_password_with_salt(b"test-password", b"test-salt-123456")
            .unwrap()
            .to_string();
        let state = AppState::new(Config {
            listen: "127.0.0.1:0".into(),
            data: dir.path().into(),
            origin: "https://files.example.com".into(),
            password_hash: hash,
        })
        .await
        .unwrap();
        (dir, state)
    }

    fn multipart(name: &str, content: &str) -> String {
        format!(
            "--boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n{content}\r\n--boundary--\r\n"
        )
    }

    #[tokio::test]
    async fn live_updates_follow_every_change() {
        let (_dir, state) = test_state().await;
        let (id, csrf) = new_session(&state, true);
        let server = TestServer::new(router(state.clone()));
        let cookie = format!("{SESSION_COOKIE}={id}");
        let mut changes = state.changes.subscribe();
        server
            .get("/_/api/events")
            .await
            .assert_status(StatusCode::UNAUTHORIZED);

        let upload = |name: &'static str, overwrite: u8| {
            server
                .post(&format!("/_/api/upload?overwrite={overwrite}"))
                .add_header(header::COOKIE, &cookie)
                .add_header(header::ORIGIN, "https://files.example.com")
                .add_header("x-csrf-token", &csrf)
                .text(multipart(name, "content"))
                .content_type("multipart/form-data; boundary=boundary")
        };
        upload("a.txt", 0).await.assert_status_ok();
        assert_eq!(changes.try_recv().unwrap(), 1);
        upload("a.txt", 0).await.assert_status(StatusCode::CONFLICT);
        assert!(changes.try_recv().is_err());
        upload("b.txt", 0).await.assert_status_ok();
        assert_eq!(changes.try_recv().unwrap(), 2);

        server
            .put("/_/api/files/a.txt")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .json(&serde_json::json!({"name": "c.txt"}))
            .await
            .assert_status(StatusCode::NO_CONTENT);
        assert_eq!(changes.try_recv().unwrap(), 3);

        let layout = |body: serde_json::Value| {
            server
                .put("/_/api/layout")
                .add_header(header::COOKIE, &cookie)
                .add_header(header::ORIGIN, "https://files.example.com")
                .add_header("x-csrf-token", &csrf)
                .json(&body)
        };
        layout(
            serde_json::json!({"items": [{"group": {"name": "G", "files": ["c.txt", "b.txt"]}}]}),
        )
        .await
        .assert_status(StatusCode::NO_CONTENT);
        assert_eq!(changes.try_recv().unwrap(), 4);
        layout(serde_json::json!({"items": [{"file": "c.txt"}]}))
            .await
            .assert_status(StatusCode::CONFLICT);
        assert!(changes.try_recv().is_err());

        server
            .delete("/_/api/files/b.txt")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .await
            .assert_status(StatusCode::NO_CONTENT);
        assert_eq!(changes.try_recv().unwrap(), 5);

        let page = server.get("/_/").add_header(header::COOKIE, &cookie).await;
        assert!(
            page.text()
                .contains(r#"<meta name="revision" content="5">"#)
        );

        // The stream starts with the current revision, follows changes and ends on shutdown or
        // when its session is gone.
        let stream = |session_id: &str| EventStream {
            changes: state.changes.subscribe(),
            shutdown: state.shutdown.subscribe(),
            session_check: tokio::time::interval(Duration::from_millis(10)),
            initial: true,
            session_id: session_id.to_owned(),
            state: state.clone(),
        };
        let (_, live) = next_event(stream(&id)).await.unwrap();
        state.notify_change();
        let (_, _live) = next_event(live).await.unwrap();
        assert!(next_event(stream("missing")).await.is_some());
        let (_, orphan) = next_event(stream("missing")).await.unwrap();
        assert!(next_event(orphan).await.is_none());
        let (_, live) = next_event(stream(&id)).await.unwrap();
        state.shutdown();
        assert!(next_event(live).await.is_none());
    }

    #[tokio::test]
    async fn upload_collision_overwrite_delete_and_csrf() {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .try_init();
        let (dir, state) = test_state().await;
        let (id, csrf) = new_session(&state, true);
        let server = TestServer::new(router(state.clone()));
        let cookie = format!("{SESSION_COOKIE}={id}");
        let request = |name, content| multipart(name, content);
        server
            .method(axum::http::Method::HEAD, "/_/api/exists?name=anything")
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        server
            .post("/_/api/upload")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .text(request("test.txt", "blocked"))
            .content_type("multipart/form-data; boundary=boundary")
            .await
            .assert_status(StatusCode::FORBIDDEN);
        server
            .post("/_/api/upload")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .text(request("../traversal", "blocked"))
            .content_type("multipart/form-data; boundary=boundary")
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        server
            .post("/_/api/upload")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .text(request("_login", "blocked"))
            .content_type("multipart/form-data; boundary=boundary")
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        let response = server
            .post("/_/api/upload?overwrite=0")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .text(request("test #.txt", "first"))
            .content_type("multipart/form-data; boundary=boundary")
            .await;
        response.assert_status_ok();
        assert_eq!(
            tokio::fs::read(dir.path().join("files").join("test #.txt"))
                .await
                .unwrap(),
            b"first"
        );
        let response = server
            .post("/_/api/upload?overwrite=0")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .text(request("test #.txt", "second"))
            .content_type("multipart/form-data; boundary=boundary")
            .await;
        response.assert_status(StatusCode::CONFLICT);
        assert_eq!(response.json::<serde_json::Value>()["error"], "exists");
        assert_eq!(
            tokio::fs::read(dir.path().join("files").join("test #.txt"))
                .await
                .unwrap(),
            b"first"
        );
        let response = server
            .post("/_/api/upload?overwrite=1")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .text(request("test #.txt", "second"))
            .content_type("multipart/form-data; boundary=boundary")
            .await;
        response.assert_status_ok();
        assert_eq!(
            tokio::fs::read(dir.path().join("files").join("test #.txt"))
                .await
                .unwrap(),
            b"second"
        );
        let size: i64 = sqlx::query_scalar("SELECT size FROM files WHERE name = ?")
            .bind("test #.txt")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(size, 6);
        server
            .method(
                axum::http::Method::HEAD,
                "/_/api/exists?name=test%20%23.txt",
            )
            .add_header(header::COOKIE, &cookie)
            .await
            .assert_status_ok();
        let page = server.get("/_/").add_header(header::COOKIE, &cookie).await;
        assert!(page.text().contains("test%20%23.txt"));
        server
            .delete("/_/api/files/test%20%23.txt")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://evil.example")
            .add_header("x-csrf-token", &csrf)
            .await
            .assert_status(StatusCode::FORBIDDEN);
        server
            .delete("/_/api/files/test%20%23.txt")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .await
            .assert_status(StatusCode::NO_CONTENT);
        assert!(!dir.path().join("files").join("test #.txt").exists());
        server
            .delete("/_/api/files/..%2ftest")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        assert!(
            std::fs::read_dir(dir.path().join("tmp"))
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[tokio::test]
    async fn file_rename_validates_and_updates_disk_and_database() {
        let (dir, state) = test_state().await;
        let (id, csrf) = new_session(&state, true);
        let server = TestServer::new(router(state.clone()));
        let cookie = format!("{SESSION_COOKIE}={id}");
        let files_dir = dir.path().join("files");
        let uploaded_at = "2026-01-02T03:04:05+00:00";

        tokio::fs::write(files_dir.join("old.txt"), b"original")
            .await
            .unwrap();
        sqlx::query("INSERT INTO files(name, size, mime, uploaded_at) VALUES (?, ?, ?, ?)")
            .bind("old.txt")
            .bind(8_i64)
            .bind(mime("old.txt"))
            .bind(uploaded_at)
            .execute(&state.db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO files(name, size, mime, uploaded_at) VALUES (?, ?, ?, ?)")
            .bind("occupied.txt")
            .bind(4_i64)
            .bind(mime("occupied.txt"))
            .bind(uploaded_at)
            .execute(&state.db)
            .await
            .unwrap();
        tokio::fs::write(files_dir.join("disk-only.txt"), b"keep")
            .await
            .unwrap();

        server
            .method(axum::http::Method::PUT, "/_/api/files/old.txt")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .text(r#"{"name":"new.txt"}"#)
            .content_type("application/json")
            .await
            .assert_status(StatusCode::FORBIDDEN);

        let invalid = server
            .method(axum::http::Method::PUT, "/_/api/files/old.txt")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .text(r#"{"name":"_private.txt"}"#)
            .content_type("application/json")
            .await;
        invalid.assert_status(StatusCode::BAD_REQUEST);
        assert_eq!(invalid.json::<serde_json::Value>()["error"], "invalid_name");

        server
            .method(axum::http::Method::PUT, "/_/api/files/old.txt")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .text(r#"{"name":"old.txt"}"#)
            .content_type("application/json")
            .await
            .assert_status(StatusCode::NO_CONTENT);

        server
            .method(axum::http::Method::PUT, "/_/api/files/old.txt")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .text(r#"{"name":"occupied.txt"}"#)
            .content_type("application/json")
            .await
            .assert_status(StatusCode::CONFLICT);
        server
            .method(axum::http::Method::PUT, "/_/api/files/old.txt")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .text(r#"{"name":"disk-only.txt"}"#)
            .content_type("application/json")
            .await
            .assert_status(StatusCode::CONFLICT);

        let renamed = server
            .method(axum::http::Method::PUT, "/_/api/files/old.txt")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .text(r#"{"name":"renamed.svg"}"#)
            .content_type("application/json")
            .await;
        renamed.assert_status(StatusCode::NO_CONTENT);
        assert!(!files_dir.join("old.txt").exists());
        assert_eq!(
            tokio::fs::read(files_dir.join("renamed.svg"))
                .await
                .unwrap(),
            b"original"
        );
        assert_eq!(
            tokio::fs::read(files_dir.join("disk-only.txt"))
                .await
                .unwrap(),
            b"keep"
        );
        let (size, renamed_mime, renamed_at): (i64, String, String) =
            sqlx::query_as("SELECT size, mime, uploaded_at FROM files WHERE name = ?")
                .bind("renamed.svg")
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(size, 8);
        assert_eq!(renamed_mime, mime("renamed.svg"));
        assert_eq!(renamed_at, uploaded_at);
        let old_exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM files WHERE name = ?)")
                .bind("old.txt")
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert!(!old_exists);

        let page = server.get("/_/").add_header(header::COOKIE, &cookie).await;
        page.assert_status_ok();
        assert!(page.text().contains("renamed.svg"));
        assert!(
            page.text()
                .contains("class=\"secondary rename icon-button\"")
        );
        assert!(page.text().contains("id=\"rename-dialog\""));
        assert!(page.text().contains("id=\"file-search\""));
        assert!(page.text().contains("id=\"rename-generate\""));

        server
            .method(axum::http::Method::PUT, "/_/api/files/missing.txt")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .text(r#"{"name":"another.txt"}"#)
            .content_type("application/json")
            .await
            .assert_status(StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn login_and_startup_reconciliation() {
        let (dir, state) = test_state().await;
        tokio::fs::write(dir.path().join("files").join("manual.txt"), b"manual")
            .await
            .unwrap();
        state.reconcile().await.unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT size FROM files WHERE name = 'manual.txt'")
                .fetch_one(&state.db)
                .await
                .unwrap(),
            6
        );
        tokio::fs::remove_file(dir.path().join("files").join("manual.txt"))
            .await
            .unwrap();
        state.reconcile().await.unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM files")
                .fetch_one(&state.db)
                .await
                .unwrap(),
            0
        );
        sqlx::query("INSERT INTO files(name, size, mime, uploaded_at) VALUES (?, 0, 'text/plain', '2026-01-01')")
            .bind("space ?#.txt").execute(&state.db).await.unwrap();
        let (authenticated_id, _) = new_session(&state, true);
        let server = TestServer::new(router(state.clone()));
        let root = server.get("/").await;
        root.assert_status(StatusCode::SEE_OTHER);
        assert_eq!(root.header(header::LOCATION), "/_/");
        server
            .get("/missing.txt")
            .await
            .assert_status(StatusCode::NOT_FOUND);
        let rendered = server
            .get("/_/")
            .add_header(
                header::COOKIE,
                format!("{SESSION_COOKIE}={authenticated_id}"),
            )
            .await;
        assert!(
            rendered
                .text()
                .contains("https://files.example.com/space%20%3F%23.txt")
        );
        assert_eq!(rendered.header(header::REFERRER_POLICY), "same-origin");

        // Opening the panel extends the session by another 30 days, also in the cookie.
        state
            .sessions
            .lock()
            .unwrap()
            .get_mut(&authenticated_id)
            .unwrap()
            .expires = Instant::now() + Duration::from_secs(1);
        let refreshed = server
            .get("/_/")
            .add_header(
                header::COOKIE,
                format!("{SESSION_COOKIE}={authenticated_id}"),
            )
            .await;
        refreshed.assert_status_ok();
        assert_eq!(
            refreshed.header(header::SET_COOKIE),
            format!(
                "{SESSION_COOKIE}={authenticated_id}; Path=/_/; Max-Age=2592000; HttpOnly; Secure; SameSite=Strict"
            )
        );
        assert!(
            state.sessions.lock().unwrap()[&authenticated_id].expires
                > Instant::now() + Duration::from_secs(29 * 24 * 60 * 60)
        );

        // An expired session is not extended and redirects to the sign-in page.
        let (expired_id, _) = new_session(&state, true);
        state
            .sessions
            .lock()
            .unwrap()
            .get_mut(&expired_id)
            .unwrap()
            .expires = Instant::now();
        let expired = server
            .get("/_/")
            .add_header(header::COOKIE, format!("{SESSION_COOKIE}={expired_id}"))
            .await;
        expired.assert_status(StatusCode::SEE_OTHER);
        assert_eq!(expired.header(header::LOCATION), "/_/login");
        assert!(expired.maybe_header(header::SET_COOKIE).is_none());
        assert!(
            rendered
                .header(header::CONTENT_SECURITY_POLICY)
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'")
        );
        tokio::fs::write(dir.path().join("files").join("_"), b"not a route")
            .await
            .unwrap();
        let login_page = server.get("/_/login").await;
        login_page.assert_status_ok();
        assert!(login_page.text().contains("Zaloguj się"));
        assert!(login_page.text().contains("/_/static/favicon.svg"));
        let favicon = server.get("/_/static/favicon.svg").await;
        favicon.assert_status_ok();
        assert_eq!(favicon.header(header::CONTENT_TYPE), "image/svg+xml");
        assert!(
            login_page
                .header(header::SET_COOKIE)
                .to_str()
                .unwrap()
                .contains("Max-Age=43200;")
        );
        assert!(state.reconcile().await.is_err());
        tokio::fs::remove_file(dir.path().join("files").join("_"))
            .await
            .unwrap();
        state
            .attempts
            .lock()
            .unwrap()
            .extend(std::iter::repeat_n(Instant::now(), LOGIN_ATTEMPTS));
        let (id, csrf) = new_session(&state, false);
        server
            .post("/_/login")
            .add_header(header::COOKIE, format!("{SESSION_COOKIE}={id}"))
            .add_header(header::ORIGIN, "https://files.example.com")
            .form(&[("password", "test-password"), ("csrf", csrf.as_str())])
            .await
            .assert_status(StatusCode::FORBIDDEN);
        server
            .post("/_/login")
            .add_header(header::COOKIE, format!("{SESSION_COOKIE}={id}"))
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .form(&[("password", "test-password"), ("csrf", csrf.as_str())])
            .await
            .assert_status(StatusCode::TOO_MANY_REQUESTS);
        state.attempts.lock().unwrap().clear();
        let response = server
            .post("/_/login")
            .add_header(header::COOKIE, format!("{SESSION_COOKIE}={id}"))
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .form(&[("password", "test-password"), ("csrf", csrf.as_str())])
            .await;
        response.assert_status(StatusCode::SEE_OTHER);
        assert_eq!(response.header(header::LOCATION), "/_/");
        assert!(
            response
                .header(header::SET_COOKIE)
                .to_str()
                .unwrap()
                .contains("Path=/_/; Max-Age=2592000; HttpOnly; Secure; SameSite=Strict")
        );
        let set_cookie = response.header(header::SET_COOKIE);
        let session_cookie = set_cookie.to_str().unwrap().split(';').next().unwrap();
        let session_id = session_cookie.split_once('=').unwrap().1;
        let logout_csrf = state.sessions.lock().unwrap()[session_id].csrf.clone();
        let logout_response = server
            .post("/_/logout")
            .add_header(header::COOKIE, session_cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &logout_csrf)
            .await;
        logout_response.assert_status(StatusCode::NO_CONTENT);
        assert!(
            logout_response
                .header(header::SET_COOKIE)
                .to_str()
                .unwrap()
                .contains("Path=/_/; Max-Age=0")
        );
        assert!(!state.sessions.lock().unwrap().contains_key(session_id));
    }

    #[tokio::test]
    #[ignore = "writes over 1 GiB to disk; run explicitly"]
    async fn upload_over_one_gib_streaming() {
        use tokio::io::AsyncReadExt;

        let (dir, state) = test_state().await;
        let (id, csrf) = new_session(&state, true);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, router(state)).await.unwrap() });
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        let prefix = b"--boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"large.bin\"\r\n\r\n";
        let suffix = b"\r\n--boundary--\r\n";
        let size: u64 = 1024 * 1024 * 1024 + 1;
        let header = format!(
            "POST /_/api/upload HTTP/1.1\r\nHost: localhost\r\nOrigin: https://files.example.com\r\nCookie: {SESSION_COOKIE}={id}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: multipart/form-data; boundary=boundary\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            size + prefix.len() as u64 + suffix.len() as u64
        );
        client.write_all(header.as_bytes()).await.unwrap();
        client.write_all(prefix).await.unwrap();
        let chunk = [b'x'; 64 * 1024];
        let mut remaining = size;
        while remaining != 0 {
            let count = remaining.min(chunk.len() as u64) as usize;
            client.write_all(&chunk[..count]).await.unwrap();
            remaining -= count as u64;
        }
        client.write_all(suffix).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(
            response.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&response)
        );
        assert_eq!(
            tokio::fs::metadata(dir.path().join("files").join("large.bin"))
                .await
                .unwrap()
                .len(),
            size
        );
        task.abort();
    }
    #[tokio::test]
    async fn layout_groups_files_and_validates() {
        let (dir, state) = test_state().await;
        let (id, csrf) = new_session(&state, true);
        let server = TestServer::new(router(state.clone()));
        let cookie = format!("{SESSION_COOKIE}={id}");
        for name in ["a.png", "b.mp4", "c.zip"] {
            server
                .post("/_/api/upload")
                .add_header(header::COOKIE, &cookie)
                .add_header(header::ORIGIN, "https://files.example.com")
                .add_header("x-csrf-token", &csrf)
                .text(multipart(name, "data"))
                .content_type("multipart/form-data; boundary=boundary")
                .await
                .assert_status_ok();
        }
        let put = |body: &'static str, with_csrf: bool| {
            let mut request = server
                .put("/_/api/layout")
                .add_header(header::COOKIE, &cookie)
                .add_header(header::ORIGIN, "https://files.example.com")
                .text(body)
                .content_type("application/json");
            if with_csrf {
                request = request.add_header("x-csrf-token", &csrf);
            }
            request
        };
        let valid = r#"{"items":[{"file":"c.zip"},{"group":{"name":"  Media ","files":["b.mp4","a.png"]}}]}"#;
        put(valid, false).await.assert_status(StatusCode::FORBIDDEN);
        put(r#"{"items":[{"file":"c.zip"},{"file":"a.png"}]}"#, true)
            .await
            .assert_status(StatusCode::CONFLICT);
        put(
            r#"{"items":[{"file":"c.zip"},{"file":"a.png"},{"file":"b.mp4"},{"file":"x.txt"}]}"#,
            true,
        )
        .await
        .assert_status(StatusCode::CONFLICT);
        put(
            r#"{"items":[{"file":"c.zip"},{"file":"a.png"},{"file":"b.mp4"},{"file":"a.png"}]}"#,
            true,
        )
        .await
        .assert_status(StatusCode::BAD_REQUEST);
        let invalid = put(
            r#"{"items":[{"file":"c.zip"},{"group":{"name":"   ","files":["b.mp4","a.png"]}}]}"#,
            true,
        )
        .await;
        invalid.assert_status(StatusCode::BAD_REQUEST);
        assert_eq!(
            invalid.json::<serde_json::Value>()["error"],
            "invalid_group_name"
        );
        put(
            r#"{"items":[{"file":"c.zip"},{"file":"a.png"},{"file":"b.mp4"},{"group":{"name":"Empty","files":[]}}]}"#,
            true,
        )
        .await
        .assert_status(StatusCode::BAD_REQUEST);
        put(valid, true).await.assert_status(StatusCode::NO_CONTENT);

        let grouped: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT f.name, g.name, f.position FROM files f JOIN file_groups g ON g.id = f.group_id \
             ORDER BY f.position",
        )
        .fetch_all(&state.db)
        .await
        .unwrap();
        assert_eq!(
            grouped,
            vec![
                ("b.mp4".into(), "Media".into(), 0),
                ("a.png".into(), "Media".into(), 1)
            ]
        );
        let page = server.get("/_/").add_header(header::COOKIE, &cookie).await;
        let text = page.text();
        assert!(text.contains("<span class=\"group-name\">Media</span>"));
        assert!(text.contains("class=\"group\" data-collapsed"));
        assert!(text.contains("id=\"toggle-all-groups\""));
        assert!(text.contains("href=\"#icon-video\""));
        assert!(text.find("c.zip").unwrap() < text.find("group-name\">Media").unwrap());
        assert!(text.find("b.mp4").unwrap() < text.find("a.png").unwrap());

        // New uploads land at the top of the root level; overwriting keeps the group.
        for (name, overwrite) in [("d.txt", 0), ("a.png", 1)] {
            server
                .post(&format!("/_/api/upload?overwrite={overwrite}"))
                .add_header(header::COOKIE, &cookie)
                .add_header(header::ORIGIN, "https://files.example.com")
                .add_header("x-csrf-token", &csrf)
                .text(multipart(name, "new"))
                .content_type("multipart/form-data; boundary=boundary")
                .await
                .assert_status_ok();
        }
        let text = server
            .get("/_/")
            .add_header(header::COOKIE, &cookie)
            .await
            .text();
        assert!(text.find("d.txt").unwrap() < text.find("c.zip").unwrap());
        let group_of = |name: &'static str| {
            let db = state.db.clone();
            async move {
                sqlx::query_scalar::<_, Option<String>>(
                    "SELECT g.name FROM files f LEFT JOIN file_groups g ON g.id = f.group_id \
                     WHERE f.name = ?",
                )
                .bind(name)
                .fetch_one(&db)
                .await
                .unwrap()
            }
        };
        assert_eq!(group_of("a.png").await.as_deref(), Some("Media"));
        assert_eq!(group_of("d.txt").await, None);

        // Renaming keeps the group; deleting the last files removes it.
        server
            .put("/_/api/files/a.png")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, "https://files.example.com")
            .add_header("x-csrf-token", &csrf)
            .text(r#"{"name":"renamed.png"}"#)
            .content_type("application/json")
            .await
            .assert_status(StatusCode::NO_CONTENT);
        assert_eq!(group_of("renamed.png").await.as_deref(), Some("Media"));
        for name in ["renamed.png", "b.mp4"] {
            server
                .delete(&format!("/_/api/files/{name}"))
                .add_header(header::COOKIE, &cookie)
                .add_header(header::ORIGIN, "https://files.example.com")
                .add_header("x-csrf-token", &csrf)
                .await
                .assert_status(StatusCode::NO_CONTENT);
        }
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM file_groups")
                .fetch_one(&state.db)
                .await
                .unwrap(),
            0
        );
        let text = server
            .get("/_/")
            .add_header(header::COOKIE, &cookie)
            .await
            .text();
        assert!(
            text.contains("id=\"toggle-all-groups\" type=\"button\" class=\"secondary\" hidden")
        );
        drop(dir);
    }

    #[tokio::test]
    async fn public_links_upload_with_limits_and_groups() {
        let (dir, state) = test_state().await;
        let (id, csrf) = new_session(&state, true);
        let server = TestServer::new(router(state.clone()));
        let cookie = format!("{SESSION_COOKIE}={id}");
        let origin = "https://files.example.com";
        let files_dir = dir.path().join("files");
        let mut changes = state.changes.subscribe();

        let create = |body: serde_json::Value| {
            server
                .post("/_/api/public-links")
                .add_header(header::COOKIE, &cookie)
                .add_header(header::ORIGIN, origin)
                .add_header("x-csrf-token", &csrf)
                .json(&body)
        };
        server
            .post("/_/api/public-links")
            .add_header(header::ORIGIN, origin)
            .json(&serde_json::json!({"utc_offset_minutes": 60}))
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        server
            .post("/_/api/public-links")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, origin)
            .json(&serde_json::json!({"utc_offset_minutes": 60}))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        create(serde_json::json!({"max_files": 0, "utc_offset_minutes": 60}))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        create(serde_json::json!({"utc_offset_minutes": 2000}))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        let created = create(serde_json::json!({
            "max_files": 3, "max_mb": 1, "expires_hours": 24, "utc_offset_minutes": 60
        }))
        .await;
        created.assert_status(StatusCode::CREATED);
        let created = created.json::<serde_json::Value>();
        let token = created["token"].as_str().unwrap().to_owned();
        assert_eq!(token.len(), PUBLIC_TOKEN_LEN);
        assert!(token.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_eq!(
            created["url"],
            format!("https://files.example.com/_/?p={token}")
        );
        assert_eq!(changes.try_recv().unwrap(), 1);
        let link_csrf: String = sqlx::query_scalar("SELECT csrf FROM public_links WHERE token = ?")
            .bind(&token)
            .fetch_one(&state.db)
            .await
            .unwrap();
        let group_name = format!(
            "{token} - {}",
            Utc::now()
                .with_timezone(&FixedOffset::east_opt(3600).unwrap())
                .format("%Y-%m-%d")
        );

        let panel = server.get("/_/").add_header(header::COOKIE, &cookie).await;
        assert!(panel.text().contains(&format!("data-token=\"{token}\"")));
        assert!(!panel.text().contains(&link_csrf));

        // The public page needs no session and leaves the owner's cookie alone.
        let public = server.get(&format!("/_/?p={token}")).await;
        public.assert_status_ok();
        assert!(public.maybe_header(header::SET_COOKIE).is_none());
        assert!(public.text().contains(&link_csrf));
        assert!(public.text().contains("data-max-files=\"3\""));
        assert!(public.text().contains("data-max-bytes=\"1048576\""));
        assert!(!public.text().contains(&csrf));
        let missing = server.get("/_/?p=missing").await;
        missing.assert_status(StatusCode::NOT_FOUND);
        assert!(missing.text().contains("Link jest nieaktywny"));

        let public_upload = |token: &str, link_csrf: &str, origin: &str, name: &str, body: &str| {
            server
                .post(&format!("/_/api/public/upload?p={token}"))
                .add_header(header::ORIGIN, origin)
                .add_header("x-csrf-token", link_csrf)
                .text(multipart(name, body))
                .content_type("multipart/form-data; boundary=boundary")
        };
        public_upload(&token, &link_csrf, "https://evil.example", "a.txt", "x")
            .await
            .assert_status(StatusCode::FORBIDDEN);
        public_upload(&token, &csrf, origin, "a.txt", "x")
            .await
            .assert_status(StatusCode::FORBIDDEN);
        public_upload("missing", &link_csrf, origin, "a.txt", "x")
            .await
            .assert_status(StatusCode::NOT_FOUND);

        tokio::fs::write(files_dir.join("a.txt"), b"owner")
            .await
            .unwrap();
        state.reconcile().await.unwrap();
        let first = public_upload(&token, &link_csrf, origin, "a.txt", "first").await;
        first.assert_status_ok();
        let first = first.json::<serde_json::Value>();
        assert_eq!(first["name"], "a (2).txt");
        assert_eq!(first["remaining_files"], 2);
        assert_eq!(first["remaining_bytes"], 1024 * 1024 - 5);
        assert_eq!(
            tokio::fs::read(files_dir.join("a.txt")).await.unwrap(),
            b"owner"
        );
        assert_eq!(
            tokio::fs::read(files_dir.join("a (2).txt")).await.unwrap(),
            b"first"
        );
        let group_of = |name: &'static str| {
            let db = state.db.clone();
            async move {
                sqlx::query_scalar::<_, Option<String>>(
                    "SELECT g.name FROM files f LEFT JOIN file_groups g ON g.id = f.group_id \
                     WHERE f.name = ?",
                )
                .bind(name)
                .fetch_one(&db)
                .await
                .unwrap()
            }
        };
        assert_eq!(group_of("a (2).txt").await, Some(group_name.clone()));
        assert_eq!(group_of("a.txt").await, None);

        // A layout save recreates groups; the next upload still joins the link's group.
        server
            .put("/_/api/layout")
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, origin)
            .add_header("x-csrf-token", &csrf)
            .json(&serde_json::json!({"items": [
                {"file": "a.txt"},
                {"group": {"name": "Renamed", "files": ["a (2).txt"]}}
            ]}))
            .await
            .assert_status(StatusCode::NO_CONTENT);
        public_upload(&token, &link_csrf, origin, "b.txt", "second")
            .await
            .assert_status_ok();
        assert_eq!(group_of("b.txt").await.as_deref(), Some("Renamed"));
        let page = server.get("/_/").add_header(header::COOKIE, &cookie).await;
        let text = page.text();
        assert!(text.find("a (2).txt").unwrap() < text.find("b.txt").unwrap());

        // The byte limit stops the stream and leaves nothing behind.
        let large = "x".repeat(1024 * 1024);
        let rejected = public_upload(&token, &link_csrf, origin, "big.txt", &large).await;
        rejected.assert_status(StatusCode::PAYLOAD_TOO_LARGE);
        assert!(!files_dir.join("big.txt").exists());
        assert!(
            std::fs::read_dir(dir.path().join("tmp"))
                .unwrap()
                .next()
                .is_none()
        );
        public_upload(&token, &link_csrf, origin, "c.txt", "third")
            .await
            .assert_status_ok();
        let limited = public_upload(&token, &link_csrf, origin, "d.txt", "fourth").await;
        limited.assert_status(StatusCode::FORBIDDEN);
        assert_eq!(limited.json::<serde_json::Value>()["error"], "file_limit");
        assert!(!files_dir.join("d.txt").exists());

        // Deleting the link keeps its files and detaches them.
        server
            .delete(&format!("/_/api/public-links/{token}"))
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, origin)
            .await
            .assert_status(StatusCode::FORBIDDEN);
        let mut changes = state.changes.subscribe();
        server
            .delete(&format!("/_/api/public-links/{token}"))
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, origin)
            .add_header("x-csrf-token", &csrf)
            .await
            .assert_status(StatusCode::NO_CONTENT);
        assert!(changes.try_recv().is_ok());
        server
            .delete(&format!("/_/api/public-links/{token}"))
            .add_header(header::COOKIE, &cookie)
            .add_header(header::ORIGIN, origin)
            .add_header("x-csrf-token", &csrf)
            .await
            .assert_status(StatusCode::NOT_FOUND);
        public_upload(&token, &link_csrf, origin, "e.txt", "late")
            .await
            .assert_status(StatusCode::NOT_FOUND);
        assert!(files_dir.join("c.txt").exists());
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM files WHERE public_link_id IS NOT NULL"
            )
            .fetch_one(&state.db)
            .await
            .unwrap(),
            0
        );

        // An expired link stops working and disappears from the panel.
        let unlimited = create(serde_json::json!({"utc_offset_minutes": -300}))
            .await
            .json::<serde_json::Value>();
        let expired = unlimited["token"].as_str().unwrap().to_owned();
        let expired_csrf: String =
            sqlx::query_scalar("SELECT csrf FROM public_links WHERE token = ?")
                .bind(&expired)
                .fetch_one(&state.db)
                .await
                .unwrap();
        let public = server.get(&format!("/_/?p={expired}")).await;
        public.assert_status_ok();
        assert!(public.text().contains("data-max-files=\"\""));
        sqlx::query("UPDATE public_links SET expires_at = '2020-01-01T00:00:00Z' WHERE token = ?")
            .bind(&expired)
            .execute(&state.db)
            .await
            .unwrap();
        server
            .get(&format!("/_/?p={expired}"))
            .await
            .assert_status(StatusCode::NOT_FOUND);
        public_upload(&expired, &expired_csrf, origin, "f.txt", "late")
            .await
            .assert_status(StatusCode::NOT_FOUND);
        let panel = server.get("/_/").add_header(header::COOKIE, &cookie).await;
        assert!(!panel.text().contains(&format!("data-token=\"{expired}\"")));
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM public_links")
                .fetch_one(&state.db)
                .await
                .unwrap(),
            0
        );
    }

    #[test]
    fn file_kind_by_extension() {
        assert_eq!(file_kind("a.PNG"), "image");
        assert_eq!(file_kind("x.mp4"), "video");
        assert_eq!(file_kind("s.mp3"), "audio");
        assert_eq!(file_kind("b.tar.gz"), "archive");
        assert_eq!(file_kind("r.rar"), "archive");
        assert_eq!(file_kind("heartsong.apk"), "other");
        assert_eq!(file_kind("README"), "other");
        assert_eq!(valid_group_name(" Zdjęcia ").unwrap(), "Zdjęcia");
        assert!(valid_group_name(&"g".repeat(101)).is_err());
        assert!(valid_group_name("a\nb").is_err());
    }

    #[test]
    fn filename_validation() {
        for value in [
            "", ".", ".secret", "_", "_file", "../test", "a..b", "a/b", "a\\b", "a\0b", "a\nb",
        ] {
            assert!(valid_name(value).is_err(), "{value:?}");
        }
        assert!(valid_name(&"a".repeat(256)).is_err());
        assert_eq!(valid_name("e\u{301} ?#.txt").unwrap(), "é ?#.txt");
        assert_eq!(valid_name(&"a".repeat(255)).unwrap().len(), 255);
    }
}

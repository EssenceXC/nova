//! The web interface (docs/updater.md §5): plain HTML and forms, no scripts.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use askama::Template;
use axum::body::Body;
use axum::extract::{ConnectInfo, Form, FromRequest, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use nova_recipe::vercmp;

use crate::app::App;
use crate::auth;
use crate::cve::Cve;
use crate::db::{Audit, Member, Proposal, RecipeRow, now};
use crate::pipeline::{self, WARNINGS};

type S = State<Arc<App>>;
type Pairs = Vec<(String, String)>;
type Reply = std::result::Result<Response, Error>;

const COOKIE: &str = "__Host-session";
const MAX_LOG: u64 = 512 << 10;

// -------------------------------------------------------------------- frame

/// Who sent the request.
#[derive(Clone)]
struct Session {
    user: String,
    user_id: i64,
    csrf: String,
    id: String,
    ip: String,
}

/// What every page shows.
struct Page {
    nav: &'static str,
    user: String,
    csrf: String,
    notice: Option<&'static str>,
}

impl Session {
    fn page(&self, nav: &'static str) -> Page {
        Page { nav, user: self.user.clone(), csrf: self.csrf.clone(), notice: None }
    }
}

/// The fields of a form whose token was checked.
#[derive(Clone)]
struct Fields(Pairs);

impl Fields {
    fn get(&self, name: &str) -> &str {
        self.0.iter().find(|(k, _)| k == name).map_or("", |(_, v)| v.as_str())
    }
}

struct Error {
    status: StatusCode,
    message: String,
}

impl From<anyhow::Error> for Error {
    fn from(e: anyhow::Error) -> Self {
        eprintln!("error: {e:#}");
        Self { status: StatusCode::INTERNAL_SERVER_ERROR, message: format!("{e:#}") }
    }
}

fn refuse(status: StatusCode, message: impl Into<String>) -> Error {
    Error { status, message: message.into() }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        // `guard` puts it into a page; it knows the session.
        let mut r = self.status.into_response();
        r.extensions_mut().insert(Message(self.message));
        r
    }
}

#[derive(Clone)]
struct Message(String);

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorPage {
    page: Page,
    what: String,
    message: String,
    back: Option<String>,
}

fn html(t: &impl Template) -> Reply {
    Ok(Html(t.render().context("rendering")?).into_response())
}

/// Work that waits for disks or processes.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f).await.context("the request was interrupted")?
}

fn client_ip(app: &App, headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    if app.cfg.server.behind_proxy {
        // The proxy adds the last entry; the client can make up the others.
        if let Some(ip) = headers.get_all("x-forwarded-for").iter().next_back().and_then(|v| v.to_str().ok()).and_then(|v| v.rsplit(',').next()) {
            return ip.trim().to_owned();
        }
    }
    peer.map_or_else(|| "unknown".into(), |p| p.ip().to_string())
}

fn cookie(headers: &HeaderMap) -> Option<&str> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

/// Headers for every answer; requests from other sites are refused.
async fn protect(State(app): S, req: Request, next: Next) -> Response {
    let foreign = req.method() != Method::GET && req.headers().get(header::ORIGIN).is_some_and(|o| o.as_bytes() != app.cfg.server.public_url.as_bytes());
    let mut r = if foreign { (StatusCode::FORBIDDEN, "request from another site\n").into_response() } else { next.run(req).await };
    for (k, v) in [
        (header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        // Not `no-referrer`: browsers would send `Origin: null` with our forms.
        (header::REFERRER_POLICY, "same-origin"),
        (header::STRICT_TRANSPORT_SECURITY, "max-age=63072000"),
    ] {
        r.headers_mut().insert(k, HeaderValue::from_static(v));
    }
    r.headers_mut().entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    r
}

/// Only with a session; forms only with its token. Handlers of forms get
/// [`Fields`], which nothing else creates.
async fn guard(State(app): S, peer: Option<Extension<ConnectInfo<SocketAddr>>>, mut req: Request, next: Next) -> Response {
    let id = cookie(req.headers()).map(auth::sha);
    let found = id.as_ref().and_then(|i| app.db.session(i, auth::SESSION_AGE, auth::SESSION_IDLE).ok().flatten());
    let (Some((user, csrf, user_id)), Some(id)) = (found, id) else {
        return if req.method() == Method::GET { Redirect::to("/login").into_response() } else { (StatusCode::UNAUTHORIZED, "log in first\n").into_response() };
    };
    let session = Session { user, user_id, csrf, id, ip: client_ip(&app, req.headers(), peer.map(|p| p.0.0)) };
    let back = req.uri().path().rsplit_once('/').map(|p| p.0.to_owned()).filter(|p| p.starts_with("/proposals/"));
    if req.method() == Method::POST {
        let (parts, body) = req.into_parts();
        let mut again = Request::from_parts(parts.clone(), Body::empty());
        let Ok(Form(fields)) = Form::<Pairs>::from_request(Request::from_parts(parts, body), &()).await else {
            return (StatusCode::BAD_REQUEST, "not a form\n").into_response();
        };
        let fields = Fields(fields);
        if !auth::same(fields.get("csrf"), &session.csrf) {
            return (StatusCode::FORBIDDEN, "the form is out of date, load the page again\n").into_response();
        }
        again.extensions_mut().insert(fields);
        req = again;
    }
    req.extensions_mut().insert(session.clone());
    let r = next.run(req).await;
    let Some(Message(message)) = r.extensions().get().cloned() else { return r };
    let what = match r.status() {
        StatusCode::NOT_FOUND => "Not found",
        StatusCode::INTERNAL_SERVER_ERROR => "That did not work",
        _ => "Not possible",
    };
    let body = ErrorPage { page: session.page(""), what: what.into(), message, back }.render().unwrap_or_default();
    (r.status(), Html(body)).into_response()
}

// -------------------------------------------------------------------- helpers

fn time(t: i64) -> String {
    jiff::Timestamp::from_second(t).map(|t| t.strftime("%Y-%m-%d %H:%M UTC").to_string()).unwrap_or_default()
}

fn date(t: i64) -> String {
    time(t).chars().take(10).collect()
}

fn size(b: u64) -> String {
    match b {
        0..1024 => format!("{b} B"),
        1024..1_048_576 => format!("{} KiB", b / 1024),
        _ => format!("{:.1} MiB", b as f64 / 1_048_576.0),
    }
}

/// Only web addresses become links.
fn link(u: Option<&String>) -> Option<String> {
    u.filter(|u| u.starts_with("https://") || u.starts_with("http://")).cloned()
}

struct Badge {
    text: String,
    class: &'static str,
}

struct Row {
    id: i64,
    package: String,
    old: String,
    new: String,
    state: &'static str,
    state_class: &'static str,
    badges: Vec<Badge>,
    updated: String,
    bulk: bool,
    /// For the order: worst CVE that the update fixes.
    cvss: f64,
}

fn state_name(s: &str) -> (&'static str, &'static str) {
    match s {
        "detected" => ("found", ""),
        "verifying" => ("verifying", ""),
        "building" => ("building", ""),
        "pending" => ("ready", "good"),
        "needs_manual" => ("needs work", "bad"),
        "snoozed" => ("snoozed", ""),
        "failed" => ("failed", "bad"),
        "merged" => ("merged", "good"),
        "rejected" => ("rejected", ""),
        _ => ("superseded", ""),
    }
}

fn flag_name(f: &str) -> (&'static str, &'static str) {
    match f {
        "major" => ("major update", "warn-bg"),
        "unsigned" => ("unsigned upstream", "warn-bg"),
        "signature_removed" => ("signature removed", "bad"),
        "lint" => ("new lint warnings", "warn-bg"),
        "abi_change" => ("ABI change", "warn-bg"),
        "setuid" => ("new setuid files", "bad"),
        "edited" => ("edited by hand", "warn-bg"),
        _ => ("other", ""),
    }
}

/// Nothing in it needs a closer look: signed, built, no warnings.
fn harmless(p: &Proposal) -> bool {
    // A group is always looked at on its own.
    p.group_name.is_none() && p.state == "pending" && warnings(p).is_empty() && p.build.as_ref().is_some_and(|b| b.status == "passed") && p.sources.iter().all(|s| s.unchanged || s.signer.is_some())
}

fn warnings(p: &Proposal) -> Vec<&'static str> {
    p.flags.iter().filter(|f| WARNINGS.contains(&f.as_str())).map(|f| flag_name(f).0).collect()
}

fn row(app: &App, p: &Proposal) -> Result<Row> {
    let mut badges = Vec::new();
    let fixed = pipeline::fixed_cves(app, p)?;
    let cvss = fixed.iter().filter_map(|c| c.cvss).fold(if fixed.is_empty() { -1.0 } else { 0.0 }, f64::max);
    if p.is_open() && !fixed.is_empty() {
        badges.push(Badge { text: if let [one] = &fixed[..] { format!("fixes {}", one.id) } else { format!("fixes {} CVEs", fixed.len()) }, class: "good" });
    }
    if p.group_name.is_some() {
        badges.push(Badge { text: format!("group of {}", app.db.members(p.id)?.len()), class: "" });
    }
    badges.extend(p.flags.iter().map(|f| flag_name(f)).map(|(t, class)| Badge { text: t.into(), class }));
    let (state, state_class) = state_name(&p.state);
    Ok(Row { id: p.id, package: p.package.clone(), old: p.old_version.clone(), new: p.new_version.clone(), state, state_class, badges, updated: time(p.updated_at), bulk: harmless(p), cvss })
}

/// What fixes the worst CVE first, then the newest.
fn rows(app: &App, list: &[Proposal]) -> Result<Vec<Row>> {
    let mut v: Vec<Row> = list.iter().map(|p| row(app, p)).collect::<Result<_>>()?;
    v.sort_by(|a, b| b.cvss.total_cmp(&a.cvss));
    Ok(v)
}

fn proposal(app: &App, id: i64) -> std::result::Result<Proposal, Error> {
    app.db.get(id)?.ok_or_else(|| refuse(StatusCode::NOT_FOUND, "There is no such proposal."))
}

fn to(url: String) -> Reply {
    Ok(Redirect::to(&url).into_response())
}

// -------------------------------------------------------------------- pages

#[derive(Template)]
#[template(path = "login.html")]
struct LoginPage {
    error: Option<&'static str>,
}

async fn login_page() -> Reply {
    html(&LoginPage { error: None })
}

async fn login(State(app): S, peer: Option<Extension<ConnectInfo<SocketAddr>>>, headers: HeaderMap, Form(f): Form<Pairs>) -> Reply {
    let (f, ip) = (Fields(f), client_ip(&app, &headers, peer.map(|p| p.0.0)));
    let r = blocking(move || auth::login(&app.db, f.get("user"), f.get("password"), f.get("code"), &ip)).await?;
    let (status, error) = match r {
        auth::Login::Ok(token) => {
            let c = format!("{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}", auth::SESSION_AGE);
            return Ok(([(header::SET_COOKIE, c)], Redirect::to("/")).into_response());
        }
        auth::Login::Wrong => (StatusCode::UNAUTHORIZED, "User, password or code is wrong. Every code works only once."),
        auth::Login::Locked => (StatusCode::TOO_MANY_REQUESTS, "Too many attempts. Try again in 15 minutes."),
    };
    let mut r = html(&LoginPage { error: Some(error) })?;
    *r.status_mut() = status;
    Ok(r)
}

async fn logout(State(app): S, Extension(s): Extension<Session>, Extension(_): Extension<Fields>) -> Reply {
    app.db.end_sessions(Some(&s.id))?;
    app.db.audit(&s.user, "logout", None, Some(&s.ip), "")?;
    Ok(([(header::SET_COOKIE, format!("{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"))], Redirect::to("/login")).into_response())
}

struct Tile {
    label: &'static str,
    value: String,
    href: Option<&'static str>,
    bad: bool,
}

struct CheckError {
    name: String,
    error: String,
    at: String,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct Dashboard {
    page: Page,
    tiles: Vec<Tile>,
    rows: Vec<Row>,
    errors: Vec<CheckError>,
    /// Servers that do not have `main` yet, and why.
    unpublished: Vec<(String, String)>,
    builds: bool,
}

async fn dashboard(State(app): S, Extension(s): Extension<Session>) -> Reply {
    let counts = app.db.counts()?;
    let n = |states: &[&str]| counts.iter().filter(|c| states.contains(&c.0.as_str())).map(|c| c.1).sum::<i64>();
    let recipes = app.db.recipes()?;
    let mut open_cves = 0;
    for r in &recipes {
        open_cves += app.db.cves(&r.name, &r.version)?.map_or(0, |c| c.len());
    }
    let beat: Option<i64> = app.db.meta("heartbeat")?.and_then(|v| v.parse().ok());
    let tile = |label, value: String, href, bad| Tile { label, value, href, bad };
    let mut tiles = vec![
        tile("Ready", n(&["pending"]).to_string(), Some("/proposals?state=pending"), false),
        tile("Need work", n(&["needs_manual"]).to_string(), Some("/proposals?state=needs_manual"), n(&["needs_manual"]) > 0),
        tile("In progress", n(&["detected", "verifying", "building"]).to_string(), Some("/proposals?state=open"), false),
        tile("Failed", n(&["failed"]).to_string(), Some("/proposals?state=failed"), n(&["failed"]) > 0),
        tile("Open CVEs", open_cves.to_string(), Some("/cves"), open_cves > 0),
        tile("Last check", recipes.iter().filter_map(|r| r.last_check).max().map_or("never".into(), time), Some("/packages"), false),
        tile("Last heartbeat", beat.map_or("never".into(), time), Some("/audit?action=heartbeat"), beat.is_none_or(|b| b < now() - 2 * 86400)),
    ];
    let mut unpublished = Vec::new();
    for url in &app.cfg.repo.publish {
        if let Some(e) = app.db.meta(&format!("publish error {url}"))?.filter(|e| !e.is_empty()) {
            unpublished.push((url.clone(), e));
        }
    }
    if !app.cfg.repo.publish.is_empty() {
        let all = app.cfg.repo.publish.len();
        tiles.push(tile("Published", format!("{} of {all}", all - unpublished.len()), None, !unpublished.is_empty()));
    }
    let errors = recipes.into_iter().filter_map(|r| Some(CheckError { name: r.name, error: r.last_error?, at: r.last_check.map_or_else(String::new, time) })).collect();
    let rows = rows(&app, &app.db.proposals("pending", None)?)?.into_iter().map(|r| Row { bulk: false, ..r }).collect();
    html(&Dashboard { page: s.page(""), tiles, rows, errors, unpublished, builds: app.cfg.build.enabled })
}

#[derive(Template)]
#[template(path = "proposals.html")]
struct Proposals {
    page: Page,
    tabs: Vec<(&'static str, &'static str, i64)>,
    state: String,
    rows: Vec<Row>,
    bulk: bool,
}

async fn proposals(State(app): S, Extension(s): Extension<Session>, Query(q): Query<Pairs>) -> Reply {
    let q = Fields(q);
    let state = if q.get("state").is_empty() { "open" } else { q.get("state") };
    let counts = app.db.counts()?;
    let n = |s: &str| counts.iter().find(|c| c.0 == s).map_or(0, |c| c.1);
    let tabs = vec![
        ("open", "Open", ["detected", "verifying", "building", "pending", "needs_manual", "snoozed"].iter().map(|s| n(s)).sum()),
        ("pending", "Ready", n("pending")),
        ("needs_manual", "Need work", n("needs_manual")),
        ("failed", "Failed", n("failed")),
        ("snoozed", "Snoozed", n("snoozed")),
        ("merged", "Merged", 0),
        ("rejected", "Rejected", 0),
        ("all", "All", 0),
    ];
    let rows = rows(&app, &app.db.proposals(state, None)?)?;
    let mut page = s.page("proposals");
    page.notice = match q.get("done") {
        "approved" => Some("Approved and committed to main."),
        "rejected" => Some("Rejected. This version will not be proposed again."),
        _ => None,
    };
    let bulk = rows.iter().any(|r| r.bulk);
    html(&Proposals { page, tabs, state: state.to_owned(), rows, bulk })
}

#[derive(Template)]
#[template(path = "proposal.html")]
struct ProposalPage {
    page: Page,
    row: Row,
    running: bool,
    open: bool,
    builds: bool,
    provider: String,
    created: String,
    decided: String,
    snoozed: Option<String>,
    changelog: Option<String>,
    homepage: Option<String>,
    has_log: bool,
    has_build_log: bool,
    diff: Vec<(&'static str, String)>,
    size_old: Option<String>,
    size_new: String,
    /// Title, entries, worth a look.
    lists: Vec<(&'static str, Vec<String>, bool)>,
    cves_known: bool,
    no_cpe: bool,
    fixed: Vec<Cve>,
    remaining: Vec<Cve>,
    warnings: String,
    next_week: String,
    /// A group proposal's recipes.
    members: Vec<MemberRow>,
    p: Proposal,
}

struct MemberRow {
    package: String,
    old: String,
    problem: String,
    /// Status of its test build, `""` before.
    build: String,
    build_class: &'static str,
    note: String,
    diff: Vec<(&'static str, String)>,
}

fn member_row(m: Member) -> MemberRow {
    let b = m.build.unwrap_or_default();
    MemberRow {
        diff: if m.text.is_empty() { vec![] } else { diff(&m.base_text, &m.text) },
        build_class: match b.status.as_str() {
            "passed" => "good",
            "failed" => "bad",
            _ => "",
        },
        build: b.status,
        note: b.note,
        problem: m.problem.unwrap_or_default(),
        old: m.old_version,
        package: m.package,
    }
}

fn diff(old: &str, new: &str) -> Vec<(&'static str, String)> {
    let d = similar::TextDiff::from_lines(old, new);
    let mut out = Vec::new();
    for (i, group) in d.grouped_ops(3).iter().enumerate() {
        if i > 0 {
            out.push(("gap", "⋯".to_owned()));
        }
        for c in group.iter().flat_map(|op| d.iter_changes(op)) {
            let (class, sign) = match c.tag() {
                similar::ChangeTag::Delete => ("del", '-'),
                similar::ChangeTag::Insert => ("add", '+'),
                similar::ChangeTag::Equal => ("same", ' '),
            };
            out.push((class, format!("{sign}{}", c.value().trim_end_matches('\n'))));
        }
    }
    out
}

async fn proposal_page(State(app): S, Extension(s): Extension<Session>, Path(id): Path<i64>) -> Reply {
    let p = proposal(&app, id)?;
    let tree = app.tree()?;
    let recipe = tree.index.get(&p.package).map(|e| &e.recipe);
    let b = p.build.clone().unwrap_or_default();
    let lists = vec![
        ("New setuid or setgid files", b.new_setuid, true),
        ("Libraries that are gone", b.sonames_removed, true),
        ("Packages that need them and are rebuilt", b.dependents, true),
        ("New libraries", b.sonames_added, false),
        ("Changed permissions", b.changed_modes, true),
        ("New files", b.added, false),
        ("Removed files", b.removed, false),
    ];
    let new_cves = app.db.cves(&p.package, &p.new_version)?;
    let log = |what: &str| app.cfg.logs().join(format!("{what}-{id}.log")).is_file();
    html(&ProposalPage {
        page: s.page("proposals"),
        row: row(&app, &p)?,
        running: ["detected", "verifying", "building"].contains(&p.state.as_str()),
        open: p.is_open(),
        builds: app.cfg.build.enabled,
        provider: app.db.recipes()?.into_iter().find(|r| r.name == p.package).and_then(|r| r.provider).unwrap_or_else(|| "hand".into()),
        created: time(p.created_at),
        decided: p.decided_at.map_or_else(String::new, time),
        snoozed: p.snoozed_until.map(date),
        changelog: link(recipe.and_then(|r| r.update.as_ref()).and_then(|u| u.changelog.as_ref())),
        homepage: link(recipe.and_then(|r| r.package.homepage.as_ref())),
        has_log: log("verify"),
        has_build_log: log("build"),
        diff: if p.text.is_empty() || p.group_name.is_some() { vec![] } else { diff(&p.base_text, &p.text) },
        members: if p.group_name.is_some() { app.db.members(id)?.into_iter().map(member_row).collect() } else { vec![] },
        size_old: b.size_old.map(size),
        size_new: size(b.size_new),
        lists,
        cves_known: new_cves.is_some() && app.db.cves(&p.package, &p.old_version)?.is_some(),
        no_cpe: recipe.is_none_or(|r| r.security.as_ref().is_none_or(|s| s.cpe.is_empty() && s.osv.is_empty())),
        fixed: pipeline::fixed_cves(&app, &p)?,
        remaining: new_cves.unwrap_or_default(),
        warnings: warnings(&p).join(", "),
        next_week: date(now() + 7 * 86400),
        p,
    })
}

#[derive(Template)]
#[template(path = "log.html")]
struct LogPage {
    page: Page,
    p: Proposal,
    what: &'static str,
    text: String,
    cut: bool,
    running: bool,
}

async fn log(State(app): S, Extension(s): Extension<Session>, Path((id, kind)): Path<(i64, String)>) -> Reply {
    use std::io::{Read, Seek, SeekFrom};
    let p = proposal(&app, id)?;
    let (what, file, busy) = match kind.as_str() {
        "verify" => ("Download and signatures", "verify", "verifying"),
        "build" => ("Test build", "build", "building"),
        _ => return Err(refuse(StatusCode::NOT_FOUND, "There is no such log.")),
    };
    let mut f = std::fs::File::open(app.cfg.logs().join(format!("{file}-{id}.log"))).map_err(|_| refuse(StatusCode::NOT_FOUND, "There is no log yet, or it was deleted after a month."))?;
    let len = f.metadata().context("reading the log")?.len();
    f.seek(SeekFrom::Start(len.saturating_sub(MAX_LOG))).context("reading the log")?;
    let mut b = Vec::new();
    f.take(MAX_LOG).read_to_end(&mut b).context("reading the log")?;
    html(&LogPage { page: s.page("proposals"), what, text: String::from_utf8_lossy(&b).into_owned(), cut: len > MAX_LOG, running: p.state == busy, p })
}

#[derive(Template)]
#[template(path = "edit.html")]
struct EditPage {
    page: Page,
    text: String,
    builds: bool,
    p: Proposal,
}

async fn edit_page(State(app): S, Extension(s): Extension<Session>, Path(id): Path<i64>) -> Reply {
    let p = proposal(&app, id)?;
    html(&EditPage { page: s.page("proposals"), text: if p.text.is_empty() { p.base_text.clone() } else { p.text.clone() }, builds: app.cfg.build.enabled, p })
}

struct PackageRow {
    name: String,
    version: String,
    newest: Option<String>,
    outdated: bool,
    provider: String,
    checkable: bool,
    checked: String,
    error: String,
    cves: String,
}

fn package_row(app: &App, r: RecipeRow) -> Result<PackageRow> {
    Ok(PackageRow {
        outdated: r.newest.as_ref().is_some_and(|n| vercmp(n, &r.version).is_gt()),
        cves: app.db.cves(&r.name, &r.version)?.map_or_else(|| "?".into(), |c| c.len().to_string()),
        checkable: r.provider.is_some(),
        provider: r.provider.unwrap_or_else(|| "not checked".into()),
        checked: r.last_check.map_or_else(|| "never".into(), time),
        error: r.last_error.unwrap_or_default(),
        name: r.name,
        version: r.version,
        newest: r.newest,
    })
}

#[derive(Template)]
#[template(path = "packages.html")]
struct Packages {
    page: Page,
    rows: Vec<PackageRow>,
}

async fn packages(State(app): S, Extension(s): Extension<Session>, Query(q): Query<Pairs>) -> Reply {
    let mut page = s.page("packages");
    page.notice = (Fields(q).get("done") == "check").then_some("The checks start in a few seconds.");
    html(&Packages { page, rows: app.db.recipes()?.into_iter().map(|r| package_row(&app, r)).collect::<Result<_>>()? })
}

#[derive(Template)]
#[template(path = "package.html")]
struct PackagePage {
    page: Page,
    r: PackageRow,
    description: String,
    path: String,
    update: String,
    cves: Option<Vec<Cve>>,
    rows: Vec<Row>,
}

async fn package(State(app): S, Extension(s): Extension<Session>, Path(name): Path<String>, Query(q): Query<Pairs>) -> Reply {
    let none = || refuse(StatusCode::NOT_FOUND, "There is no such package.");
    let r = app.db.recipes()?.into_iter().find(|r| r.name == name).ok_or_else(none)?;
    let tree = app.tree()?;
    let recipe = &tree.index.get(&name).ok_or_else(none)?.recipe;
    let update = recipe.update.as_ref().map(toml::to_string).transpose().context("the [update] table")?.unwrap_or_default();
    let rows = rows(&app, &app.db.proposals("all", Some(&name))?)?.into_iter().map(|r| Row { bulk: false, ..r }).collect();
    let mut page = s.page("packages");
    page.notice = (Fields(q).get("done") == "check").then_some("The check starts in a few seconds.");
    html(&PackagePage { page, description: recipe.package.description.clone(), path: r.path.clone(), update, cves: app.db.cves(&name, &r.version)?, rows, r: package_row(&app, r)? })
}

struct CveGroup {
    package: String,
    version: String,
    cves: Vec<Cve>,
    proposal: Option<i64>,
    fixes: usize,
}

#[derive(Template)]
#[template(path = "cves.html")]
struct Cves {
    page: Page,
    groups: Vec<CveGroup>,
    unknown: Vec<String>,
}

async fn cves(State(app): S, Extension(s): Extension<Session>) -> Reply {
    let (mut groups, mut unknown) = (Vec::new(), Vec::new());
    let open = app.db.proposals("open", None)?;
    for r in app.db.recipes()? {
        match app.db.cves(&r.name, &r.version)? {
            None => unknown.push(r.name),
            Some(c) if c.is_empty() => {}
            Some(cves) => {
                let p = open.iter().find(|p| p.package == r.name);
                let fixes = p.map(|p| pipeline::fixed_cves(&app, p)).transpose()?.map_or(0, |f| f.len());
                groups.push(CveGroup { package: r.name, version: r.version, cves, proposal: p.map(|p| p.id), fixes });
            }
        }
    }
    let worst = |g: &CveGroup| g.cves.iter().filter_map(|c| c.cvss).fold(0.0, f64::max);
    groups.sort_by(|a, b| worst(b).total_cmp(&worst(a)));
    html(&Cves { page: s.page("cves"), groups, unknown })
}

#[derive(Template)]
#[template(path = "audit.html")]
struct AuditPage {
    page: Page,
    action: String,
    actions: Vec<&'static str>,
    rows: Vec<(String, Audit)>,
}

async fn audit(State(app): S, Extension(s): Extension<Session>, Query(q): Query<Pairs>) -> Reply {
    let action = Fields(q).get("action").to_owned();
    let rows = app.db.audit_log(Some(action.as_str()).filter(|a| !a.is_empty()), 500)?.into_iter().map(|a| (time(a.at), a)).collect();
    html(&AuditPage { page: s.page("audit"), action, actions: vec!["detected", "approve", "reject", "snooze", "edit", "again", "heartbeat", "login", "login_failed", "settings"], rows })
}

#[derive(Template)]
#[template(path = "settings.html")]
struct Settings {
    page: Page,
    min: usize,
    facts: Vec<(&'static str, String)>,
}

async fn settings(State(app): S, Extension(s): Extension<Session>) -> Reply {
    let c = &app.cfg;
    let user = app.db.user(&s.user)?.context("no such user")?;
    let facts = vec![
        ("Version", env!("CARGO_PKG_VERSION").into()),
        ("Signing key", app.git.public_key.clone()),
        ("Commit on main", app.tree()?.commit.clone()),
        ("Checks", if c.check.enabled { format!("every {} unless the recipe says otherwise", c.check.default_interval) } else { "off".into() }),
        ("Test builds", if c.build.enabled { format!("{}, image {}, {} CPUs, {} memory, at most {}", c.build.engine, c.build.image, c.build.cpus, c.build.memory, c.build.timeout) } else { "off".into() }),
        ("CVEs", if c.cve.enabled { format!("every {}, {} NVD key", c.cve.refresh, if c.cve.nvd_api_key_file.is_some() { "with an" } else { "without an" }) } else { "off".into() }),
        ("Recovery codes left", user.recovery_codes.len().to_string()),
    ];
    html(&Settings { page: s.page("settings"), min: auth::MIN_PASSWORD, facts })
}

// -------------------------------------------------------------------- actions

const CONFLICT: StatusCode = StatusCode::CONFLICT;
const STALE: &str = "The proposal changed in the meantime. Go back and look at it again.";

/// A fresh code, not a recovery code.
fn fresh_code(app: &App, s: &Session, code: &str) -> std::result::Result<(), Error> {
    let user = app.db.user(&s.user)?.context("no such user")?;
    if app.db.login_failures(&s.ip, now() - 900)? >= 5 {
        return Err(refuse(StatusCode::TOO_MANY_REQUESTS, "Too many wrong codes. Try again in 15 minutes."));
    }
    if !auth::check_totp(&app.db, &user, code, now())? {
        app.db.login_failed(&s.ip)?;
        return Err(refuse(StatusCode::FORBIDDEN, "The code is wrong or was used before. Wait for the next one."));
    }
    Ok(())
}

async fn approve(State(app): S, Extension(s): Extension<Session>, Extension(f): Extension<Fields>, Path(id): Path<i64>) -> Reply {
    let p = proposal(&app, id)?;
    if !warnings(&p).is_empty() {
        fresh_code(&app, &s, f.get("code"))?;
    }
    blocking(move || pipeline::approve(&app, id, &s.user, &s.ip)).await.map_err(|e| refuse(CONFLICT, format!("{e:#}")))?;
    to("/proposals?state=pending&done=approved".into())
}

async fn bulk_approve(State(app): S, Extension(s): Extension<Session>, Extension(f): Extension<Fields>) -> Reply {
    let mut ids = Vec::new();
    for (_, v) in f.0.iter().filter(|(k, _)| k == "id") {
        let p = proposal(&app, v.parse().map_err(|_| refuse(StatusCode::BAD_REQUEST, "Not a number."))?)?;
        if !harmless(&p) {
            return Err(refuse(CONFLICT, format!("{} {} must be looked at on its own.", p.package, p.new_version)));
        }
        ids.push(p.id);
    }
    if ids.is_empty() {
        return Err(refuse(StatusCode::BAD_REQUEST, "Nothing was selected."));
    }
    blocking(move || {
        for id in ids {
            pipeline::approve(&app, id, &s.user, &s.ip)?;
        }
        Ok(())
    })
    .await
    .map_err(|e| refuse(CONFLICT, format!("{e:#}")))?;
    to("/proposals?state=pending&done=approved".into())
}

async fn reject(State(app): S, Extension(s): Extension<Session>, Extension(f): Extension<Fields>, Path(id): Path<i64>) -> Reply {
    let (p, reason) = (proposal(&app, id)?, f.get("reason").trim());
    if reason.is_empty() {
        return Err(refuse(StatusCode::BAD_REQUEST, "A reason is needed."));
    }
    if !app.db.reject(id, reason)? {
        return Err(refuse(CONFLICT, STALE));
    }
    app.db.audit(&s.user, "reject", Some(id), Some(&s.ip), &format!("{} {}: {reason}", p.package, p.new_version))?;
    app.db.check_now(Some(&p.package))?; // there may be another version
    to("/proposals?state=pending&done=rejected".into())
}

async fn snooze(State(app): S, Extension(s): Extension<Session>, Extension(f): Extension<Fields>, Path(id): Path<i64>) -> Reply {
    let day: jiff::civil::Date = f.get("until").parse().map_err(|_| refuse(StatusCode::BAD_REQUEST, "That is no date."))?;
    let until = day.to_zoned(jiff::tz::TimeZone::UTC).context("that date")?.timestamp().as_second();
    if until <= now() {
        return Err(refuse(StatusCode::BAD_REQUEST, "The date must be in the future."));
    }
    if !app.db.snooze(id, until)? {
        return Err(refuse(CONFLICT, STALE));
    }
    app.db.audit(&s.user, "snooze", Some(id), Some(&s.ip), &format!("until {day}"))?;
    to(format!("/proposals/{id}"))
}

async fn edit(State(app): S, Extension(s): Extension<Session>, Extension(f): Extension<Fields>, Path(id): Path<i64>) -> Reply {
    // Browsers send CRLF.
    let mut text = f.get("text").replace("\r\n", "\n");
    if !text.ends_with('\n') {
        text.push('\n');
    }
    if !app.db.edited(id, &text)? {
        return Err(refuse(CONFLICT, STALE));
    }
    app.db.audit(&s.user, "edit", Some(id), Some(&s.ip), &format!("sha256 of the new text: {}", auth::sha(&text)))?;
    to(format!("/proposals/{id}"))
}

async fn again(State(app): S, Extension(s): Extension<Session>, Extension(_): Extension<Fields>, Path(id): Path<i64>) -> Reply {
    if !app.db.set_state(id, &["pending", "needs_manual", "snoozed", "failed"], "detected")? {
        return Err(refuse(CONFLICT, STALE));
    }
    app.db.audit(&s.user, "again", Some(id), Some(&s.ip), "")?;
    to(format!("/proposals/{id}"))
}

async fn check(State(app): S, Extension(_): Extension<Session>, Extension(f): Extension<Fields>) -> Reply {
    let name = f.get("package");
    let known = app.db.recipes()?.iter().any(|r| r.name == name);
    if !name.is_empty() && !known {
        return Err(refuse(StatusCode::NOT_FOUND, "There is no such package."));
    }
    app.db.check_now(Some(name).filter(|n| !n.is_empty()))?;
    to(if known { format!("/packages/{name}?done=check") } else { "/packages?done=check".into() })
}

async fn change_password(State(app): S, Extension(s): Extension<Session>, Extension(f): Extension<Fields>) -> Reply {
    if f.get("new") != f.get("again") {
        return Err(refuse(StatusCode::BAD_REQUEST, "The two new passwords differ."));
    }
    if f.get("new").chars().count() < auth::MIN_PASSWORD {
        return Err(refuse(StatusCode::BAD_REQUEST, "The new password is too short."));
    }
    fresh_code(&app, &s, f.get("code"))?;
    let ok = blocking(move || {
        let user = app.db.user(&s.user)?.context("no such user")?;
        if !auth::check_password(f.get("old"), &user.password_hash) {
            app.db.login_failed(&s.ip)?;
            return Ok(false);
        }
        app.db.set_password(s.user_id, &auth::hash_password(f.get("new"))?)?;
        app.db.end_sessions(None)?;
        app.db.audit(&s.user, "settings", None, Some(&s.ip), "password changed")?;
        Ok(true)
    })
    .await?;
    if ok { to("/login".into()) } else { Err(refuse(StatusCode::FORBIDDEN, "The current password is wrong.")) }
}

async fn end_sessions(State(app): S, Extension(s): Extension<Session>, Extension(_): Extension<Fields>) -> Reply {
    app.db.end_sessions(None)?;
    app.db.audit(&s.user, "settings", None, Some(&s.ip), "logged out everywhere")?;
    to("/login".into())
}

async fn style() -> Response {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8"), (header::CACHE_CONTROL, "max-age=3600")], include_str!("../static/style.css")).into_response()
}

pub fn router(app: Arc<App>) -> Router {
    let inside = Router::new()
        .route("/", get(dashboard))
        .route("/logout", post(logout))
        .route("/proposals", get(proposals))
        .route("/proposals/bulk-approve", post(bulk_approve))
        .route("/proposals/{id}", get(proposal_page))
        .route("/proposals/{id}/log/{kind}", get(log))
        .route("/proposals/{id}/approve", post(approve))
        .route("/proposals/{id}/reject", post(reject))
        .route("/proposals/{id}/snooze", post(snooze))
        .route("/proposals/{id}/edit", get(edit_page).post(edit))
        .route("/proposals/{id}/again", post(again))
        .route("/packages", get(packages))
        .route("/packages/{name}", get(package))
        .route("/check", post(check))
        .route("/cves", get(cves))
        .route("/audit", get(audit))
        .route("/settings", get(settings))
        .route("/settings/password", post(change_password))
        .route("/settings/sessions", post(end_sessions))
        .fallback(async || refuse(StatusCode::NOT_FOUND, "There is no such page."))
        .layer(from_fn_with_state(app.clone(), guard));
    Router::new()
        .route("/login", get(login_page).post(login))
        .route("/healthz", get(async || "ok\n"))
        .route("/static/style.css", get(style))
        .merge(inside)
        .layer(from_fn_with_state(app.clone(), protect))
        .with_state(app)
}

//! `nova-updater git-http`: the recipe repository for everyone, read-only
//! (git's smart HTTP protocol, only `upload-pack`). A process of its own, so
//! that what the public can reach has neither the signing key nor the database.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio_util::io::ReaderStream;

/// A client lists the commits it has: far less than this.
const MAX_REQUEST: usize = 2 << 20;
const TIMEOUT: Duration = Duration::from_secs(300);
const AT_ONCE: usize = 32;

struct Served {
    repo: PathBuf,
    slots: Arc<Semaphore>,
}

type S = State<Arc<Served>>;

fn upload_pack(s: &Served, headers: &HeaderMap, extra: &[&str]) -> Command {
    let mut c = Command::new("git");
    c.args(["-c", "safe.directory=*", "upload-pack", "--strict", "--stateless-rpc"]).args(extra).arg(&s.repo);
    c.env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", "/dev/null").kill_on_drop(true).stderr(Stdio::null());
    // Version 2 asks only for the branches it wants.
    if let Some(v) = headers.get("git-protocol").and_then(|v| v.to_str().ok()).filter(|v| v.len() < 64 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"=:.".contains(&b))) {
        c.env("GIT_PROTOCOL", v);
    }
    c
}

fn answer(kind: &'static str, body: Body) -> Response {
    ([(header::CONTENT_TYPE, kind), (header::CACHE_CONTROL, "no-cache")], body).into_response()
}

async fn refs(State(s): S, Query(q): Query<Vec<(String, String)>>, headers: HeaderMap) -> Response {
    if q != [("service".to_owned(), "git-upload-pack".to_owned())] {
        return (StatusCode::FORBIDDEN, "only fetching, with git 1.6.6 or newer\n").into_response();
    }
    let Ok(_slot) = s.slots.clone().try_acquire_owned() else { return busy() };
    let out = tokio::time::timeout(TIMEOUT, upload_pack(&s, &headers, &["--advertise-refs"]).stdin(Stdio::null()).output()).await;
    match out {
        Ok(Ok(o)) if o.status.success() => {
            let mut body = b"001e# service=git-upload-pack\n0000".to_vec();
            body.extend(o.stdout);
            answer("application/x-git-upload-pack-advertisement", body.into())
        }
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn busy() -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, [(header::RETRY_AFTER, "10")], "too many requests at once\n").into_response()
}

/// Clients compress longer requests.
fn unpacked(headers: &HeaderMap, body: &Bytes) -> Option<Vec<u8>> {
    use std::io::Read;
    match headers.get(header::CONTENT_ENCODING).map(|v| v.as_bytes()) {
        None => Some(body.to_vec()),
        Some(b"gzip" | b"x-gzip") => {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(&body[..]).take(8 * MAX_REQUEST as u64).read_to_end(&mut out).ok()?;
            Some(out)
        }
        Some(_) => None,
    }
}

async fn pack(State(s): S, headers: HeaderMap, body: Bytes) -> Response {
    if headers.get(header::CONTENT_TYPE).is_none_or(|t| t.as_bytes() != b"application/x-git-upload-pack-request") {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let Some(request) = unpacked(&headers, &body) else { return StatusCode::BAD_REQUEST.into_response() };
    let Ok(slot) = s.slots.clone().try_acquire_owned() else { return busy() };
    let child = upload_pack(&s, &headers, &[]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn();
    let Ok(mut child) = child else { return StatusCode::INTERNAL_SERVER_ERROR.into_response() };
    let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else { return StatusCode::INTERNAL_SERVER_ERROR.into_response() };
    let (client, mut pipe) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        let _slot = slot;
        let work = async {
            let write = async {
                let _ = stdin.write_all(&request).await;
                drop(stdin);
            };
            // Ends early if the client goes away: the pipe is closed then.
            let read = async {
                let mut buf = vec![0; 1 << 16];
                while let Ok(n @ 1..) = stdout.read(&mut buf).await {
                    if pipe.write_all(&buf[..n]).await.is_err() {
                        let _ = child.start_kill();
                        break;
                    }
                }
            };
            tokio::join!(write, read);
            let _ = child.wait().await;
        };
        let _ = tokio::time::timeout(TIMEOUT, work).await;
    });
    answer("application/x-git-upload-pack-result", Body::from_stream(ReaderStream::new(client)))
}

pub fn router(repo: &Path) -> Result<Router> {
    ensure!(repo.join("HEAD").is_file(), "{} is no bare repository", repo.display());
    let name = repo.file_name().and_then(|n| n.to_str()).context("name of the repository")?.to_owned();
    Ok(Router::new()
        .route(&format!("/{name}/info/refs"), get(refs))
        .route(&format!("/{name}/git-upload-pack"), post(pack))
        .layer(DefaultBodyLimit::max(MAX_REQUEST))
        .with_state(Arc::new(Served { repo: repo.to_owned(), slots: Arc::new(Semaphore::new(AT_ONCE)) })))
}

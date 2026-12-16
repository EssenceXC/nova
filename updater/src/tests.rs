//! The whole way from a found version to a signed commit, through the real
//! routes. No network: sources come from a server in the test.

use std::io::{Read, Write};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt;

use crate::app::{App, on_main};
use crate::auth;
use crate::config::Config;
use crate::db::{Proposal, now};
use crate::{git, pipeline, web};

const ORIGIN: &str = "https://updater.test";
const PASSWORD: &str = "correct horse battery";

struct Setup {
    dir: tempfile::TempDir,
    app: Arc<App>,
    secret: String,
}

fn key(dir: &Path, name: &str) -> std::path::PathBuf {
    let f = dir.join(name);
    assert!(Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"]).arg(&f).status().unwrap().success());
    f
}

/// Serves every path as a file whose content is the path.
fn file_server() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut b = [0; 2048];
            let n = s.read(&mut b).unwrap();
            let path = String::from_utf8_lossy(&b[..n]).split_whitespace().nth(1).unwrap_or_default().to_owned();
            let status = if path.contains("9.9") { "404 Not Found" } else { "200 OK" };
            let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{path}", path.len());
        }
    });
    port
}

fn recipe(port: u16, version: &str) -> String {
    let sha = auth::sha(&format!("/x-{version}.tar.gz"));
    format!(
        "# kept comment\n[package]\nname = \"x\"\nversion = \"{version}\"\nrelease = 3\ndescription = \"test\"\nlicense = \"MIT\"\nhomepage = \"https://x.test/\"\n\n\
         [[source]]\nurl = \"http://127.0.0.1:{port}/x-${{version}}.tar.gz\"\nsha256 = \"{sha}\"\n\n[build]\nsystem = \"autotools\"\n\n[update]\nprovider = \"html\"\nurl = \"https://x.test/\"\nregex = 'x-([0-9.]+)'\n"
    )
}

/// A member of the group `g`.
fn member(port: u16, name: &str, version: &str, extra: &str) -> String {
    let sha = auth::sha(&format!("/{name}-{version}.tar.gz"));
    format!(
        "[package]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = 1\ndescription = \"test\"\nlicense = \"MIT\"\n\n{extra}\
         [[source]]\nurl = \"http://127.0.0.1:{port}/{name}-${{version}}.tar.gz\"\nsha256 = \"{sha}\"\n\n[build]\nsystem = \"autotools\"\n\n\
         [update]\nprovider = \"html\"\nurl = \"https://g.test/\"\nregex = 'g-([0-9.]+)'\ngroup = \"g\"\n"
    )
}

impl Setup {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let port = file_server();
        let d = dir.path();
        let seed = d.join("seed");
        std::fs::create_dir_all(seed.join("core/x")).unwrap();
        std::fs::write(seed.join("repo.toml"), "format_version = 1\nname = \"t\"\n").unwrap();
        std::fs::write(seed.join("core/x/recipe.toml"), recipe(port, "1.0")).unwrap();
        for (name, extra) in [("ga", ""), ("gb", "[dependencies]\nbuild = [\"ga\"]\n\n")] {
            std::fs::create_dir_all(seed.join(format!("core/{name}"))).unwrap();
            std::fs::write(seed.join(format!("core/{name}/recipe.toml")), member(port, name, "1.0", extra)).unwrap();
        }
        // gb is the leader
        let gb = seed.join("core/gb/recipe.toml");
        std::fs::write(&gb, std::fs::read_to_string(&gb).unwrap() + "group_leader = true\n").unwrap();
        let cfg: Config = toml::from_str(&format!(
            "data_dir = \"{0}/data\"\n[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"{ORIGIN}\"\n[repo]\nbare_path = \"{0}/r.git\"\nsigning_key = \"{1}\"\npublish = [\"{0}/mirror.git\"]\n",
            d.display(),
            key(d, "updater").display()
        ))
        .unwrap();
        let app = App::open(cfg).unwrap();
        app.git.init(&seed).unwrap();
        assert!(app.git.init(&seed).is_err(), "never a second time");
        app.reload().unwrap();
        let (secret, _) = auth::create_user(&app.db, "admin", PASSWORD).unwrap();
        Self { dir, app: Arc::new(app), secret }
    }

    fn on_disk(&self) -> String {
        self.git(&["show", "main:core/x/recipe.toml"])
    }

    fn git(&self, args: &[&str]) -> String {
        let o = Command::new("git").arg("--git-dir").arg(&self.app.git.dir).args(args).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    }

    /// A proposal for `version`, after the pipeline.
    fn propose(&self, version: &str) -> Proposal {
        let tree = self.app.tree().unwrap();
        let e = tree.index.get("x").unwrap();
        let (path, text) = (tree.path_of(e), std::fs::read_to_string(&e.path).unwrap());
        let id = self.app.db.propose(&on_main(&path, &text, e), version).unwrap().expect("a new proposal");
        self.prepare();
        self.app.db.get(id).unwrap().unwrap()
    }

    fn prepare(&self) {
        let p = self.app.db.take("detected", "verifying").unwrap().unwrap();
        pipeline::prepare(&self.app, &p).unwrap();
    }

    fn state(&self, id: i64) -> String {
        self.app.db.get(id).unwrap().unwrap().state
    }

    async fn send(&self, req: axum::http::request::Builder, body: &str) -> (StatusCode, axum::http::HeaderMap, String) {
        let r = web::router(Arc::clone(&self.app)).oneshot(req.body(Body::from(body.to_owned())).unwrap()).await.unwrap();
        let (status, headers) = (r.status(), r.headers().clone());
        (status, headers, String::from_utf8(to_bytes(r.into_body(), 1 << 24).await.unwrap().to_vec()).unwrap())
    }

    async fn get(&self, path: &str, cookie: &str) -> (StatusCode, String) {
        let (s, _, b) = self.send(Request::get(path).header(header::COOKIE, cookie), "").await;
        (s, b)
    }

    async fn post(&self, path: &str, cookie: &str, body: &str) -> (StatusCode, String) {
        let (s, _, b) = self.send(Request::post(path).header(header::COOKIE, cookie).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").header(header::ORIGIN, ORIGIN), body).await;
        (s, b)
    }

    fn code(&self, ahead: i64) -> String {
        auth::totp(&self.secret, now() / 30 + ahead)
    }

    /// Cookie and csrf token.
    async fn log_in(&self) -> (String, String) {
        // the code of the previous step, so that later ones are still unused
        let body = format!("user=admin&password={}&code={}", PASSWORD.replace(' ', "+"), self.code(-1));
        let (s, h, _) = self.send(Request::post("/login").header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"), &body).await;
        assert_eq!(s, StatusCode::SEE_OTHER);
        let set = h[header::SET_COOKIE].to_str().unwrap();
        assert!(set.contains("; Secure; HttpOnly; SameSite=Strict"));
        let cookie = set.split(';').next().unwrap().to_owned();
        let (_, page) = self.get("/", &cookie).await;
        let csrf = page.split("name=\"csrf\" value=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
        (cookie, csrf)
    }
}

#[test]
fn preparing() {
    let t = Setup::new();
    let before = t.on_disk();
    let p = t.propose("1.1");
    assert_eq!(p.sources[0].sha256, auth::sha("/x-1.1.tar.gz"));
    // only version, release and checksum change
    let want = before.replace("\"1.0\"", "\"1.1\"").replace("release = 3", "release = 1").replace(&auth::sha("/x-1.0.tar.gz"), &auth::sha("/x-1.1.tar.gz"));
    assert_eq!(p.text, want);
    assert_eq!((p.state.as_str(), p.reasons.len()), ("pending", 0), "{:?}", p.reasons);
    assert_eq!(p.flags, ["unsigned"]);
    // the same version again: nothing; a newer one replaces it
    let tree = t.app.tree().unwrap();
    let e = tree.index.get("x").unwrap();
    assert!(t.app.db.propose(&on_main("core/x/recipe.toml", &before, e), "1.1").unwrap().is_none());
    let q = t.propose("2.0");
    assert_eq!(q.flags, ["major", "unsigned"]);
    let p = t.app.db.get(p.id).unwrap().unwrap();
    assert_eq!((p.state.as_str(), p.superseded_by), ("superseded", Some(q.id)));
    // a download that fails is no decision: same proposal, next try
    let f = t.propose("9.9");
    assert_eq!(f.state, "failed");
    assert_eq!(t.propose("9.9").id, f.id);
    assert_eq!(t.on_disk(), before, "nothing reaches main by itself");
}

#[test]
fn changes_on_main() {
    let t = Setup::new();
    let p = t.propose("1.1");
    let edit = |text: &str| t.app.commit("core/x/recipe.toml", text, "x: by hand\n", |_| Ok(())).unwrap();
    edit(&p.base_text.replace("kept comment", "new comment"));
    let e = pipeline::approve(&t.app, p.id, "admin", "ip").unwrap_err().to_string();
    assert!(e.contains("changed on main") || e.contains("changed in the meantime"), "{e}");
    assert_eq!(t.state(p.id), "detected");
    t.prepare();
    let q = t.app.db.get(p.id).unwrap().unwrap();
    assert!(q.state == "pending" && q.text.contains("new comment") && q.text.contains("\"1.1\""));
    // the version arrived some other way
    edit(&q.text.replace("\"1.1\"", "\"1.2\""));
    t.app.reload().unwrap();
    assert_eq!(t.state(p.id), "superseded");
}

#[test]
fn rejected_and_snoozed() {
    let t = Setup::new();
    let p = t.propose("1.1");
    assert!(t.app.db.snooze(p.id, now() - 1).unwrap());
    assert!(pipeline::approve(&t.app, p.id, "admin", "ip").is_err());
    t.app.db.wake().unwrap();
    assert_eq!(t.state(p.id), "pending");
    assert!(t.app.db.reject(p.id, "broken").unwrap());
    assert!(!t.app.db.reject(p.id, "again").unwrap());
    assert!(t.app.db.rejected_versions("x").unwrap().contains("1.1"));
    assert!(pipeline::approve(&t.app, p.id, "admin", "ip").is_err());
}

#[test]
fn edited_recipes() {
    let t = Setup::new();
    let p = t.propose("1.1");
    let round = |text: &str| {
        assert!(t.app.db.edited(p.id, text).unwrap());
        t.prepare();
        t.app.db.get(p.id).unwrap().unwrap()
    };
    let q = round("not toml [");
    assert_eq!(q.state, "needs_manual");
    assert!(pipeline::approve(&t.app, p.id, "admin", "ip").is_err());
    let q = round(&p.text.replace(&auth::sha("/x-1.1.tar.gz"), &"0".repeat(64)));
    assert!(q.state == "needs_manual" && q.reasons[0].contains("sha256 mismatch"), "{:?}", q.reasons);
    let q = round(&p.text.replace("\"1.1\"", "\"1.0\""));
    assert!(q.state == "needs_manual", "another version");
    let q = round(&p.text.replace("autotools", "cmake"));
    assert!(q.state == "pending" && q.flags.contains(&"edited".to_owned()), "{:?}", q.reasons);
}

#[test]
fn pushes() {
    let t = Setup::new();
    let d = t.dir.path();
    let (good, bad) = (key(d, "maintainer"), key(d, "stranger"));
    let pubkey = [good.with_extension("pub")];
    let head = t.app.git.head().unwrap();
    let commit = |signer: Option<&Path>| {
        let mut c = Command::new("git");
        c.args(["-c", "gpg.format=ssh", "-c", "user.name=m", "-c", "user.email=m@x"]);
        if let Some(s) = signer {
            c.arg("-c").arg(format!("user.signingkey={}", s.display()));
        }
        c.arg("--git-dir").arg(&t.app.git.dir).args(["commit-tree", "main^{tree}", "-p", "main", "-m", "by hand"]);
        if signer.is_some() {
            c.arg("-S");
        }
        String::from_utf8(c.output().unwrap().stdout).unwrap().trim().to_owned()
    };
    let push = |old: &str, new: &str, name: &str| git::pre_receive(&t.app.git.dir, &format!("{old} {new} {name}\n"), &pubkey).map_err(|e| e.to_string());
    let signed = commit(Some(&good));
    push(&head, &signed, git::MAIN).unwrap();
    assert!(push(&head, &commit(Some(&bad)), git::MAIN).unwrap_err().contains("not signed by a trusted key"));
    assert!(push(&head, &commit(None), git::MAIN).unwrap_err().contains("not signed"));
    assert!(push(&signed, &head, git::MAIN).unwrap_err().contains("forward"));
    assert!(push(&head, &signed, "refs/heads/other").is_err());
    assert!(push(&head, &"0".repeat(40), git::MAIN).is_err());
}

#[tokio::test]
async fn approving_in_the_browser() {
    let t = Setup::new();
    let p = t.propose("1.1");
    let url = format!("/proposals/{}", p.id);
    let approve = format!("{url}/approve");
    // without a session
    assert_eq!(t.get(&url, "").await.0, StatusCode::SEE_OTHER);
    assert_eq!(t.post(&approve, "", "csrf=").await.0, StatusCode::UNAUTHORIZED);
    let (cookie, csrf) = t.log_in().await;
    for page in ["/", "/proposals", "/packages", "/packages/x", "/cves", "/audit", "/settings", &url, &format!("{url}/edit"), &format!("{url}/log/verify")] {
        let (s, b) = t.get(page, &cookie).await;
        assert!(s == StatusCode::OK && b.contains("</html>") && !b.contains("<script"), "{page}: {s}");
    }
    let (_, b) = t.get(&url, &cookie).await;
    assert!(b.contains("+version = &#34;1.1&#34;") && b.contains("unsigned upstream"), "{b}");
    assert_eq!(t.get("/proposals/77", &cookie).await.0, StatusCode::NOT_FOUND);
    assert_eq!(t.get(&format!("{url}/log/..%2fupdater"), &cookie).await.0, StatusCode::NOT_FOUND);
    // without the token of the form, from another site
    assert_eq!(t.post(&approve, &cookie, "csrf=x").await.0, StatusCode::FORBIDDEN);
    let (s, ..) = t.send(Request::post(&approve).header(header::COOKIE, &cookie).header(header::ORIGIN, "https://evil.test").header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"), &format!("csrf={csrf}")).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // with `no-referrer` browsers send `Origin: null` for our own forms
    let (_, h, _) = t.send(Request::get(&url).header(header::COOKIE, &cookie), "").await;
    assert_eq!(h[header::REFERRER_POLICY], "same-origin");
    // unsigned upstream: needs a fresh code, and not in bulk
    assert_eq!(t.post(&approve, &cookie, &format!("csrf={csrf}")).await.0, StatusCode::FORBIDDEN);
    assert_eq!(t.post("/proposals/bulk-approve", &cookie, &format!("csrf={csrf}&id={}", p.id)).await.0, StatusCode::CONFLICT);
    assert_eq!((t.state(p.id).as_str(), t.on_disk()), ("pending", p.base_text.clone()));
    let (s, b) = t.post(&approve, &cookie, &format!("csrf={csrf}&code={}", t.code(0))).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{b}");
    assert_eq!((t.state(p.id).as_str(), t.on_disk()), ("merged", p.text.clone()));
    // the commit: signed, on top of the old main, with the facts
    let (head, log) = (t.app.git.head().unwrap(), t.git(&["log", "-1", "--format=%B", "main"]));
    t.app.git.verify(&head).unwrap();
    assert!(log.starts_with("x: 1.0 -> 1.1\n") && log.contains("Approved-by: admin") && log.contains("Test-Build: none"), "{log}");
    assert_eq!(t.git(&["diff", "--name-only", "main~1", "main"]).trim(), "core/x/recipe.toml");
    assert_eq!(t.app.tree().unwrap().commit, head);
    assert_eq!(t.post(&approve, &cookie, &format!("csrf={csrf}&code={}", t.code(1))).await.0, StatusCode::CONFLICT, "only once");
    assert_eq!(t.app.db.audit_log(Some("approve"), 9).unwrap().len(), 1);
    // out
    assert_eq!(t.post("/logout", &cookie, &format!("csrf={csrf}")).await.0, StatusCode::SEE_OTHER);
    assert_eq!(t.get("/", &cookie).await.0, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn text_from_outside_is_escaped() {
    let t = Setup::new();
    let p = t.propose("1.1");
    let evil = p.text.replace("kept comment", "</pre><script>alert(1)</script>");
    assert!(t.app.db.edited(p.id, &evil).unwrap());
    t.prepare();
    let (cookie, csrf) = t.log_in().await;
    let url = format!("/proposals/{}", p.id);
    assert_eq!(t.post(&format!("{url}/reject"), &cookie, &format!("csrf={csrf}&reason=%3Cscript%3E")).await.0, StatusCode::SEE_OTHER);
    for page in [&url, &format!("{url}/edit"), "/audit", "/proposals?state=%3Cscript%3E"] {
        assert!(!t.get(page, &cookie).await.1.contains("<script"), "{page}");
    }
}

#[test]
fn signs_of_life() {
    let t = Setup::new();
    let p = t.propose("1.1");
    pipeline::heartbeat(&t.app).unwrap();
    let age = nova_core::repo::heartbeat_age(&t.app.tree().unwrap().dir).unwrap();
    assert!((0..60).contains(&age));
    t.app.git.verify(&t.app.git.head().unwrap()).unwrap();
    assert_eq!(t.state(p.id), "pending", "proposals stay as they are");
}

#[tokio::test(flavor = "multi_thread")]
async fn cloning_over_http() {
    let t = Setup::new();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/r.git", l.local_addr().unwrap());
    let router = crate::githttp::router(&t.app.git.dir).unwrap();
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    let to = t.dir.path().join("clone");
    let git = |args: &[&str]| {
        let o = Command::new("git").args(args).env("GIT_TERMINAL_PROMPT", "0").output().unwrap();
        (o.status.success(), String::from_utf8_lossy(&o.stderr).into_owned())
    };
    let (ok, e) = git(&["clone", "-q", &url, to.to_str().unwrap()]);
    assert!(ok, "{e}");
    assert!(to.join("core/x/recipe.toml").is_file());
    pipeline::heartbeat(&t.app).unwrap();
    for version in ["0", "2"] {
        let (ok, e) = git(&["-C", to.to_str().unwrap(), "-c", &format!("protocol.version={version}"), "pull", "-q", "--ff-only"]);
        assert!(ok && to.join(".nova/heartbeat").is_file(), "{e}");
    }
    // nobody can push
    let (ok, _) = git(&["-C", to.to_str().unwrap(), "push", "origin", "HEAD:refs/heads/evil"]);
    assert!(!ok && t.git(&["branch", "--list", "evil"]).is_empty());
}

#[test]
fn publishing() {
    let t = Setup::new();
    let mirror = t.dir.path().join("mirror.git");
    let at = |what: &str| {
        let o = Command::new("git").arg("--git-dir").arg(&mirror).args(["rev-parse", "--verify", "-q", what]).output().unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_owned()
    };
    // not there yet: an error, shown, and tried again
    pipeline::publish(&t.app).unwrap();
    assert!(!t.app.db.meta(&format!("publish error {}", mirror.display())).unwrap().unwrap().is_empty());
    assert!(Command::new("git").args(["init", "-q", "--bare"]).arg(&mirror).status().unwrap().success());
    pipeline::publish(&t.app).unwrap();
    assert_eq!(at("main"), t.app.git.head().unwrap());
    assert_eq!(t.app.db.meta(&format!("publish error {}", mirror.display())).unwrap().as_deref(), Some(""));
    pipeline::heartbeat(&t.app).unwrap();
    pipeline::publish(&t.app).unwrap();
    assert_eq!(at("main"), t.app.git.head().unwrap(), "every new commit");
    // a server whose main went elsewhere is never overwritten
    let old = at("main^");
    assert!(Command::new("git").arg("--git-dir").arg(&mirror).args(["update-ref", "refs/heads/main", &old]).status().unwrap().success());
    let tree = at("main^{tree}");
    let o = Command::new("git").arg("--git-dir").arg(&mirror).args(["-c", "user.name=x", "-c", "user.email=x@x", "commit-tree", &tree, "-p", &old, "-m", "other"]).output().unwrap();
    let other = String::from_utf8_lossy(&o.stdout).trim().to_owned();
    assert!(Command::new("git").arg("--git-dir").arg(&mirror).args(["update-ref", "refs/heads/main", &other]).status().unwrap().success());
    pipeline::heartbeat(&t.app).unwrap();
    pipeline::publish(&t.app).unwrap();
    assert_eq!(at("main"), other);
    assert!(!t.app.db.meta(&format!("publish error {}", mirror.display())).unwrap().unwrap().is_empty());
}

/// The members of `g` on main, as the pipeline sees them.
fn group_members(t: &Setup) -> Vec<(String, String, nova_recipe::repo::RecipeEntry)> {
    let tree = t.app.tree().unwrap();
    ["ga", "gb"].iter().map(|n| {
        let e = tree.index.get(n).unwrap();
        (tree.path_of(e), std::fs::read_to_string(&e.path).unwrap(), e.clone())
    }).collect()
}

#[test]
fn group_proposals() {
    let t = Setup::new();
    let members = group_members(&t);
    let on: Vec<_> = members.iter().map(|(p, text, e)| on_main(p, text, e)).collect();
    let refs: Vec<_> = on.iter().collect();
    assert_eq!(crate::db::leader(&refs).unwrap().name, "gb");
    // one proposal of a member from before groups
    let single = t.app.db.propose(&on[0], "1.1").unwrap().unwrap();
    let id = t.app.db.propose_group("g", &refs, "1.1").unwrap().expect("a new proposal");
    assert_eq!(t.state(single), "superseded", "it is part of the group now");
    assert!(t.app.db.propose_group("g", &refs, "1.1").unwrap().is_none());
    t.prepare();
    let p = t.app.db.get(id).unwrap().unwrap();
    assert_eq!((p.state.as_str(), p.package.as_str(), p.old_version.as_str(), p.group_name.as_deref()), ("pending", "g", "1.0", Some("g")), "{:?}", p.reasons);
    let m = t.app.db.members(id).unwrap();
    assert!(m.iter().all(|m| m.text.contains("\"1.1\"") && m.problem.is_none() && m.sources.len() == 1), "{m:?}");
    let order: Vec<&str> = pipeline::build_order(&m).iter().map(|m| m.package.as_str()).collect();
    assert_eq!(order, ["ga", "gb"]);

    // a member changes on main: verified again, with the new text
    let ga = &members[0];
    t.app.commit(&ga.0, &ga.1.replace("license = \"MIT\"", "license = \"ISC\""), "ga: by hand\n", |_| Ok(())).unwrap();
    t.app.reload().unwrap();
    assert_eq!(t.state(id), "detected");
    t.prepare();
    assert_eq!(t.state(id), "pending");
    assert!(t.app.db.members(id).unwrap()[0].text.contains("ISC"));

    // one commit for all
    let commit = pipeline::approve(&t.app, id, "admin", "ip").unwrap();
    let files = t.git(&["show", "--name-only", "--format=%B", &commit]);
    assert!(files.starts_with("g: 1.0 -> 1.1 (2 packages)") && files.contains("core/ga/recipe.toml") && files.contains("core/gb/recipe.toml"), "{files}");
    assert!(t.git(&["show", "main:core/gb/recipe.toml"]).contains("\"1.1\""));
    assert_eq!(t.state(id), "merged");

    // a member that cannot be verified: the whole group needs work
    let members = group_members(&t);
    let on: Vec<_> = members.iter().map(|(p, text, e)| on_main(p, text, e)).collect();
    let id = t.app.db.propose_group("g", &on.iter().collect::<Vec<_>>(), "9.9").unwrap().unwrap();
    t.prepare();
    let p = t.app.db.get(id).unwrap().unwrap();
    assert!(p.state == "needs_manual" && p.reasons.len() == 2 && p.reasons[0].starts_with("ga: "), "{:?}", p.reasons);
    assert!(pipeline::approve(&t.app, id, "admin", "ip").is_err());
}

#[test]
fn single_proposals_of_members_end() {
    let t = Setup::new();
    let members = group_members(&t);
    let ga = on_main(&members[0].0, &members[0].1, &members[0].2);
    let id = t.app.db.propose(&ga, "1.1").unwrap().unwrap();
    t.app.db.checked("gb", Ok("1.0"), now() + 3600).unwrap();
    t.prepare();
    let p = t.app.db.get(id).unwrap().unwrap();
    assert_eq!(p.state, "superseded");
    assert!(t.app.db.due().unwrap().contains(&"gb".to_owned()), "the leader is asked at once");
    // a ready one ends when the updater starts
    let id = t.app.db.propose(&ga, "1.2").unwrap().unwrap();
    t.prepare();
    assert_eq!(t.state(id), "superseded");
    let id = t.app.db.propose(&ga, "1.3").unwrap().unwrap();
    assert!(t.app.db.set_state(id, &["detected"], "pending").unwrap());
    pipeline::end_moved(&t.app).unwrap();
    assert_eq!(t.state(id), "superseded");
}

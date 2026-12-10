//! btrfs snapshots of the root subvolume (docs/kernel-and-boot.md §5).
//!
//! Before a transaction changes anything, `@` is snapshotted read-only to
//! `@snapshots/nova-<txid>-pre`. The list lives on /boot, so that the GRUB
//! menu and every root see the same one.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::bootstate;
use crate::config::Config;
use crate::util::{self, atomic_write};

pub const FILE: &str = "boot/nova/snapshots.toml";
/// Kernel parameter of a snapshot boot (dracut module nova-snapshot).
pub const PARAM: &str = "nova.snapshot=";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub name: String,
    pub created: toml::value::Datetime,
    pub transaction: u64,
    pub command: String,
    /// Default kernel at that time.
    pub kernel: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct File {
    #[serde(default, rename = "snapshot")]
    snapshots: Vec<Snapshot>,
}

/// All snapshots, oldest first.
pub fn load(root: &Path) -> Result<Vec<Snapshot>> {
    let p = root.join(FILE);
    match fs::read_to_string(&p) {
        Ok(t) => Ok(toml::from_str::<File>(&t).with_context(|| format!("parsing {}", p.display()))?.snapshots),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e.into()),
    }
}

fn save(root: &Path, snapshots: &[Snapshot]) -> Result<()> {
    atomic_write(&root.join(FILE), toml::to_string(&File { snapshots: snapshots.to_vec() })?.as_bytes())
}

/// The name of the snapshot this system was booted from.
pub fn booted_snapshot() -> Option<String> {
    let cmdline = fs::read_to_string("/proc/cmdline").ok()?;
    cmdline.split_whitespace().find_map(|a| a.strip_prefix(PARAM)).map(str::to_owned)
}

/// One mount from /proc/self/mountinfo.
#[derive(Debug, PartialEq)]
struct Mount {
    /// Path inside the file system (btrfs: the subvolume, `/@`).
    subvol: String,
    fstype: String,
    device: String,
}

/// The topmost mount at exactly `at`.
fn find_mount(mountinfo: &str, at: &Path) -> Option<Mount> {
    let unescape = |s: &str| s.replace("\\040", " ");
    mountinfo.lines().rev().find_map(|l| {
        let (left, right) = l.split_once(" - ")?;
        let left: Vec<&str> = left.split(' ').collect();
        let right: Vec<&str> = right.split(' ').collect();
        (Path::new(&unescape(left.get(4)?)) == at)
            .then(|| Some(Mount { subvol: unescape(left[3]), fstype: (*right.first()?).to_owned(), device: unescape(right.get(1)?) }))?
    })
}

/// Where snapshots go, if the target root has the installer's layout.
#[derive(Debug)]
pub struct Layout {
    device: String,
    subvol: String,
    /// `<root>/.snapshots`
    dir: PathBuf,
    /// Subvolume path of the snapshot directory, `@snapshots`.
    dir_subvol: String,
}

fn layout_from(mountinfo: &str, root: &Path, want: &str, dir: PathBuf) -> std::result::Result<Layout, String> {
    let m = find_mount(mountinfo, root).filter(|m| m.fstype == "btrfs").ok_or_else(|| format!("{} is not a btrfs mount", root.display()))?;
    let subvol = m.subvol.trim_matches('/').to_owned();
    if subvol != want {
        return Err(format!("{} is the btrfs subvolume `{subvol}`, not `{want}`", root.display()));
    }
    let s = find_mount(mountinfo, &dir).filter(|s| s.fstype == "btrfs" && s.device == m.device).ok_or_else(|| format!("{} is not a subvolume of the same file system", dir.display()))?;
    Ok(Layout { device: m.device, subvol, dir, dir_subvol: s.subvol.trim_matches('/').to_owned() })
}

/// The snapshot layout of the target root; `Err` says why there is none.
pub fn layout(cfg: &Config) -> std::result::Result<Layout, String> {
    let sc = cfg.nova.snapshots.as_ref();
    let want = sc.and_then(|s| s.subvolume.clone()).unwrap_or_else(|| "@".into());
    let dir = sc.and_then(|s| s.snapshot_dir.clone()).unwrap_or_else(|| "/.snapshots".into());
    let dir = cfg.paths.root.join(dir.strip_prefix("/").unwrap_or(&dir));
    let mi = fs::read_to_string("/proc/self/mountinfo").map_err(|e| e.to_string())?;
    layout_from(&mi, &cfg.paths.root, &want, dir)
}

fn run(argv: &[&str]) -> Result<()> {
    let o = Command::new(argv[0]).args(&argv[1..]).output().with_context(|| format!("starting {}", argv[0]))?;
    if !o.status.success() {
        bail!("`{}` failed: {}", argv.join(" "), String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(())
}

fn path(p: &Path) -> Result<&str> {
    p.to_str().context("path is not UTF-8")
}

/// Regenerate the GRUB menu of the target root (its nova-kernel decides
/// whether GRUB is set up).
fn refresh_menu(root: &Path) -> Result<()> {
    let tool = "/usr/bin/nova-kernel";
    if !root.join(&tool[1..]).is_file() {
        return Ok(());
    }
    if root == Path::new("/") { run(&[tool, "menu"]) } else { run(&["chroot", path(root)?, tool, "menu"]) }
}

/// Snapshot the root before transaction `txid` changes it. `None`: snapshots
/// are off or not possible here (an error only with `enabled = true`).
pub fn create(cfg: &Config, txid: u64, command: &str, out: &mut dyn Write) -> Result<Option<String>> {
    let sc = cfg.nova.snapshots.as_ref();
    let enabled = sc.and_then(|s| s.enabled.clone()).unwrap_or_else(|| toml::Value::String("auto".into()));
    let forced = enabled == toml::Value::Boolean(true);
    if enabled == toml::Value::Boolean(false) {
        return Ok(None);
    }
    let l = match layout(cfg) {
        Ok(l) => l,
        Err(e) if forced => bail!("snapshots.enabled = true, but {e}"),
        Err(_) => return Ok(None),
    };
    let root = &cfg.paths.root;
    let name = free_name(txid, |n| l.dir.join(n).exists());
    let made = (|| -> Result<()> {
        let dst = l.dir.join(&name);
        run(&["btrfs", "subvolume", "snapshot", "-r", path(root)?, path(&dst)?])?;
        let mut list = load(root)?;
        list.retain(|s| s.name != name);
        list.push(Snapshot {
            name: name.clone(),
            created: util::toml_datetime_now(),
            transaction: txid,
            command: command.into(),
            kernel: bootstate::State::load(root)?.default,
        });
        let keep = sc.map_or(10, |s| s.keep).max(1) as usize;
        while list.len() > keep {
            let old = list.remove(0);
            delete_subvolume(&l, &old.name)?;
        }
        save(root, &list)
    })();
    match made {
        Ok(()) => writeln!(out, ":: snapshot {name}")?,
        Err(e) if forced => return Err(e.context("creating the snapshot")),
        Err(e) => {
            writeln!(out, "warning: no snapshot: {e:#}")?;
            return Ok(None);
        }
    }
    // Before the transaction: the snapshot is bootable even if it breaks the system.
    if let Err(e) = refresh_menu(root) {
        writeln!(out, "warning: the snapshot is not in the GRUB menu: {e:#}")?;
    }
    Ok(Some(name))
}

/// Restoring an old snapshot also restores the transaction counter, so
/// `nova-<txid>-pre` can be taken.
fn free_name(txid: u64, taken: impl Fn(&str) -> bool) -> String {
    let base = format!("nova-{txid}-pre");
    (1..).map(|n| if n == 1 { base.clone() } else { format!("{base}-{n}") }).find(|n| !taken(n)).expect("endless")
}

fn delete_subvolume(l: &Layout, name: &str) -> Result<()> {
    let p = l.dir.join(name);
    if p.exists() { run(&["btrfs", "subvolume", "delete", path(&p)?]) } else { Ok(()) }
}

pub fn delete(cfg: &Config, name: &str) -> Result<()> {
    let l = layout(cfg).map_err(|e| anyhow::anyhow!(e))?;
    let mut list = load(&cfg.paths.root)?;
    let n = list.len();
    list.retain(|s| s.name != name);
    if list.len() == n {
        bail!("no snapshot `{name}` (see `nova snapshot list`)");
    }
    delete_subvolume(&l, name)?;
    save(&cfg.paths.root, &list)?;
    refresh_menu(&cfg.paths.root)
}

/// Make snapshot `name` the root of the next boot. The current root is kept
/// as `@broken-<time>`. Returns that name.
pub fn restore(cfg: &Config, name: &str) -> Result<String> {
    let root = &cfg.paths.root;
    let snap = load(root)?.into_iter().find(|s| s.name == name).with_context(|| format!("no snapshot `{name}` (see `nova snapshot list`)"))?;
    // In a snapshot boot `/` is an overlay; the snapshot directory tells the device.
    let (device, dir_subvol, subvol) = match layout(cfg) {
        Ok(l) => (l.device, l.dir_subvol, l.subvol),
        Err(e) => {
            let mi = fs::read_to_string("/proc/self/mountinfo")?;
            let m = find_mount(&mi, &root.join(".snapshots")).filter(|m| m.fstype == "btrfs").with_context(|| e)?;
            (m.device, m.subvol.trim_matches('/').to_owned(), "@".to_owned())
        }
    };
    // Private mounts: they disappear with this process.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(std::io::Error::last_os_error()).context("creating a mount namespace (are you root?)");
    }
    run(&["mount", "--make-rprivate", "/"])?;
    let top = PathBuf::from("/run/nova-restore");
    fs::create_dir_all(&top)?;
    run(&["mount", "-t", "btrfs", "-o", "subvolid=5", &device, path(&top)?])?;
    let src = top.join(&dir_subvol).join(name);
    if !src.is_dir() {
        bail!("the subvolume {dir_subvol}/{name} is missing");
    }
    let cur = top.join(&subvol);
    let stamp = jiff::Zoned::now().strftime("%Y%m%d-%H%M%S").to_string();
    let broken = format!("{subvol}broken-{stamp}");
    let new = top.join(format!("{subvol}new-{stamp}"));
    run(&["btrfs", "subvolume", "snapshot", path(&src)?, path(&new)?])?;
    // The transaction after this snapshot never happened for the new root.
    let rec = new.join(format!("var/lib/nova/transactions/{}.toml", snap.transaction));
    if let Ok(t) = fs::read_to_string(&rec) {
        let mut r: crate::tx::TxRecord = toml::from_str(&t)?;
        r.state = crate::tx::TxState::RolledBack;
        r.finished = Some(util::toml_datetime_now());
        atomic_write(&rec, toml::to_string(&r)?.as_bytes())?;
    }
    if cur.exists() {
        fs::rename(&cur, top.join(&broken)).context("renaming the current root")?;
    }
    fs::rename(&new, &cur).context("renaming the new root")?;
    run(&["btrfs", "subvolume", "set-default", path(&cur)?])?;

    // Default entry and menu for the restored root, with its own tools.
    let boot = root.join("boot");
    // grub-probe looks up `/`: the restored root must be a mount of its own.
    let m = PathBuf::from("/run/nova-restore-root");
    fs::create_dir_all(&m)?;
    run(&["mount", "-t", "btrfs", "-o", &format!("subvol={subvol}"), &device, path(&m)?])?;
    for (from, to) in [(boot.as_path(), "boot"), (Path::new("/dev"), "dev"), (Path::new("/proc"), "proc"), (Path::new("/sys"), "sys")] {
        run(&["mount", "--rbind", path(from)?, path(&m.join(to))?])?;
    }
    refresh_menu(&m).context("the root was restored, but the GRUB menu was not regenerated")?;
    run(&["sync"])?;
    Ok(broken)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MI: &str = "\
29 1 0:26 /@ / rw,noatime shared:1 - btrfs /dev/vda3 rw,subvol=/@
35 29 0:26 /@snapshots /.snapshots rw,noatime shared:9 - btrfs /dev/vda3 rw,subvol=/@snapshots
36 29 254:2 / /boot rw shared:10 - ext4 /dev/vda2 rw
40 29 0:30 /@ /mnt rw - btrfs /dev/vdb3 rw
";

    #[test]
    fn layout_needs_the_installers_subvolumes() {
        let l = layout_from(MI, Path::new("/"), "@", "/.snapshots".into()).unwrap();
        assert_eq!((l.device.as_str(), l.subvol.as_str(), l.dir_subvol.as_str()), ("/dev/vda3", "@", "@snapshots"));
        let err = |root: &str, want: &str, dir: &str| layout_from(MI, Path::new(root), want, dir.into()).unwrap_err();
        assert!(err("/", "root", "/.snapshots").contains("not `root`"));
        assert!(err("/boot", "@", "/boot/.snapshots").contains("not a btrfs mount"));
        assert!(err("/mnt", "@", "/mnt/.snapshots").contains("not a subvolume"));
    }

    #[test]
    fn names_are_not_reused() {
        assert_eq!(free_name(7, |_| false), "nova-7-pre");
        assert_eq!(free_name(7, |n| ["nova-7-pre", "nova-7-pre-2"].contains(&n)), "nova-7-pre-3");
    }

    #[test]
    fn list_round_trip() {
        let t = tempfile::tempdir().unwrap();
        assert!(load(t.path()).unwrap().is_empty());
        let s = Snapshot { name: "nova-41-pre".into(), created: "2026-12-06T14:02:00Z".parse().unwrap(), transaction: 41, command: "nova upgrade".into(), kernel: Some("6.18.3-favor".into()) };
        save(t.path(), std::slice::from_ref(&s)).unwrap();
        assert_eq!(load(t.path()).unwrap(), [s]);
    }
}

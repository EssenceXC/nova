//! Kernel boot state and GRUB menu (docs/kernel-and-boot.md §3, §4).
//!
//! `/var/lib/nova/kernel/state.toml` records every installed kernel with its
//! status (`pending` → tested once by a one-shot boot → `good` or `failed`).
//! This module holds the pure logic: state transitions, the `bootok`
//! decision and the GRUB menu entries. `nova-kernel` runs dracut,
//! `grub-mkconfig` and `grub-editenv` around it.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use toml::value::Datetime;

use crate::util;

pub const STATE_FILE: &str = "var/lib/nova/kernel/state.toml";
pub const CMDLINE_FILE: &str = "etc/nova/kernel/cmdline";
pub const BOOTOK_SERVICES_FILE: &str = "etc/nova/kernel/bootok-services";
pub const MOTD_FILE: &str = "etc/motd.d/nova-kernel";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pending,
    Good,
    Failed,
    Degraded,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pending => "pending",
            Status::Good => "good",
            Status::Failed => "failed",
            Status::Degraded => "degraded",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kernel {
    pub kver: String,
    pub package: String,
    pub status: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_at: Option<Datetime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_good_boot: Option<Datetime>,
    #[serde(default)]
    pub attempts: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// The kernel the next boot tests (GRUB's `next_entry`); only this one
    /// can turn out as failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub testing: Option<String>,
    #[serde(default, rename = "kernel")]
    pub kernels: Vec<Kernel>,
}

/// Kernel package of a release string: `…-lts` → `linux-lts`, else `linux`.
pub fn package_of(kver: &str) -> String {
    if kver.ends_with("-lts") { "linux-lts".into() } else { "linux".into() }
}

/// Compare kernel release strings by their numeric version (`6.18.10` >
/// `6.18.9`), then by the whole string.
pub fn kver_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let nums = |s: &str| -> Vec<u64> {
        s.split(|c: char| !c.is_ascii_digit() && c != '.')
            .next()
            .unwrap_or("")
            .split('.')
            .map(|p| p.parse().unwrap_or(0))
            .collect()
    };
    nums(a).cmp(&nums(b)).then_with(|| a.cmp(b))
}

impl State {
    pub fn load(root: &Path) -> Result<State> {
        let p = root.join(STATE_FILE);
        match fs::read_to_string(&p) {
            Ok(t) => toml::from_str(&t).with_context(|| format!("parsing {}", p.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", p.display())),
        }
    }

    pub fn save(&self, root: &Path) -> Result<()> {
        let p = root.join(STATE_FILE);
        fs::create_dir_all(p.parent().expect("has parent"))?;
        util::atomic_write(&p, toml::to_string_pretty(self)?.as_bytes())
    }

    pub fn get(&self, kver: &str) -> Option<&Kernel> {
        self.kernels.iter().find(|k| k.kver == kver)
    }

    fn get_mut(&mut self, kver: &str) -> Option<&mut Kernel> {
        self.kernels.iter_mut().find(|k| k.kver == kver)
    }

    fn sort(&mut self) {
        self.kernels.sort_by(|a, b| kver_cmp(&b.kver, &a.kver));
    }

    /// `nova-kernel install`: a new kernel is `pending` (tested by the next
    /// boot) unless `good` is set (installer: it already booted the ISO).
    /// The first kernel ever also becomes the default, so that GRUB has
    /// something to fall back to. When the default kernel itself is replaced
    /// (rebuild, new release), another good kernel takes over until the
    /// replacement has booted.
    pub fn install(&mut self, kver: &str, package: &str, good: bool, now: Datetime) {
        let status = if good { Status::Good } else { Status::Pending };
        match self.get_mut(kver) {
            Some(k) => {
                k.status = status;
                k.installed_at = Some(now);
                k.attempts = u32::from(!good);
            }
            None => self.kernels.push(Kernel {
                kver: kver.into(),
                package: package.into(),
                status,
                installed_at: Some(now),
                last_good_boot: None,
                attempts: u32::from(!good),
            }),
        }
        if good || self.default.is_none() {
            self.default = Some(kver.into());
        } else if self.default.as_deref() == Some(kver) {
            if let Some(other) = self.newest(Status::Good) {
                self.default = Some(other.kver.clone());
            }
        }
        if !good && self.default.as_deref() != Some(kver) {
            self.testing = Some(kver.into());
        } else if self.testing.as_deref() == Some(kver) {
            self.testing = None;
        }
        self.sort();
    }

    /// `nova-kernel remove`: drop the kernel; a removed default is replaced
    /// by the newest remaining good kernel (or none).
    pub fn remove(&mut self, kver: &str) {
        self.kernels.retain(|k| k.kver != kver);
        if self.testing.as_deref() == Some(kver) {
            self.testing = None;
        }
        if self.default.as_deref() == Some(kver) {
            self.default = self.newest(Status::Good).map(|k| k.kver.clone());
        }
    }

    pub fn newest(&self, status: Status) -> Option<&Kernel> {
        self.kernels.iter().filter(|k| k.status == status).max_by(|a, b| kver_cmp(&a.kver, &b.kver))
    }

    pub fn set_default(&mut self, kver: &str, force: bool) -> Result<()> {
        let Some(k) = self.get(kver) else { bail!("kernel {kver} is not installed") };
        if k.status != Status::Good && !force {
            bail!("kernel {kver} is {}, not good (use --force)", k.status.as_str());
        }
        self.default = Some(kver.into());
        Ok(())
    }

    /// `nova-kernel retry`: a failed kernel is tested again.
    pub fn retry(&mut self, kver: &str) -> Result<()> {
        let Some(k) = self.get_mut(kver) else { bail!("kernel {kver} is not installed") };
        if k.status != Status::Failed {
            bail!("kernel {kver} is {}, only failed kernels can be retried", k.status.as_str());
        }
        k.status = Status::Pending;
        k.attempts += 1;
        self.testing = Some(kver.into());
        Ok(())
    }

    /// The boot check (§4.2): `running` is `uname -r`, `next_entry` the
    /// one-shot entry still set in grubenv, `healthy` the §4.3 criteria.
    pub fn bootok(&mut self, running: &str, next_entry: Option<&str>, healthy: bool, now: Datetime) -> BootOk {
        let mut out = BootOk::default();
        // A kernel that booted without being in the state (installed
        // before nova-kernel managed it) is adopted as good.
        if self.get(running).is_none() && healthy {
            self.install(running, &package_of(running), true, now);
            out.newly_good = Some(running.to_owned());
        }
        let tested = self.testing.clone().filter(|_| next_entry.is_none_or(str::is_empty));
        for k in &mut self.kernels {
            if k.kver == running {
                match k.status {
                    Status::Pending if healthy => {
                        k.status = Status::Good;
                        k.last_good_boot = Some(now);
                        out.newly_good = Some(k.kver.clone());
                    }
                    Status::Good if healthy => k.last_good_boot = Some(now),
                    _ => {}
                }
            } else if k.status == Status::Pending && tested.as_ref() == Some(&k.kver) {
                // The one-shot boot of this kernel was used up, yet another
                // kernel is running: it did not boot.
                k.status = Status::Failed;
                out.newly_failed.push(k.kver.clone());
            }
        }
        if out.newly_failed.iter().chain(&out.newly_good).any(|k| Some(k) == self.testing.as_ref()) {
            self.testing = None;
        }
        if let Some(g) = &out.newly_good {
            self.default = Some(g.clone());
        }
        out
    }

    pub fn failed(&self) -> Vec<&Kernel> {
        self.kernels.iter().filter(|k| k.status == Status::Failed).collect()
    }
}

/// An installed kernel package instance, as far as [`superseded`] cares.
#[derive(Debug, Clone, PartialEq)]
pub struct InstalledKernel {
    /// Install DB key.
    pub key: String,
    pub package: String,
    pub kver: String,
    /// Installed by the current transaction (its state entry comes later).
    pub new: bool,
}

/// The kernel release an installed package provides (`boot/vmlinuz-<kver>`).
pub fn kver_of(files: &[crate::manifest::FileEntry]) -> Option<String> {
    files.iter().find_map(|f| f.path.strip_prefix("boot/vmlinuz-")).map(str::to_owned)
}

/// DB keys of the kernels that are no longer kept (§4.4): everything except
/// the running, the default, the newest pending, the new ones, the newest of
/// every kernel package, and then the newest other ones that did not fail
/// until `keep` kernels are kept.
pub fn superseded(state: &State, installed: &[InstalledKernel], running: Option<&str>, keep: usize) -> Vec<String> {
    let mut all: Vec<&InstalledKernel> = installed.iter().collect();
    all.sort_by(|a, b| kver_cmp(&b.kver, &a.kver));
    let status = |k: &InstalledKernel| state.get(&k.kver).map(|s| s.status);
    let any_new = all.iter().any(|k| k.new);
    let newest_pending = all.iter().find(|k| status(k) == Some(Status::Pending)).filter(|_| !any_new);
    let mut kept: Vec<&InstalledKernel> = Vec::new();
    let mut packages: Vec<&str> = Vec::new();
    for k in &all {
        let usable = k.new || status(k) != Some(Status::Failed);
        let newest_of_package = usable && !packages.contains(&k.package.as_str());
        if newest_of_package {
            packages.push(&k.package);
        }
        if k.new || newest_of_package || Some(k.kver.as_str()) == running || Some(&k.kver) == state.default.as_ref()
            || newest_pending.is_some_and(|p| p.key == k.key)
        {
            kept.push(k);
        }
    }
    for k in &all {
        // Not in the state: installed before nova-kernel managed it.
        let good = matches!(status(k), None | Some(Status::Good | Status::Degraded));
        if kept.len() < keep && good && !kept.contains(k) {
            kept.push(k);
        }
    }
    all.into_iter().filter(|k| !kept.contains(k)).map(|k| k.key.clone()).collect()
}

/// What [`State::bootok`] changed.
#[derive(Debug, Default, PartialEq)]
pub struct BootOk {
    pub newly_good: Option<String>,
    pub newly_failed: Vec<String>,
}

/// GRUB menu entry id of a kernel.
pub fn entry_id(kver: &str) -> String {
    format!("favor-{kver}")
}

/// Size of a new GRUB environment block (`grub-editenv create`).
pub const GRUBENV_SIZE: usize = 1024;
const GRUBENV_HEADER: &str = "# GRUB Environment Block\n";

/// Set `key=value` in a GRUB environment block (`old`, `None` for a new
/// one): GRUB's format, a header line, `key=value` lines with `\\` and
/// newlines escaped, `#` padding up to the block size (kept from `old`).
pub fn grubenv_set(old: Option<&[u8]>, key: &str, value: &str) -> anyhow::Result<Vec<u8>> {
    let size = old.map_or(GRUBENV_SIZE, |o| o.len().max(GRUBENV_SIZE));
    let text = old.map(String::from_utf8_lossy).unwrap_or_default();
    let mut vars: Vec<String> = text
        .lines()
        .filter(|l| !l.starts_with('#') && l.contains('='))
        .filter(|l| l.split('=').next() != Some(key))
        .map(str::to_owned)
        .collect();
    vars.push(format!("{key}={}", value.replace('\\', "\\\\").replace('\n', "\\\n")));
    let mut out = String::from(GRUBENV_HEADER);
    for v in vars {
        out += &v;
        out.push('\n');
    }
    if out.len() > size {
        anyhow::bail!("GRUB environment block full ({} > {size} bytes)", out.len());
    }
    let mut out = out.into_bytes();
    out.resize(size, b'#');
    Ok(out)
}

/// The warning shown in motd and by every `nova` command.
pub fn failed_message(kver: &str) -> String {
    format!(
        "warning: kernel {kver} failed to boot and was disabled. Run 'nova kernel list' for details, \
         'nova-kernel retry {kver}' to try again."
    )
}

/// Input for [`grub_entries`] (from `10_favor`, i.e. grub-mkconfig).
pub struct GrubInput<'a> {
    /// `/boot` as GRUB sees it (`""` when /boot is its own partition).
    pub boot_prefix: &'a str,
    /// Commands that make the /boot device accessible (insmod, search).
    pub access: &'a str,
    /// Kernel command line.
    pub cmdline: &'a str,
    /// Kernels whose `/boot/vmlinuz-<kver>` exists, with modules in this root.
    pub present: &'a [String],
    /// All of /boot, for the snapshots.
    pub boot_kernels: &'a [String],
    /// Kernels with a fallback initramfs.
    pub fallback: &'a [String],
    /// Newest last.
    pub snapshots: &'a [crate::snapshot::Snapshot],
}

/// Escape for a single-quoted GRUB string.
fn q(s: &str) -> String {
    s.replace('\'', "'\\''")
}

fn entry(title: &str, id: &str, kver: &str, initrd: &str, g: &GrubInput<'_>, indent: &str, cmdline: &str) -> String {
    let mut s = String::new();
    let p = g.boot_prefix;
    let _ = writeln!(s, "{indent}menuentry '{}' --class favor --class gnu-linux --class os --id '{}' {{", q(title), q(id));
    for line in g.access.lines().filter(|l| !l.trim().is_empty()) {
        let _ = writeln!(s, "{indent}\t{}", line.trim());
    }
    let _ = writeln!(s, "{indent}\techo 'Loading Linux {}...'", q(kver));
    let _ = writeln!(s, "{indent}\tlinux {p}/vmlinuz-{kver} {cmdline}");
    let _ = writeln!(s, "{indent}\techo 'Loading initial ramdisk...'");
    let _ = writeln!(s, "{indent}\tinitrd {p}/{initrd}");
    let _ = writeln!(s, "{indent}}}");
    s
}

/// Whether the kernel reboots after a panic: the last `panic=` decides,
/// 0 (the default) waits forever, a negative value reboots at once.
pub fn reboots_on_panic(cmdline: &str) -> bool {
    let last = cmdline.split_whitespace().filter_map(|a| a.strip_prefix("panic=")).next_back();
    last.and_then(|v| v.parse::<i64>().ok()).is_some_and(|v| v != 0)
}

/// Command line of a kernel that is being tested: every failure must end in
/// a reboot, since GRUB then starts the old kernel. dracut would otherwise
/// wait in an emergency shell when it cannot find the root file system.
fn testing_cmdline(cmdline: &str) -> String {
    let panic = if reboots_on_panic(cmdline) { "" } else { " panic=10" };
    format!("{cmdline}{panic} rd.shell=0 rd.emergency=reboot")
}

/// The menu of §3.3: default entry, testing entry for a pending kernel,
/// "Advanced options" with every kernel (status label) and the fallback
/// initramfs. Failed kernels are only listed under "Advanced options".
pub fn grub_entries(state: &State, g: &GrubInput<'_>) -> String {
    let present = |k: &str| g.present.iter().any(|p| p == k);
    let mut kernels: Vec<&Kernel> = state.kernels.iter().filter(|k| present(&k.kver)).collect();
    kernels.sort_by(|a, b| kver_cmp(&b.kver, &a.kver));
    // Kernels on disk that the state does not know yet (bootstrap).
    let mut unknown: Vec<&String> = g.present.iter().filter(|p| state.get(p).is_none()).collect();
    unknown.sort_by(|a, b| kver_cmp(b, a));

    // GRUB itself cannot load the chosen kernel: start the first entry.
    let mut s = String::from("set fallback=0\n");
    let top = state
        .default
        .as_deref()
        .filter(|d| present(d))
        .or_else(|| kernels.iter().find(|k| k.status != Status::Failed).map(|k| k.kver.as_str()))
        .or_else(|| unknown.first().map(|k| k.as_str()));
    if let Some(top) = top {
        s += &entry("Favor Linux", &entry_id(top), top, &format!("initramfs-{top}.img"), g, "", g.cmdline);
    }
    for k in kernels.iter().filter(|k| k.status == Status::Pending && Some(k.kver.as_str()) != top) {
        let short = k.kver.split('-').next().unwrap_or(&k.kver);
        s += &entry(&format!("Favor Linux (new kernel {short}, testing)"), &entry_id(&k.kver), &k.kver,
                    &format!("initramfs-{}.img", k.kver), g, "", &testing_cmdline(g.cmdline));
    }
    if kernels.is_empty() && unknown.is_empty() {
        return s;
    }
    let _ = writeln!(s, "submenu 'Advanced options for Favor Linux' --id 'favor-advanced' {{");
    for k in &kernels {
        s += &entry(&format!("Favor Linux {}  [{}]", k.kver, k.status.as_str()), &format!("favor-adv-{}", k.kver), &k.kver,
                    &format!("initramfs-{}.img", k.kver), g, "\t", g.cmdline);
        if g.fallback.iter().any(|f| f == &k.kver) {
            s += &entry(&format!("Favor Linux {}  (fallback initramfs)", k.kver), &format!("favor-fallback-{}", k.kver), &k.kver,
                        &format!("initramfs-{}-fallback.img", k.kver), g, "\t", g.cmdline);
        }
    }
    for k in &unknown {
        s += &entry(&format!("Favor Linux {k}"), &format!("favor-adv-{k}"), k, &format!("initramfs-{k}.img"), g, "\t", g.cmdline);
    }
    let _ = writeln!(s, "}}");
    let usable: Vec<_> = g.snapshots.iter().rev().filter_map(|n| Some((n, n.kernel.as_deref().filter(|k| g.boot_kernels.iter().any(|b| b == k))?))).collect();
    if !usable.is_empty() {
        let _ = writeln!(s, "submenu 'Snapshots' --id 'favor-snapshots' {{");
        for (n, kver) in usable {
            let when = n.created.to_string().replace('T', " ");
            let when = when.get(..16).unwrap_or(&when).to_owned();
            s += &entry(&format!("{}  ({when}, kernel {kver})  before: {}", n.name, n.command.chars().take(40).collect::<String>()), &format!("favor-snap-{}", n.name), kver,
                        &format!("initramfs-{kver}.img"), g, "\t", &snapshot_cmdline(g.cmdline, &n.name));
        }
        let _ = writeln!(s, "}}");
    }
    s
}

/// Boot the read-only snapshot `name` under a tmpfs overlay.
fn snapshot_cmdline(cmdline: &str, name: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut found = false;
    for a in cmdline.split_whitespace() {
        if let Some(flags) = a.strip_prefix("rootflags=") {
            let f: Vec<String> = flags.split(',').filter(|f| !f.starts_with("subvol=") && !f.starts_with("subvolid=")).map(str::to_owned).collect();
            out.push(format!("rootflags={}", [vec![format!("subvol=@snapshots/{name}")], f].concat().join(",")));
            found = true;
        } else if a != "rw" {
            out.push(a.to_owned());
        }
    }
    if !found {
        out.push(format!("rootflags=subvol=@snapshots/{name}"));
    }
    out.push("ro".into());
    out.push(format!("{}{name}", crate::snapshot::PARAM));
    out.join(" ")
}

/// Kernels whose `boot/vmlinuz-<kver>` exists below `root`.
pub fn present_kernels(root: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(root.join("boot")) else { return Ok(out) };
    for e in rd.flatten() {
        if let Some(k) = e.file_name().to_string_lossy().strip_prefix("vmlinuz-") {
            out.push(k.to_owned());
        }
    }
    out.sort_by(|a, b| kver_cmp(b, a));
    Ok(out)
}

pub fn initramfs(root: &Path, kver: &str, fallback: bool) -> PathBuf {
    root.join("boot").join(if fallback { format!("initramfs-{kver}-fallback.img") } else { format!("initramfs-{kver}.img") })
}

#[cfg(test)]
mod tests {
    #[test]
    fn grubenv_blocks() {
        let new = grubenv_set(None, "saved_entry", "favor-7.3.8-favor").unwrap();
        assert_eq!(new.len(), GRUBENV_SIZE);
        assert!(new.starts_with(b"# GRUB Environment Block\nsaved_entry=favor-7.3.8-favor\n#"));
        let both = grubenv_set(Some(&new), "next_entry", "favor-7.4.1-favor").unwrap();
        let replaced = grubenv_set(Some(&both), "saved_entry", "x").unwrap();
        let text = String::from_utf8(replaced.clone()).unwrap();
        assert!(text.starts_with("# GRUB Environment Block\nnext_entry=favor-7.4.1-favor\nsaved_entry=x\n#"), "{text}");
        assert_eq!(replaced.len(), GRUBENV_SIZE);
        assert!(grubenv_set(None, "k", &"v".repeat(2000)).is_err());
    }

    use super::*;

    fn t(s: &str) -> Datetime {
        s.parse().unwrap()
    }

    fn g<'a>(present: &'a [String], fallback: &'a [String]) -> GrubInput<'a> {
        GrubInput { boot_prefix: "", access: "insmod ext2\nsearch --no-floppy --fs-uuid --set=root abcd\n", cmdline: "root=UUID=x rw panic=10", present, boot_kernels: present, fallback, snapshots: &[] }
    }

    #[test]
    fn install_bootok_cycle() {
        let mut s = State::default();
        s.install("6.18.3-favor", "linux", true, t("2026-12-01T00:00:00Z"));
        assert_eq!(s.default.as_deref(), Some("6.18.3-favor"));
        s.install("6.18.4-favor", "linux", false, t("2026-12-07T14:31:00Z"));
        assert_eq!(s.get("6.18.4-favor").unwrap().status, Status::Pending);
        assert_eq!(s.default.as_deref(), Some("6.18.3-favor"), "the old kernel stays default");

        // Rebooted into the new kernel (one-shot consumed): good, default.
        let mut ok = s.clone();
        let r = ok.bootok("6.18.4-favor", None, true, t("2026-12-07T15:00:00Z"));
        assert_eq!(r.newly_good.as_deref(), Some("6.18.4-favor"));
        assert_eq!(ok.default.as_deref(), Some("6.18.4-favor"));
        assert!(ok.get("6.18.4-favor").unwrap().last_good_boot.is_some());

        // Not rebooted yet (one-shot still set): nothing changes.
        let mut waiting = s.clone();
        assert_eq!(waiting.bootok("6.18.3-favor", Some("favor-6.18.4-favor"), true, t("2026-12-07T15:00:00Z")).newly_failed, Vec::<String>::new());
        assert_eq!(waiting.get("6.18.4-favor").unwrap().status, Status::Pending);

        // The new kernel panicked, GRUB fell back: failed, default unchanged.
        let mut bad = s.clone();
        let r = bad.bootok("6.18.3-favor", None, true, t("2026-12-07T15:00:00Z"));
        assert_eq!(r.newly_failed, ["6.18.4-favor"]);
        assert_eq!(bad.get("6.18.4-favor").unwrap().status, Status::Failed);
        assert_eq!(bad.default.as_deref(), Some("6.18.3-favor"));
        assert_eq!(bad.failed().len(), 1);

        // Booted, but crashed services: stays pending, not default.
        let mut sick = s.clone();
        assert_eq!(sick.bootok("6.18.4-favor", None, false, t("2026-12-07T15:00:00Z")), BootOk::default());
        assert_eq!(sick.default.as_deref(), Some("6.18.3-favor"));

        // A second new kernel before the reboot: only the tested one can fail.
        let mut two = s.clone();
        two.install("6.18.5-favor", "linux", false, t("2026-12-07T14:40:00Z"));
        let r = two.bootok("6.18.3-favor", None, true, t("2026-12-07T15:00:00Z"));
        assert_eq!(r.newly_failed, ["6.18.5-favor"]);
        assert_eq!(two.get("6.18.4-favor").unwrap().status, Status::Pending, "never tried");
        assert_eq!(two.testing, None);

        // Retry and set-default rules.
        bad.retry("6.18.4-favor").unwrap();
        assert_eq!(bad.get("6.18.4-favor").unwrap().attempts, 2);
        assert!(bad.retry("6.18.3-favor").is_err());
        assert!(bad.set_default("6.18.4-favor", false).is_err());
        bad.set_default("6.18.4-favor", true).unwrap();

        // Removing the default falls back to the newest good kernel.
        ok.remove("6.18.4-favor");
        assert_eq!(ok.default.as_deref(), Some("6.18.3-favor"));
    }

    #[test]
    fn replacing_the_default_kernel_tests_it_again() {
        let mut s = State::default();
        s.install("7.3.8-favor", "linux", true, t("2026-12-01T00:00:00Z"));
        // The only kernel: nothing to fall back to.
        let mut only = s.clone();
        only.install("7.3.8-favor", "linux", false, t("2026-12-02T00:00:00Z"));
        assert_eq!((only.default.as_deref(), only.testing.as_deref()), (Some("7.3.8-favor"), None));
        s.install("7.3.7-favor", "linux", true, t("2026-11-01T00:00:00Z"));
        s.set_default("7.3.8-favor", false).unwrap();
        s.install("7.3.8-favor", "linux", false, t("2026-12-02T00:00:00Z"));
        assert_eq!((s.default.as_deref(), s.testing.as_deref()), (Some("7.3.7-favor"), Some("7.3.8-favor")));
    }

    #[test]
    fn panic_parameter() {
        assert!(reboots_on_panic("root=x panic=10 quiet") && reboots_on_panic("panic=-1") && reboots_on_panic("panic=0 panic=5"));
        assert!(!reboots_on_panic("root=x quiet") && !reboots_on_panic("panic=10 panic=0") && !reboots_on_panic("oops=panic"));
        assert_eq!(testing_cmdline("root=x panic=0"), "root=x panic=0 panic=10 rd.shell=0 rd.emergency=reboot");
        assert!(testing_cmdline("root=x panic=5").starts_with("root=x panic=5 rd.shell=0"));
    }

    #[test]
    fn snapshot_entries() {
        let mut s = State::default();
        s.install("7.3.8-favor", "linux", true, t("2026-12-01T00:00:00Z"));
        let snap = |n: u64, k: &str| crate::snapshot::Snapshot { name: format!("nova-{n}-pre"), created: t("2026-12-06T14:02:00Z"), transaction: n, command: "nova upgrade".into(), kernel: Some(k.into()) };
        let snaps = [snap(1, "7.3.8-favor"), snap(2, "7.3.8-favor"), snap(3, "7.0.0-favor")];
        let present = ["7.3.8-favor".to_owned()];
        let gi = GrubInput { snapshots: &snaps, cmdline: "root=UUID=x rootflags=subvol=@,noatime rw panic=10", ..g(&present, &[]) };
        let m = grub_entries(&s, &gi);
        let order: Vec<_> = m.match_indices("favor-snap-").map(|(i, _)| &m[i..i + 22]).collect();
        assert_eq!(order, ["favor-snap-nova-2-pre'", "favor-snap-nova-1-pre'"], "newest first, only with a kernel");
        assert!(m.contains("root=UUID=x rootflags=subvol=@snapshots/nova-2-pre,noatime panic=10 ro nova.snapshot=nova-2-pre\n"), "{m}");
        assert!(m.contains("(2026-12-06 14:02, kernel 7.3.8-favor)"));
        assert_eq!(snapshot_cmdline("root=x rw", "n"), "root=x rootflags=subvol=@snapshots/n ro nova.snapshot=n");
    }

    #[test]
    fn kept_kernels() {
        let k = |v: &str, new: bool| InstalledKernel { key: format!("linux@{v}"), package: "linux".into(), kver: format!("{v}-favor"), new };
        let mut s = State::default();
        for v in ["7.3.1-favor", "7.3.2-favor", "7.3.3-favor", "7.3.4-favor"] {
            s.install(v, "linux", true, t("2026-12-01T00:00:00Z"));
        }
        let mut inst: Vec<_> = ["7.3.1", "7.3.2", "7.3.3", "7.3.4"].map(|v| k(v, false)).to_vec();
        inst.push(k("7.3.5", true));
        // new, default and one more good one
        assert_eq!(superseded(&s, &inst, Some("7.3.4-favor"), 3), ["linux@7.3.2", "linux@7.3.1"]);
        // The running and the default kernel stay whatever `keep` says.
        s.set_default("7.3.1-favor", false).unwrap();
        assert_eq!(superseded(&s, &inst, Some("7.3.2-favor"), 1), ["linux@7.3.4", "linux@7.3.3"]);
        // Failed and superseded pending kernels go, others stay.
        let mut s = State::default();
        s.install("7.3.1-favor", "linux", true, t("2026-12-01T00:00:00Z"));
        s.install("7.3.2-favor", "linux", false, t("2026-12-01T00:00:00Z"));
        s.bootok("7.3.1-favor", None, true, t("2026-12-01T00:00:00Z"));
        s.install("7.3.3-favor", "linux", false, t("2026-12-01T00:00:00Z"));
        let inst = vec![k("7.3.1", false), k("7.3.2", false), k("7.3.3", false), k("7.3.4", true)];
        assert_eq!(superseded(&s, &inst, Some("7.3.1-favor"), 3), ["linux@7.3.3", "linux@7.3.2"]);
        // The newest kernel of another package stays.
        let mut inst = inst;
        inst.push(InstalledKernel { key: "linux-lts@6.12.1".into(), package: "linux-lts".into(), kver: "6.12.1-favor-lts".into(), new: false });
        assert!(!superseded(&s, &inst, None, 1).contains(&"linux-lts@6.12.1".to_owned()));
    }

    #[test]
    fn first_kernel_becomes_default_and_unknown_running_kernel_is_adopted() {
        let mut s = State::default();
        s.install("7.3.8-favor", "linux", false, t("2026-12-08T00:00:00Z"));
        assert_eq!(s.default.as_deref(), Some("7.3.8-favor"));
        let mut s = State::default();
        s.bootok("6.12.31-favor-lts", None, true, t("2026-12-08T00:00:00Z"));
        assert_eq!(s.get("6.12.31-favor-lts").unwrap().package, "linux-lts");
        assert_eq!(s.default.as_deref(), Some("6.12.31-favor-lts"));
    }

    #[test]
    fn state_file_roundtrip() {
        let mut s = State::default();
        s.install("6.18.3-favor", "linux", true, t("2026-12-01T00:00:00Z"));
        s.install("6.18.10-favor", "linux", false, t("2026-12-02T00:00:00Z"));
        let text = toml::to_string_pretty(&s).unwrap();
        assert!(text.contains("default = \"6.18.3-favor\"") && text.contains("status = \"pending\""));
        assert_eq!(toml::from_str::<State>(&text).unwrap(), s);
        assert_eq!(s.kernels[0].kver, "6.18.10-favor", "newest first (numeric order)");
    }

    #[test]
    fn menu_entries() {
        let mut s = State::default();
        s.install("6.18.3-favor", "linux", true, t("2026-12-01T00:00:00Z"));
        s.install("6.18.4-favor", "linux", false, t("2026-12-02T00:00:00Z"));
        s.install("6.18.2-favor", "linux", true, t("2026-11-01T00:00:00Z"));
        s.set_default("6.18.3-favor", false).unwrap();
        let present: Vec<String> = ["6.18.4-favor", "6.18.3-favor", "6.18.2-favor"].map(String::from).to_vec();
        let fb = vec!["6.18.3-favor".to_owned()];
        let m = grub_entries(&s, &g(&present, &fb));
        let titles: Vec<&str> = m.lines().filter(|l| l.trim_start().starts_with("menuentry")).collect();
        assert!(titles[0].starts_with("menuentry 'Favor Linux' ") && titles[0].contains("--id 'favor-6.18.3-favor'"));
        assert!(titles[1].contains("'Favor Linux (new kernel 6.18.4, testing)'") && titles[1].contains("--id 'favor-6.18.4-favor'"));
        assert!(m.starts_with("set fallback=0\n"));
        assert_eq!(m.matches("rd.shell=0 rd.emergency=reboot").count(), 1, "only the entry under test");
        assert_eq!(testing_cmdline("root=x"), "root=x panic=10 rd.shell=0 rd.emergency=reboot");
        assert!(m.contains("submenu 'Advanced options for Favor Linux'"));
        assert!(titles.iter().any(|t| t.contains("6.18.4-favor  [pending]")));
        assert!(titles.iter().any(|t| t.contains("6.18.3-favor  (fallback initramfs)")));
        assert!(m.contains("\tlinux /vmlinuz-6.18.3-favor root=UUID=x rw panic=10"));
        assert!(m.contains("initrd /initramfs-6.18.3-favor-fallback.img"));
        assert!(m.contains("search --no-floppy --fs-uuid --set=root abcd"));
        assert_eq!(titles.len(), 6);
        // A kernel whose files are gone is not listed.
        let only: Vec<String> = vec!["6.18.3-favor".into()];
        assert!(!grub_entries(&s, &g(&only, &[])).contains("6.18.4"));
    }

    #[test]
    fn kernel_version_order() {
        assert_eq!(kver_cmp("6.18.10-favor", "6.18.9-favor"), std::cmp::Ordering::Greater);
        assert_eq!(kver_cmp("7.0.0-favor", "6.18.67-favor-lts"), std::cmp::Ordering::Greater);
        assert_eq!(package_of("6.12.31-favor-lts"), "linux-lts");
    }
}

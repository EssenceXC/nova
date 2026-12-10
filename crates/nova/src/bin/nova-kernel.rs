//! `nova-kernel`: kernel install/remove/boot-state helper
//! (docs/kernel-and-boot.md §3, §4). Called by the kernel package hooks,
//! the `nova-bootok` OpenRC service (`nova-bootok` is a link to this binary)
//! and `/etc/grub.d/10_favor`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use nova_core::bootstate::{self, GrubInput, State, Status};
use nova_core::util;

#[derive(Parser)]
#[command(name = "nova-kernel", version, about = "Favor Linux kernel boot-state helper")]
struct Cli {
    /// Operate on another root (installer, rescue); tools run chrooted
    #[arg(long, global = true, default_value = "/")]
    root: PathBuf,
    /// Do not run grub-mkconfig (image builders that write grub.cfg themselves)
    #[arg(long, global = true)]
    no_grub_config: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Build the initramfs, regenerate the GRUB config, test the kernel on the next boot
    Install {
        kver: String,
        /// Kernel package (default: from the release string)
        #[arg(long)]
        package: Option<String>,
        /// Mark as good and default right away (installer)
        #[arg(long)]
        good: bool,
    },
    /// Remove the initramfs and the kernel's state, regenerate the GRUB config
    Remove { kver: String },
    /// Mark the running kernel as good or a kernel that did not boot as failed
    Bootok,
    /// Installed kernels with their state
    List,
    /// Make a good kernel the default
    SetDefault {
        kver: String,
        #[arg(long)]
        force: bool,
    },
    /// Test a failed kernel again on the next boot
    Retry { kver: String },
    /// Rebuild every initramfs and the GRUB config
    Regenerate,
    /// Rebuild only the GRUB config
    Menu,
    /// Options set by the fragments in /etc/nova/kernel/config.d, compared
    /// with the newest installed kernel
    Config {
        #[arg(default_value = "linux")]
        package: String,
    },
    /// Print the GRUB menu entries (called by /etc/grub.d/10_favor)
    #[command(hide = true)]
    GrubEntries {
        /// /boot as GRUB sees it
        #[arg(long, default_value = "")]
        boot_prefix: String,
        /// GRUB commands that make the /boot device accessible
        #[arg(long, default_value = "")]
        access: String,
        /// Fallback root when /etc/nova/kernel/cmdline is missing
        #[arg(long, default_value = "")]
        root_device: String,
    },
}

fn main() -> ExitCode {
    let argv0 = std::env::args().next().unwrap_or_default();
    let cli = if Path::new(&argv0).file_name().is_some_and(|n| n == "nova-bootok") {
        Cli { root: "/".into(), no_grub_config: false, cmd: Cmd::Bootok }
    } else {
        Cli::parse()
    };
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nova-kernel: {e:#}");
            ExitCode::FAILURE
        }
    }
}

struct Sys<'a> {
    root: &'a Path,
    no_grub_config: bool,
}

impl Sys<'_> {
    fn live(&self) -> bool {
        self.root == Path::new("/")
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn has(&self, tool: &str) -> bool {
        self.path(tool.trim_start_matches('/')).is_file()
    }

    /// Run a tool of the target system (chrooted for `--root`).
    fn run(&self, argv: &[&str]) -> Result<()> {
        let mut c = if self.live() {
            let mut c = Command::new(argv[0]);
            c.args(&argv[1..]);
            c
        } else {
            let mut c = Command::new("chroot");
            c.arg(self.root).args(argv);
            c
        };
        let st = c.status().with_context(|| format!("starting {}", argv[0]))?;
        if !st.success() {
            bail!("`{}` failed ({st})", argv.join(" "));
        }
        Ok(())
    }

    fn output(&self, argv: &[&str]) -> Result<String> {
        let out = if self.live() {
            Command::new(argv[0]).args(&argv[1..]).output()
        } else {
            Command::new("chroot").arg(self.root).args(argv).output()
        }
        .with_context(|| format!("starting {}", argv[0]))?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// GRUB is installed on the disk: /boot/grub has more than the empty
    /// directory of the `grub` package and the `grubenv` written here.
    fn grub_ready(&self) -> bool {
        let used = fs::read_dir(self.path("boot/grub")).is_ok_and(|d| d.flatten().any(|e| e.file_name() != "grubenv"));
        used && self.has("/usr/bin/grub-mkconfig")
    }

    fn initramfs(&self, kver: &str, fallback: bool) -> Result<()> {
        if !self.has("/usr/bin/dracut") {
            println!("note: dracut is not installed, no initramfs for {kver}");
            return Ok(());
        }
        let img = format!("/{}", bootstate::initramfs(Path::new(""), kver, fallback).display());
        let mut argv = vec!["/usr/bin/dracut", "--force", "--quiet", "--kver", kver];
        if fallback {
            argv.push("--no-hostonly");
        }
        argv.push(&img);
        self.run(&argv).with_context(|| format!("building {img}"))
    }

    fn grub_config(&self) -> Result<()> {
        if self.no_grub_config {
            return Ok(());
        }
        if !self.grub_ready() {
            println!("note: GRUB is not set up (nothing in /boot/grub), menu not regenerated");
            return Ok(());
        }
        self.run(&["/usr/bin/grub-mkconfig", "-o", "/boot/grub/grub.cfg"])
    }

    /// Set a grubenv variable (creates the file if needed). Written here,
    /// not with grub-editenv, which probes the device under /boot and so
    /// fails in image builds and other sandboxes.
    fn grubenv_set(&self, key: &str, value: &str) -> Result<()> {
        if !self.path("boot/grub").is_dir() {
            return Ok(());
        }
        let p = self.path("boot/grub/grubenv");
        let old = fs::read(&p).ok();
        let block = bootstate::grubenv_set(old.as_deref(), key, value)?;
        util::atomic_write(&p, &block).with_context(|| format!("writing {}", p.display()))
    }

    /// A grubenv variable (the file is `key=value` lines plus `#` padding).
    fn grubenv_get(&self, key: &str) -> Option<String> {
        let text = fs::read_to_string(self.path("boot/grub/grubenv")).ok()?;
        text.lines().find_map(|l| l.strip_prefix(&format!("{key}=")).map(str::to_owned))
    }

    /// The §4.3 criteria: none of the services in `bootok-services` crashed.
    fn healthy(&self) -> Result<bool> {
        let Ok(list) = fs::read_to_string(self.path(bootstate::BOOTOK_SERVICES_FILE)) else { return Ok(true) };
        let wanted: Vec<&str> = list.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        if wanted.is_empty() {
            return Ok(true);
        }
        let crashed = self.output(&["/usr/bin/rc-status", "--crashed"])?;
        let crashed: Vec<&str> = crashed.split_whitespace().collect();
        let bad: Vec<&&str> = wanted.iter().filter(|w| crashed.contains(w)).collect();
        if !bad.is_empty() {
            println!("nova-kernel: crashed services: {}", bad.iter().map(|s| **s).collect::<Vec<_>>().join(" "));
        }
        Ok(bad.is_empty())
    }

    /// `/etc/motd.d/nova-kernel` lists the failed kernels (removed if none).
    fn motd(&self, state: &State) -> Result<()> {
        let p = self.path(bootstate::MOTD_FILE);
        let failed = state.failed();
        if failed.is_empty() {
            let _ = fs::remove_file(&p);
            return Ok(());
        }
        let text: String = failed.iter().map(|k| bootstate::failed_message(&k.kver) + "\n").collect();
        fs::create_dir_all(p.parent().expect("has parent"))?;
        util::atomic_write(&p, text.as_bytes())
    }

    /// Only the newest good kernel keeps a fallback initramfs (§3.1).
    fn fallback(&self, state: &State) -> Result<()> {
        let keep = state.newest(Status::Good).map(|k| k.kver.clone());
        for k in &state.kernels {
            if Some(&k.kver) != keep.as_ref() {
                let _ = fs::remove_file(bootstate::initramfs(self.root, &k.kver, true));
            }
        }
        if let Some(k) = keep.filter(|k| !bootstate::initramfs(self.root, k, true).exists()) {
            self.initramfs(&k, true)?;
        }
        Ok(())
    }

    /// GRUB's default entry follows the state's default.
    fn sync_default(&self, state: &State) -> Result<()> {
        match &state.default {
            Some(d) => self.grubenv_set("saved_entry", &bootstate::entry_id(d)),
            None => Ok(()),
        }
    }
}

fn running_kernel() -> Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/osrelease").context("reading the running kernel release")?.trim().to_owned())
}

fn run(cli: &Cli) -> Result<()> {
    let sys = Sys { root: &cli.root, no_grub_config: cli.no_grub_config };
    let root = cli.root.as_path();
    match &cli.cmd {
        Cmd::Install { kver, package, good } => {
            if !sys.path(&format!("boot/vmlinuz-{kver}")).is_file() {
                bail!("/boot/vmlinuz-{kver} does not exist");
            }
            let mut state = State::load(root)?;
            state.install(kver, package.as_deref().unwrap_or(&bootstate::package_of(kver)), *good, util::toml_datetime_now());
            sys.initramfs(kver, false)?;
            state.save(root)?;
            if *good {
                sys.fallback(&state)?;
            }
            sys.grub_config()?;
            sys.sync_default(&state)?;
            match state.default.as_ref().filter(|_| state.testing.as_ref() == Some(kver)) {
                Some(d) => {
                    sys.grubenv_set("next_entry", &bootstate::entry_id(kver))?;
                    println!("Kernel {kver} installed. It will be tested on the next boot; {d} stays the default until then.");
                }
                None if !*good => println!("Kernel {kver} installed and set as default; there is no other good kernel to fall back to."),
                None => println!("Kernel {kver} installed and set as default."),
            }
        }
        Cmd::Remove { kver } => {
            let mut state = State::load(root)?;
            if let Ok(r) = running_kernel() {
                if sys.live() && &r == kver {
                    bail!("{kver} is the running kernel");
                }
            }
            state.remove(kver);
            if sys.grubenv_get("next_entry") == Some(bootstate::entry_id(kver)) {
                sys.grubenv_set("next_entry", "")?;
            }
            for fb in [false, true] {
                let _ = fs::remove_file(bootstate::initramfs(root, kver, fb));
            }
            state.save(root)?;
            sys.motd(&state)?;
            sys.grub_config()?;
            sys.sync_default(&state)?;
        }
        Cmd::Config { package } => {
            let state = State::load(root)?;
            let newest = state.kernels.iter().filter(|k| &k.package == package).max_by(|a, b| bootstate::kver_cmp(&a.kver, &b.kver));
            let built = newest.map(|k| sys.path(&format!("boot/config-{}", k.kver)));
            let options = nova_core::kernel::effective_fragments(root, package, built.as_deref())?;
            if options.is_empty() {
                println!("no options in /etc/nova/kernel/config.d/*.config, {package} uses the distribution's config");
            }
            let mut differs = false;
            for o in &options {
                let note = match &o.built {
                    Some(b) if b != &o.value => {
                        differs = true;
                        format!("  (installed kernel: {b})")
                    }
                    _ => String::new(),
                };
                println!("{}={}  {}{note}", o.name, o.value, o.file.file_name().unwrap_or_default().to_string_lossy());
            }
            if let (true, Some(k)) = (differs, newest) {
                println!("{} was built without some of these options; `nova rebuild {package}` applies them", k.kver);
            }
        }
        Cmd::Menu => {
            let state = State::load(root)?;
            sys.grub_config()?;
            sys.sync_default(&state)?;
            // A pending one-shot entry may not exist in a restored root.
            if sys.grubenv_get("next_entry").is_some_and(|e| !e.is_empty() && state.testing.as_deref().map(bootstate::entry_id) != Some(e)) {
                sys.grubenv_set("next_entry", "")?;
            }
        }
        Cmd::Bootok => {
            if let Some(s) = nova_core::snapshot::booted_snapshot() {
                println!("nova-kernel: snapshot {s} booted, boot state not changed");
                return Ok(());
            }
            let mut state = State::load(root)?;
            let running = running_kernel()?;
            let next = sys.grubenv_get("next_entry");
            let healthy = sys.healthy()?;
            let r = state.bootok(&running, next.as_deref(), healthy, util::toml_datetime_now());
            state.save(root)?;
            sys.motd(&state)?;
            for k in &r.newly_failed {
                eprintln!("{}", bootstate::failed_message(k));
            }
            if let Some(k) = &r.newly_good {
                println!("nova-kernel: kernel {k} booted successfully and is now the default");
                sys.fallback(&state)?;
                sys.grub_config()?;
                sys.sync_default(&state)?;
            } else if !r.newly_failed.is_empty() {
                sys.grub_config()?;
            }
        }
        Cmd::List => {
            let state = State::load(root)?;
            let running = running_kernel().unwrap_or_default();
            println!("{:<28} {:<10} {:<9} {}", "KERNEL", "PACKAGE", "STATUS", "");
            for k in &state.kernels {
                let mut flags = Vec::new();
                if state.default.as_ref() == Some(&k.kver) {
                    flags.push("default");
                }
                if sys.live() && running == k.kver {
                    flags.push("running");
                }
                if bootstate::initramfs(root, &k.kver, true).exists() {
                    flags.push("fallback");
                }
                println!("{:<28} {:<10} {:<9} {}", k.kver, k.package, k.status.as_str(), flags.join(", "));
            }
        }
        Cmd::SetDefault { kver, force } => {
            let mut state = State::load(root)?;
            state.set_default(kver, *force)?;
            state.save(root)?;
            sys.grub_config()?;
            sys.sync_default(&state)?;
        }
        Cmd::Retry { kver } => {
            let mut state = State::load(root)?;
            state.retry(kver)?;
            state.save(root)?;
            sys.motd(&state)?;
            sys.grub_config()?;
            sys.grubenv_set("next_entry", &bootstate::entry_id(kver))?;
            println!("Kernel {kver} will be tested again on the next boot.");
        }
        Cmd::Regenerate => {
            let state = State::load(root)?;
            for k in bootstate::present_kernels(root)? {
                sys.initramfs(&k, false)?;
            }
            for k in &state.kernels {
                let _ = fs::remove_file(bootstate::initramfs(root, &k.kver, true));
            }
            sys.fallback(&state)?;
            sys.grub_config()?;
            sys.sync_default(&state)?;
        }
        Cmd::GrubEntries { boot_prefix, access, root_device } => {
            let state = State::load(root)?;
            let cmdline = match fs::read_to_string(sys.path(bootstate::CMDLINE_FILE)) {
                Ok(c) => c.split_whitespace().collect::<Vec<_>>().join(" "),
                Err(_) if !root_device.is_empty() => format!("root={root_device} rw"),
                Err(_) => bail!("{} is missing", bootstate::CMDLINE_FILE),
            };
            let boot_kernels = bootstate::present_kernels(root)?;
            // A restored root may lack the modules of newer kernels.
            let present: Vec<String> = boot_kernels.iter().filter(|k| sys.path(&format!("usr/lib/modules/{k}")).is_dir()).cloned().collect();
            let snapshots = nova_core::snapshot::load(root)?;
            let fallback: Vec<String> = present.iter().filter(|k| bootstate::initramfs(root, k, true).exists()).cloned().collect();
            let menu = bootstate::grub_entries(&state, &GrubInput { boot_prefix, access, cmdline: &cmdline, present: &present, boot_kernels: &boot_kernels, fallback: &fallback, snapshots: &snapshots });
            std::io::stdout().write_all(menu.as_bytes())?;
            if !state.failed().is_empty() {
                for k in state.failed() {
                    eprintln!("{}", bootstate::failed_message(&k.kver));
                }
            }
        }
    }
    Ok(())
}

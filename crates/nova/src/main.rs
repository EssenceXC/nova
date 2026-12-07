//! `nova`: the Favor Linux package manager (CLI).
//!
//! Phase 1 only ships `nova lint`; the remaining commands of
//! docs/nova-cli.md follow in phase 2.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use nova_recipe::{Diagnostic, Level, RepoIndex, lint_file, lint_repo};

#[derive(Parser)]
#[command(name = "nova", version, about = "Favor Linux package manager")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Lint recipes: recipe.toml files, recipe directories or whole repositories
    Lint {
        /// Paths to lint (default: current directory)
        paths: Vec<PathBuf>,
        /// Treat warnings as errors
        #[arg(long)]
        strict: bool,
    },
}

fn lint_path(path: &Path) -> Result<Vec<Diagnostic>> {
    let recipe_file = if path.is_dir() { path.join("recipe.toml") } else { path.to_path_buf() };
    if recipe_file.is_file() {
        let index = match RepoIndex::find_root(&recipe_file) {
            Some(root) => Some(
                RepoIndex::load(&root)
                    .with_context(|| format!("loading repository {}", root.display()))?,
            ),
            None => None,
        };
        return Ok(lint_file(&recipe_file, index.as_ref()));
    }
    if path.is_dir() {
        let index = RepoIndex::load(path)
            .with_context(|| format!("loading repository {}", path.display()))?;
        if index.recipes.is_empty() && index.failures.is_empty() {
            anyhow::bail!("{}: no recipes found (<category>/<name>/recipe.toml)", path.display());
        }
        return Ok(lint_repo(&index));
    }
    anyhow::bail!("{}: no such file or directory", path.display())
}

fn lint(paths: Vec<PathBuf>, strict: bool) -> Result<ExitCode> {
    let paths = if paths.is_empty() { vec![PathBuf::from(".")] } else { paths };
    let mut diags = Vec::new();
    for p in &paths {
        diags.extend(lint_path(p)?);
    }
    diags.sort_by(|a, b| (&a.file, a.level, a.code).cmp(&(&b.file, b.level, b.code)));
    diags.dedup();
    for d in &diags {
        println!("{d}");
    }
    let errors = diags.iter().filter(|d| d.level == Level::Error).count();
    let warnings = diags.len() - errors;
    println!(":: {errors} error(s), {warnings} warning(s)");
    let failed = errors > 0 || (strict && warnings > 0);
    Ok(if failed { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Lint { paths, strict } => lint(paths, strict),
    };
    result.unwrap_or_else(|e| {
        eprintln!("error: {e:#}");
        ExitCode::from(1)
    })
}

//! `nova-core`: the engine behind the `nova` CLI.
//!
//! fetch → verify → extract → sandboxed build → package → transactional
//! install with journal, install DB, package cache, rollback and recovery.
//! Specification: docs/package-format.md and docs/nova-cli.md.

pub mod accounts;
pub mod archive;
pub mod bootstate;
pub mod build;
pub mod bump;
pub mod config;
pub mod db;
pub mod error;
pub mod extract;
pub mod fetch;
pub mod kernel;
pub mod maint;
pub mod manifest;
pub mod options;
pub mod package;
pub mod repo;
pub mod resolve;
pub mod scaffold;
pub mod service;
pub mod snapshot;
pub mod pgp;
pub mod tx;
pub mod upstream;
pub mod util;

pub use error::{Failure, exit_code};
